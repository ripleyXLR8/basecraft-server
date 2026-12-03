# TLS on port 5003 (NET-14, SEC-02)

How FileMaker Pro 26 encrypts its connection to a host, and what basecraft-server does.

Sources: protocol captures between FileMaker Pro 26 and FileMaker Server 26, FileMaker Pro 26 against basecraft-server, and the public Claris documentation.

Tags:
- **(confirmed)**: seen in a capture or a live test.
- **(to verify)**: an inference that still needs a live check.

## 1. Where TLS starts

1. **TLS comes first, on the same port.** FileMaker Pro opens TCP 5003 and sends a TLS ClientHello at once. There is no clear exchange before it, no STARTTLS-like step and no separate secure port advertised in an IOR. (confirmed)
2. **The client asks, the host decides.**
   - A host without TLS closes the connection without sending anything. The client then opens a new connection and speaks GIOP in clear. (confirmed)
   - A host with TLS answers the ClientHello on that connection; GIOP then runs inside TLS, unchanged. (confirmed for the handshake; see §4 for the rest)
3. **One port, both modes.** Since the first octet of a connection is either `0x16` (TLS handshake record) or `G` (GIOP), a host can serve both on 5003. basecraft-server does this. Whether FileMaker Server with TLS on still accepts a client in clear is (to verify).

## 2. The client's offer

From the ClientHello captured from FileMaker Pro 26 on Windows (confirmed):

| Item | Value |
|---|---|
| Versions | TLS 1.3 and TLS 1.2 (`supported_versions`) |
| TLS 1.3 suites | `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` |
| TLS 1.2 suites | ECDHE-RSA and ECDHE-ECDSA with AES-GCM; AES-CBC-SHA/SHA256 variants; RSA with AES-GCM |
| Groups | x25519, secp256r1, secp384r1, secp521r1, ffdhe2048 |
| Server name (SNI) | the host as typed, **even an IP address** (for example `127.0.0.3`) |
| ALPN | none |
| Client certificate | none requested or sent |

So any modern TLS 1.2/1.3 server stack is accepted. basecraft-server negotiates TLS 1.3 with `TLS_AES_256_GCM_SHA384` and x25519, the same as FileMaker Server 26's HTTPS port. (confirmed with `openssl s_client`)

## 3. Certificates

1. **FileMaker Server.** The public Claris documentation says that the database server uses SSL for client connections once a custom certificate has been imported (Admin Console, `fmsadmin certificate import`, or Let's Encrypt). With the default self-signed certificate that ships with the server, database connections are not encrypted. A fresh FileMaker Server 26 in Docker indeed closes the TLS ClientHello on 5003, while its HTTPS port 443 serves the default self-signed certificate. (confirmed)
2. **Untrusted certificate.** Against basecraft-server with a self-signed certificate (ECDSA P-256 made at start, and RSA 2048 with `serverAuth` and an IP SAN), FileMaker Pro 26 behaved the same way both times (confirmed):
   - it ends the handshake with the alert `certificate_unknown`;
   - it reconnects at once in clear and sends a single `Connect`, with no `Disconnect` and no warning dialog;
   - the login dialog and the document window show an **orange padlock**; clicking it opens the Windows certificate viewer on the host's certificate ("this root certificate is not trusted");
   - login, browsing and editing work, in clear.
3. **No TLS at all.** Against a host that closes the ClientHello, FileMaker Pro sends `Connect`, then `Disconnect`, and shows the dialog *The connection to "host:5003" is not encrypted… Connect anyway?* with a checkbox *Always permit connection to this host*. The same dialog has a variant *FileMaker Pro cannot verify the identity of "host:5003"* with a *Show certificate* button. (confirmed) It did not appear for a self-signed certificate; when it does is (to verify).
4. **Trusted certificate, host name.** With the RSA test certificate added to the Windows user's trusted root store (confirmed):
   - opened as `fmp://127.0.0.3/…`, FileMaker Pro still ended the handshake with `certificate_unknown` and fell back to clear, although the certificate has an IP SAN `127.0.0.3` and CN `127.0.0.3`, and Windows now shows it as valid. An IP address in the URL is not matched against the certificate;
   - opened as `fmp://localhost/…` (DNS SAN `localhost`), the handshake completed in TLS 1.3, the session stayed on that one TLS connection with no fallback, and the login dialog and the document window show a **green padlock**.

   So the client trusts the Windows root store and checks the host name against the certificate's DNS names; a TLS session needs a host name, not an IP address. Whether a trusted certificate for an IP address can ever pass is (to verify).
5. **"Always permit".** Where the client stores the *Always permit connection to this host* choice is (to verify); it is not under the FileMaker Pro `Preferences` key of the Windows registry.

## 4. Inside TLS

- GIOP inside TLS is the same as in clear: same messages, same object key, same `_is_a`, single `Connect` (no `Disconnect` and second `Connect`, no warning) and `Perform`. FileMaker Pro 26 logged in, browsed, edited a field and committed it (`LOCK`, `UPLOAD`, `COMMIT_RECORDS`) over TLS; the change was in the hosted file afterwards. (confirmed)
- The credential protection of [authentication.md](authentication.md) still applies inside TLS: the host recovered the account and password with the same scheme. (confirmed)
- `Notify` calls from the host go over the same TLS connection. (to verify with FileMaker Pro)

## 5. basecraft-server

```
basecraft-server --databases DIR --tls-cert cert.pem --tls-key key.pem
basecraft-server --databases DIR --tls-self-signed
```

- `--tls-cert` takes a PEM file with the certificate chain (leaf first) and `--tls-key` a PEM private key (PKCS#8, PKCS#1 or SEC1).
- `--tls-self-signed` makes a new ECDSA P-256 certificate at each start. Its common name is the server name; its alternative names are the server name, `localhost` and the bound address. The certificate is printed on standard error. FileMaker Pro will not trust it (§3.2), so it only serves tests. For a TLS session, use a certificate for a host name that the client's Windows trusts (§3.4).
- With either option, a connection that starts with a TLS handshake gets TLS; any other is served in clear. Without them, TLS handshakes are closed with nothing sent, like FileMaker Server without a custom certificate.
- TLS 1.2 and 1.3 only, through rustls with the ring provider.

# HTTPS tunnel (NET-15)

How FileMaker Pro 26 reaches a host over its HTTPS port (443) instead of port 5003, and what a host must do to accept it.

Sources: protocol captures between FileMaker Pro 26 and FileMaker Server 26 (2026-12-09), and the public Claris documentation ("FileMaker HTTPS tunneling" in FileMaker Server Help, "Changing general settings" in FileMaker Pro Help).

Tags:
- **(confirmed)**: seen in a capture or a live test.
- **(to verify)**: an inference that still needs a live check.

## 1. Switching it on

1. **Both sides.** The public Claris documentation says the tunnel works only when both the client and the host have it on:
   - FileMaker Server: Admin Console › Configuration › FileMaker Clients › *HTTPS Tunneling*; turning it on or off needs a restart of FileMaker Server, and on Windows the Nginx web server. It works only with a valid, trusted SSL certificate (a certificate issued for `localhost` does not work).
   - FileMaker Pro: Settings › General › *HTTPS Tunneling* (French UI: Réglages › Général › « Tunnellisation HTTPS »); FileMaker Pro must be restarted. The same documentation says this also stops peer-to-peer sharing on port 5003.
2. **Where the client keeps it.** On Windows, the check box is the value `Use HTTP protocol` = 1 under `HKCU\Software\FileMaker\FileMaker Pro\26.0\Preferences`. It is absent while the option has never been set. (confirmed)
3. **Only port 443.** With the option on, FileMaker Pro 26 opened no connection to port 5003 at all: listing, opening and the whole session went to port 443 of the host. (confirmed)
4. **No fallback.** When the host's HTTPS port answers the tunnel request with an error (FileMaker Server with the tunnel off answers `502 Bad Gateway`), FileMaker Pro shows *The file "BCTest.fmp12" could not be opened. (Not found)* and does not try port 5003. (confirmed)

The FileMaker Server used for the captures has the tunnel off, so the host side of a working tunnel was not captured from FileMaker Server. The working session of §4 was made with a test relay that answers the WebSocket upgrade and passes the GIOP messages to FileMaker Server's port 5003.

## 2. TLS

1. The client opens TCP 443 and sends a TLS ClientHello offering TLS 1.3 and 1.2, with a server name indication equal to the host as typed (an IP address too, e.g. `127.0.0.3`), and no ALPN. (confirmed)
2. **Certificate.** With a certificate it does not trust (FileMaker Server's default self-signed one, or any self-signed one), the client ends the handshake with an alert, then asks *FileMaker Pro cannot verify the identity of "host:443"… Connect anyway?* with *Show certificate*, *Connect*, *Cancel* and *Always permit connection to this host*. After *Connect* it opens a new TLS connection that accepts the certificate, and the window shows an orange padlock. (confirmed) So, on the client side, an untrusted certificate needs the user's consent rather than failing outright. Whether a trusted certificate skips the question and gives a green padlock, as on port 5003 ([tls.md](tls.md) §3), is (to verify).

## 3. The upgrade request

Inside TLS the client sends one HTTP/1.1 request (confirmed):

```
GET /fms/ws HTTP/1.1
Host: <host as typed>:443
User-Agent: omniORB
Connection: Upgrade
Upgrade: websocket
Sec-WebSocket-Version: 13
Sec-WebSocket-Protocol: giop.omniorb.net
Sec-WebSocket-Key: <16 random octets, base64>
```

- No `Origin`, no cookie, no authorization header: the account and password travel later, in the GIOP `LOGIN` as on port 5003 ([authentication.md](authentication.md)). (confirmed)
- This is a standard WebSocket opening handshake (RFC 6455) with the sub-protocol `giop.omniorb.net`.

FileMaker Pro 26 accepted this answer (confirmed):

```
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: <base64 SHA-1 of the key + RFC 6455 GUID>
Sec-WebSocket-Protocol: giop.omniorb.net
```

What FileMaker Server itself adds to its `101` (other headers) is (to verify).

## 4. Framing

After the `101`, the connection carries exactly the GIOP 1.2 messages of port 5003 ([interfaces.md](interfaces.md)), one per WebSocket message (confirmed):

| | Client → host | Host → client |
|---|---|---|
| Frame | binary (opcode 2), FIN set, masked as RFC 6455 requires | binary, unmasked |
| Content | one whole GIOP message per frame; the largest seen was 622 octets | one GIOP message per frame was accepted, up to 8 772 octets; frames cut at other places were not tested (to verify) |
| Control frames | none: no ping, no pong, no close | none needed |

- The GIOP conversation is the one of port 5003: `_is_a`, `Connect` with the same client identification, `Perform` commands, `Tickle` after 60 s idle. FileMaker Pro 26 opened a file, browsed, edited a record and committed it over the tunnel. (confirmed)
- **End.** When the file is closed, the client closes the TLS connection without a WebSocket close frame. (confirmed)
- **One difference: `LOGIN`.** Over the tunnel, the first text of the `0x50` stack (the client's user name, [commands.md](commands.md) `0x50`) holds the user name, then the separator character that also surrounds the host address in `OPEN_FILE`, then the client's own IP address. On port 5003 it holds the user name only. (confirmed) A host behind an HTTP proxy cannot see the client's address, which is presumably why the client sends it (to verify).
- Not captured over the tunnel: container transfers (large messages, whether the client then splits a GIOP message over several frames), `Notify` from the host, several files on one connection. (to verify)

## 5. What basecraft-server needs

1. On its HTTPS port, `GET /fms/ws` with `Upgrade: websocket` and the `giop.omniorb.net` sub-protocol: answer `101` as in §3, then run the same GIOP session code as on port 5003 over WebSocket messages instead of the TCP stream (unmask client frames, send each reply as one binary frame).
2. A switch for the tunnel (off by default, like FileMaker Server); with it off, answer the upgrade with an error. The client then reports *not found* (§1.4).
3. Read the client address from the `LOGIN` user-name text (§4) for the client list and logs, on tunnel sessions only: on port 5003 the claimed address is dropped from the name and the socket's address kept, so a client cannot pass for another address.
4. The certificate is the one of the HTTPS port ([containers.md](containers.md) §6, [tls.md](tls.md) §5).

basecraft-server does 1 to 4 (`--https-tunnel`, `server.httpsTunnel` in the settings file; 502 while off). It answers the upgrade only on the path, `Upgrade: websocket` and a key; it does not require the sub-protocol header. Client frames are read as one byte stream, so a GIOP message split over several frames is accepted too; a ping gets a pong, a close frame ends the session.

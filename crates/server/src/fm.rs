//! FileMaker session payloads carried in GIOP requests (NET-01 §7, NET-02, NET-04).

use basecraft_wire::ior::{Ior, read_ior};
use basecraft_wire::{Decoder, Encoder, Error, Result};

/// W-1: the object key of the FileMaker service.
pub const OBJECT_KEY: &[u8] = b"\xffomniINSPOA\xffFMPOA\0FMRPO";
/// W-2: the interface checked with `_is_a`.
pub const REPO_ID: &str = "IDL:RCFMP12:1.0";
/// W-8: header shared by `Tickle` and `Perform`.
pub const CFM: &[u8; 4] = b"\0CFM";
/// NET-04 W-2: command bytes after `\0CFM` for a file open with credentials.
pub const CMD_OPEN: [u8; 4] = [0x29, 0x23, 0x00, 0x00];
/// NET-04 W-1: command bytes after `\0CFM` for a file listing with credentials.
pub const CMD_LIST: [u8; 4] = [0x62, 0x13, 0x10, 0x00];
/// W-9.
pub const SERVER_PRODUCT: &str = "Server 26.0.3";
/// W-10: `port` is the host's HTTPS port, where FileMaker Pro uploads
/// large container data (containers.md §6); the rest is sent as observed.
pub fn server_properties(https_port: u16) -> String {
    format!("port={https_port};ssl=true;clientPort=80;clientSSL=false;authID=")
}

const XOR: u8 = 0x5A;

/// Decodes an obfuscated (XS) string.
pub fn xs_decode(b: &[u8]) -> String {
    b.iter().map(|&c| char::from(c ^ XOR)).collect()
}

/// Encodes an obfuscated (XS) string, ISO 8859-1, at most 255 bytes
/// (its length is sent as a single byte).
pub fn xs_encode(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| u8::try_from(c).unwrap_or(b'?') ^ XOR)
        .take(255)
        .collect()
}

/// What is kept of the client identification block (NET-02 B-2b).
///
/// The block also holds a licence key, hardware addresses and a machine id.
/// Per C-2 their layout is walked over but their values are neither decoded
/// nor kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdent {
    pub machine_name: String,
    pub product: String,
}

pub fn parse_client_ident(b: &[u8]) -> Result<ClientIdent> {
    fn field<'a>(d: &mut Decoder<'a>) -> Result<&'a [u8]> {
        let n = d.octet()?;
        d.take(usize::from(n))
    }
    let mut d = Decoder::new(b, 0, true);
    d.take(2)?; // `N + 2`, `0x01` (🔸 U2)
    let machine_name = xs_decode(field(&mut d)?);
    field(&mut d)?; // licence key: skipped, never decoded
    let product = xs_decode(field(&mut d)?);
    field(&mut d)?; // hardware address list: skipped
    d.take(3 + 32)?; // `18 20 20` (🔸), machine identifier: skipped
    // Trailing `00 00` (🔸) and anything after it is ignored.
    Ok(ClientIdent {
        machine_name,
        product,
    })
}

/// `Connect` arguments (NET-02 B-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectArgs {
    /// Where the server must call the client back (NET-01 B-24, NET-10).
    pub callback: Ior,
    /// Four ulongs of unknown meaning (🔸 U7), observed 1, 0, 1, 0.
    pub unknown: [u32; 4],
    pub ident: ClientIdent,
}

pub fn parse_connect(d: &mut Decoder) -> Result<ConnectArgs> {
    let callback = read_ior(d)?;
    let unknown = [d.ulong()?, d.ulong()?, d.ulong()?, d.ulong()?];
    let ident = parse_client_ident(d.octets()?)?;
    Ok(ConnectArgs {
        callback,
        unknown,
        ident,
    })
}

/// Server identification block (NET-02 B-4).
pub fn server_block(header: &[u8; 18], name: &str, server_id: &str, https_port: u16) -> Vec<u8> {
    let mut b = header.to_vec();
    let mut field = |s: &str| {
        let x = xs_encode(s);
        b.push(x.len() as u8); // xs_encode caps at 255
        b.extend_from_slice(&x);
        b.push(0);
    };
    field(name);
    field(SERVER_PRODUCT);
    b.extend_from_slice(&[0x15, 0x20, 0x20]);
    b.extend_from_slice(&xs_encode(server_id));
    let x = xs_encode(&server_properties(https_port));
    b.push(x.len() as u8);
    b.extend_from_slice(&x);
    b.push(0);
    b
}

/// `Connect` results (NET-02 B-3).
///
/// B-3 lists "octet 1, ulong 0" after the block, but the V-2 bytes after the
/// block are `01 00 00 00 00` with the block ending 4-aligned: that is a ulong 1
/// then an octet 0 (an octet then an aligned ulong would need 8 bytes). The
/// encoding below reproduces V-2.
pub fn connect_reply(conn_id: u32, block: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(true);
    e.ulong(conn_id);
    e.octets(block);
    e.ulong(1);
    e.octet(0);
    e.into_bytes()
}

/// The `\0CFM`-framed part of `Tickle` and `Perform` (NET-02 B-9).
pub struct Command<'a> {
    pub conn_id: u32,
    /// The 4 bytes after `\0CFM` (a length in `Tickle`, a command code in `Perform`).
    pub code: [u8; 4],
    pub payload: &'a [u8],
}

pub fn parse_command<'a>(d: &mut Decoder<'a>) -> Result<Command<'a>> {
    let conn_id = d.ulong()?;
    // An empty string: its padding octets are often `CFM`, sometimes zero.
    let n = d.ulong()? as usize;
    d.take(n)?;
    d.align(4);
    let code = d.take(4)?.try_into().map_err(|_| Error("short"))?;
    Ok(Command {
        conn_id,
        code,
        payload: d.rest(),
    })
}

/// `Tickle` reply body (NET-02 B-8, V-9): `seq<octet>` `FE 01`, or `FF 00`
/// and messages.
pub fn tickle_reply(messages: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(true);
    if messages.is_empty() {
        e.octets(&[0xFE, 0x01]);
    } else {
        e.octets(&[&[0xFF, 0x00][..], messages].concat());
    }
    e.into_bytes()
}

/// `Perform` arguments (interfaces.md §1.3).
pub struct PerformArgs<'a> {
    pub conn_id: u32,
    pub reply_capacity: u32,
    pub command: &'a [u8],
}

pub fn parse_perform<'a>(d: &mut Decoder<'a>) -> Result<PerformArgs<'a>> {
    let conn_id = d.ulong()?;
    // An empty string whose padding octets may be non-zero.
    let n = d.ulong()? as usize;
    d.take(n)?;
    let reply_capacity = d.ulong()?;
    let command = d.octets()?;
    Ok(PerformArgs {
        conn_id,
        reply_capacity,
        command,
    })
}

/// `Perform` results: the reply frame, then the back channel: `FE 00`
/// (nothing pending) or `FF 00` and messages (interfaces.md §3.4).
pub fn perform_reply(reply: &[u8], messages: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(true);
    e.octets(reply);
    if messages.is_empty() {
        e.octets(&[0xFE, 0x00]);
    } else {
        e.octets(&[&[0xFF, 0x00][..], messages].concat());
    }
    e.into_bytes()
}

#[cfg(test)]
pub(crate) fn hex_dump(s: &str) -> Vec<u8> {
    let s: String = s
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .flat_map(|l| l.split_whitespace().skip(1))
        .collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("{e}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const V1: &str = include_str!("../tests/vectors/net02_v1_connect_body.hex");

    #[test]
    fn v1_connect_arguments() {
        let body = hex_dump(V1);
        assert_eq!(body.len(), 554);
        let msg = [vec![0; 0x48], body].concat();
        let mut d = Decoder::new(&msg, 0x48, true);
        let a = parse_connect(&mut d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.remaining(), 0);
        assert_eq!(a.callback.type_id, REPO_ID);
        let p = &a.callback.iiop[0];
        assert_eq!(
            (p.version, p.host.as_str(), p.port),
            ((1, 2), "192.0.2.10", 5003)
        );
        assert_eq!(p.object_key, OBJECT_KEY);
        assert_eq!(p.components.len(), 7);
        let alt = p.alternate_addresses();
        assert_eq!(alt.len(), 5);
        assert_eq!(alt[0], ("198.51.100.10".to_string(), 5003));
        assert_eq!(alt[4], ("2001:db8::20".to_string(), 5003));
        assert_eq!(a.unknown, [1, 0, 1, 0]);
        assert_eq!(a.ident.machine_name, "TEST-PC-SYNTH01");
        assert_eq!(a.ident.product, "Pro 26.0.1");
    }

    #[test]
    fn v2_connect_reply_body() {
        let v2 = hex_dump(
            "0018  d9947844 8c000000 3a947844 6b6fa434 48bd34d1 c8700d35 22030d3c 37297738
             0038  3b293f39 283b3c2e 000d093f 282c3f28 7a686c74 6a746900 1520201c 1c1f1f1e
             0058  1e191918 181b1b63 6362626d 6d6c6c6f 6f6e6e69 6968686b 6b6a6a37 2a35282e
             0078  676e6e69 61292936 672e282f 3f613936 333f342e 0a35282e 67626a61 3936333f
             0098  342e0909 16673c3b 36293f61 3b2f2e32 131e6700 01000000 00",
        );
        let header: [u8; 18] = v2[8..26].try_into().unwrap_or_else(|_| panic!());
        let block = server_block(
            &header,
            "fms-basecraft",
            "FFEEDDCCBBAA99887766554433221100",
            443,
        );
        assert_eq!(block.len(), 140);
        assert_eq!(connect_reply(0x4478_94D9, &block), v2);
    }

    #[test]
    fn command_framing_v5() {
        let b = hex_dump("x 9664c8ce 01000000 0043464d 0a000000 00000001 0000003d 0000");
        let c = parse_command(&mut Decoder::new(&b, 0, true)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(c.conn_id, 0xCEC8_6496);
        assert_eq!(c.code, [10, 0, 0, 0]);
        assert_eq!(c.payload.len(), 10);
        assert_eq!(tickle_reply(&[]), hex_dump("x 02000000 fe01"));
    }

    #[test]
    fn tickle_with_zero_padding() {
        let b = hex_dump("x f812a50c 01000000 00000000 0a000000 00000001 00000006 0000");
        let c = parse_command(&mut Decoder::new(&b, 0, true)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((c.conn_id, c.code), (0x0CA5_12F8, [10, 0, 0, 0]));
        assert_eq!(c.payload.len(), 10);
    }

    #[test]
    fn perform_arguments() {
        // conn, empty string with "CFM" padding, capacity 72, a 3-octet command.
        let b = hex_dump("x 9664c8ce 01000000 0043464d 48000000 03000000 3f0000");
        let a = parse_perform(&mut Decoder::new(&b, 0, true)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (a.conn_id, a.reply_capacity, a.command),
            (0xCEC8_6496, 72, &[0x3f, 0, 0][..])
        );
        assert_eq!(
            perform_reply(&[0, 0], &[]),
            hex_dump("x 02000000 0000 0000 02000000 fe00")
        );
    }

    #[test]
    fn client_ident_too_short_is_an_error() {
        assert!(parse_client_ident(&[0x11, 0x01, 0x0f, b'a']).is_err());
    }
}

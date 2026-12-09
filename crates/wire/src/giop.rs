//! GIOP 1.0, 1.1 and 1.2 messages (OMG CORBA 3.3 Part 2, §9.4).

use std::io::{self, Read};

use crate::cdr::{Decoder, Encoder, Error, Result};

pub const MAGIC: &[u8; 4] = b"GIOP";
pub const HEADER_LEN: usize = 12;

pub const REPLY_NO_EXCEPTION: u32 = 0;
pub const REPLY_USER_EXCEPTION: u32 = 1;
pub const REPLY_SYSTEM_EXCEPTION: u32 = 2;

pub const LOCATE_UNKNOWN_OBJECT: u32 = 0;
pub const LOCATE_OBJECT_HERE: u32 = 1;

pub const COMPLETED_YES: u32 = 0;
pub const COMPLETED_NO: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsgType {
    Request = 0,
    Reply = 1,
    CancelRequest = 2,
    LocateRequest = 3,
    LocateReply = 4,
    CloseConnection = 5,
    MessageError = 6,
    Fragment = 7,
}

impl MsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        use MsgType::*;
        Some(match v {
            0 => Request,
            1 => Reply,
            2 => CancelRequest,
            3 => LocateRequest,
            4 => LocateReply,
            5 => CloseConnection,
            6 => MessageError,
            7 => Fragment,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub minor: u8,
    pub little_endian: bool,
    pub more_fragments: bool,
    pub msg_type: MsgType,
    /// Body length, header excluded.
    pub size: u32,
}

impl Header {
    /// `None` for anything that is not GIOP 1.0–1.2 with a defined message type.
    pub fn parse(b: &[u8; HEADER_LEN]) -> Option<Header> {
        if &b[..4] != MAGIC || b[4] != 1 || b[5] > 2 {
            return None;
        }
        let little_endian = b[6] & 1 == 1;
        let sb = [b[8], b[9], b[10], b[11]];
        Some(Header {
            minor: b[5],
            little_endian,
            // The fragment bit does not exist in GIOP 1.0.
            more_fragments: b[5] >= 1 && b[6] & 2 == 2,
            msg_type: MsgType::from_u8(b[7])?,
            size: if little_endian {
                u32::from_le_bytes(sb)
            } else {
                u32::from_be_bytes(sb)
            },
        })
    }
}

/// A complete message, fragments already joined.
#[derive(Debug, Clone)]
pub struct Message {
    pub header: Header,
    /// The whole message, header included, so that CDR alignment can be
    /// counted from `data[0]`.
    pub data: Vec<u8>,
}

impl Message {
    /// A decoder positioned at the start of the body.
    pub fn decoder(&self) -> Decoder<'_> {
        Decoder::new(&self.data, HEADER_LEN, self.header.little_endian)
    }
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn read_one(r: &mut impl Read, max_size: usize) -> io::Result<Option<(Header, Vec<u8>)>> {
    let mut hb = [0u8; HEADER_LEN];
    match r.read_exact(&mut hb) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let h = Header::parse(&hb).ok_or_else(|| invalid("not a GIOP 1.0-1.2 header"))?;
    if h.size as usize > max_size {
        return Err(invalid("message too large"));
    }
    let mut data = hb.to_vec();
    // Grows as bytes arrive: a large announced size with no body allocates nothing.
    r.take(u64::from(h.size)).read_to_end(&mut data)?;
    if data.len() != HEADER_LEN + h.size as usize {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Some((h, data)))
}

/// Reads the next message and joins its fragments (§9.4.9).
///
/// `Ok(None)` means the peer closed the stream before a complete header.
/// `InvalidData` means the stream is not GIOP; the caller should close it.
/// `max_size` bounds the body of the joined message.
pub fn read_message(r: &mut impl Read, max_size: usize) -> io::Result<Option<Message>> {
    let Some((mut header, mut data)) = read_one(r, max_size)? else {
        return Ok(None);
    };
    if header.msg_type == MsgType::Fragment {
        return Err(invalid("Fragment with no message to continue"));
    }
    // ponytail: fragments of different requests are assumed not to interleave
    // (the FileMaker client sends one request at a time, NET-01 B-21).
    while header.more_fragments {
        let (fh, fdata) =
            read_one(r, max_size)?.ok_or(io::Error::from(io::ErrorKind::UnexpectedEof))?;
        if fh.msg_type != MsgType::Fragment || fh.minor != header.minor {
            return Err(invalid("expected a Fragment"));
        }
        // GIOP 1.2 fragments start with the request_id; 1.1 fragments do not.
        let skip = HEADER_LEN + if fh.minor >= 2 { 4 } else { 0 };
        let part = fdata.get(skip..).ok_or_else(|| invalid("short Fragment"))?;
        if data.len() - HEADER_LEN + part.len() > max_size {
            return Err(invalid("message too large"));
        }
        data.extend_from_slice(part);
        header.more_fragments = fh.more_fragments;
    }
    header.size = u32::try_from(data.len() - HEADER_LEN).map_err(|_| invalid("too large"))?;
    let sb = if header.little_endian {
        header.size.to_le_bytes()
    } else {
        header.size.to_be_bytes()
    };
    data[8..12].copy_from_slice(&sb);
    data[6] &= !2;
    Ok(Some(Message { header, data }))
}

/// Splits an encoded GIOP 1.1 or 1.2 message whose body is longer than
/// `part` octets into the first message, flagged "more fragments", and
/// Fragment messages (NET-01 B-22: a Reply with flags `03`, then Fragments
/// whose body starts with the request_id in 1.2). `part` is rounded down to
/// a multiple of 8 so every fragment's data stays 8-aligned. GIOP 1.0
/// messages, and messages that fit, come back unchanged.
pub fn fragment(msg: &[u8], part: usize) -> Vec<u8> {
    let part = (part & !7).max(8);
    let Some((head, body)) = msg.split_at_checked(HEADER_LEN) else {
        return msg.to_vec();
    };
    let minor = head[5];
    if minor == 0 || body.len() <= part {
        return msg.to_vec();
    }
    let little = head[6] & 1 == 1;
    let size = |n: usize| {
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        if little {
            n.to_le_bytes()
        } else {
            n.to_be_bytes()
        }
    };
    // 1.2 Request and Reply bodies start with the request_id.
    let id = if minor >= 2 { &body[..4] } else { &[][..] };
    let mut out = Vec::with_capacity(msg.len() + 16 * (body.len() / part + 1));
    out.extend_from_slice(&head[..6]);
    out.push(head[6] | 2);
    out.push(head[7]);
    out.extend_from_slice(&size(part));
    out.extend_from_slice(&body[..part]);
    let mut rest = &body[part..];
    while !rest.is_empty() {
        let (chunk, tail) = rest.split_at(rest.len().min(part));
        out.extend_from_slice(MAGIC);
        let more = if tail.is_empty() { 0 } else { 2 };
        out.extend_from_slice(&[1, minor, u8::from(little) | more, MsgType::Fragment as u8]);
        out.extend_from_slice(&size(id.len() + chunk.len()));
        out.extend_from_slice(id);
        out.extend_from_slice(chunk);
        rest = tail;
    }
    out
}

/// Starts a message: writes the header with a size to be patched by [`finish`].
pub fn begin(minor: u8, little_endian: bool, t: MsgType) -> Encoder {
    let mut e = Encoder::new(little_endian);
    e.raw(MAGIC);
    e.raw(&[1, minor, u8::from(little_endian), t as u8]);
    e.ulong(0);
    e
}

pub fn finish(mut e: Encoder) -> Vec<u8> {
    let size = u32::try_from(e.position() - HEADER_LEN).unwrap_or(u32::MAX);
    e.patch_ulong(8, size);
    e.into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceContext {
    pub id: u32,
    pub data: Vec<u8>,
}

fn read_contexts(d: &mut Decoder) -> Result<Vec<ServiceContext>> {
    let n = d.ulong()?;
    let mut v = Vec::new();
    for _ in 0..n {
        let id = d.ulong()?;
        v.push(ServiceContext {
            id,
            data: d.octets()?.to_vec(),
        });
    }
    Ok(v)
}

fn write_contexts(e: &mut Encoder, v: &[ServiceContext]) {
    e.ulong(u32::try_from(v.len()).unwrap_or(u32::MAX));
    for c in v {
        e.ulong(c.id);
        e.octets(&c.data);
    }
}

/// Reads a 1.2 `TargetAddress`. Only `KeyAddr` (disposition 0) is supported:
/// it is the only form FileMaker uses (NET-01 B-19).
fn read_target(d: &mut Decoder) -> Result<Vec<u8>> {
    match d.ushort()? {
        0 => Ok(d.octets()?.to_vec()),
        _ => Err(Error("only KeyAddr target addressing is supported")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeader {
    pub request_id: u32,
    pub response_expected: bool,
    pub object_key: Vec<u8>,
    pub operation: String,
    pub service_contexts: Vec<ServiceContext>,
}

/// Parses a Request header; the decoder returned is positioned at the arguments.
pub fn parse_request(msg: &Message) -> Result<(RequestHeader, Decoder<'_>)> {
    let mut d = msg.decoder();
    let minor = msg.header.minor;
    let h = if minor >= 2 {
        let request_id = d.ulong()?;
        let flags = d.octet()?;
        d.take(3)?;
        let object_key = read_target(&mut d)?;
        let operation = d.string()?;
        let service_contexts = read_contexts(&mut d)?;
        // The 1.2 body is 8-aligned; with no body the padding may be absent.
        d.align(8);
        RequestHeader {
            request_id,
            // SYNC_NONE / SYNC_WITH_TRANSPORT = 0: oneway.
            response_expected: flags & 1 == 1,
            object_key,
            operation,
            service_contexts,
        }
    } else {
        let service_contexts = read_contexts(&mut d)?;
        let request_id = d.ulong()?;
        let response_expected = d.boolean()?;
        if minor == 1 {
            d.take(3)?;
        }
        let object_key = d.octets()?.to_vec();
        let operation = d.string()?;
        d.octets()?; // requesting_principal
        RequestHeader {
            request_id,
            response_expected,
            object_key,
            operation,
            service_contexts,
        }
    };
    Ok((h, d))
}

/// Encodes a Request. `body` is CDR encoded relative to an 8-aligned origin; in
/// GIOP 1.2 it is placed at the next 8-aligned offset, in 1.0/1.1 directly after
/// the header (callers must then encode it relative to that offset).
pub fn encode_request(minor: u8, little_endian: bool, h: &RequestHeader, body: &[u8]) -> Vec<u8> {
    let mut e = begin(minor, little_endian, MsgType::Request);
    if minor >= 2 {
        e.ulong(h.request_id);
        e.octet(if h.response_expected { 3 } else { 0 });
        e.raw(&[0; 3]);
        e.ushort(0);
        e.octets(&h.object_key);
        e.string(&h.operation);
        write_contexts(&mut e, &h.service_contexts);
        if !body.is_empty() {
            e.align(8);
        }
    } else {
        write_contexts(&mut e, &h.service_contexts);
        e.ulong(h.request_id);
        e.boolean(h.response_expected);
        if minor == 1 {
            e.raw(&[0; 3]);
        }
        e.octets(&h.object_key);
        e.string(&h.operation);
        e.octets(&[]);
    }
    e.raw(body);
    finish(e)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyHeader {
    pub request_id: u32,
    pub reply_status: u32,
    pub service_contexts: Vec<ServiceContext>,
}

pub fn parse_reply(msg: &Message) -> Result<(ReplyHeader, Decoder<'_>)> {
    let mut d = msg.decoder();
    let h = if msg.header.minor >= 2 {
        let request_id = d.ulong()?;
        let reply_status = d.ulong()?;
        let service_contexts = read_contexts(&mut d)?;
        d.align(8);
        ReplyHeader {
            request_id,
            reply_status,
            service_contexts,
        }
    } else {
        let service_contexts = read_contexts(&mut d)?;
        ReplyHeader {
            request_id: d.ulong()?,
            reply_status: d.ulong()?,
            service_contexts,
        }
    };
    Ok((h, d))
}

/// Encodes a little-endian Reply with no service context.
///
/// With an empty context list the body always starts at offset 24, which is
/// 8-aligned, so `body` may be CDR encoded on its own from offset 0.
pub fn encode_reply(minor: u8, request_id: u32, reply_status: u32, body: &[u8]) -> Vec<u8> {
    let mut e = begin(minor, true, MsgType::Reply);
    if minor >= 2 {
        e.ulong(request_id);
        e.ulong(reply_status);
        e.ulong(0);
    } else {
        e.ulong(0);
        e.ulong(request_id);
        e.ulong(reply_status);
    }
    debug_assert_eq!(e.position(), 24);
    e.raw(body);
    finish(e)
}

/// Body of a system exception (§9.3.5.2 / standard exception encoding).
pub fn system_exception_body(repo_id: &str, minor_code: u32, completed: u32) -> Vec<u8> {
    let mut e = Encoder::new(true);
    e.string(repo_id);
    e.ulong(minor_code);
    e.ulong(completed);
    e.into_bytes()
}

/// Parses a LocateRequest: returns the request_id and object key.
pub fn parse_locate_request(msg: &Message) -> Result<(u32, Vec<u8>)> {
    let mut d = msg.decoder();
    let id = d.ulong()?;
    let key = if msg.header.minor >= 2 {
        read_target(&mut d)?
    } else {
        d.octets()?.to_vec()
    };
    Ok((id, key))
}

pub fn encode_locate_request(minor: u8, request_id: u32, key: &[u8]) -> Vec<u8> {
    let mut e = begin(minor, true, MsgType::LocateRequest);
    e.ulong(request_id);
    if minor >= 2 {
        e.ushort(0);
    }
    e.octets(key);
    finish(e)
}

pub fn encode_locate_reply(minor: u8, request_id: u32, status: u32) -> Vec<u8> {
    let mut e = begin(minor, true, MsgType::LocateReply);
    e.ulong(request_id);
    e.ulong(status);
    finish(e)
}

pub fn encode_close_connection(minor: u8) -> Vec<u8> {
    finish(begin(minor, true, MsgType::CloseConnection))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("{e}")))
            .collect()
    }

    fn read(b: &[u8]) -> Message {
        read_message(&mut &b[..], 1 << 20)
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("eof"))
    }

    const PROBE_KEY: &[u8] = b"BCPROBE-nonexistent-key";
    const NOT_EXIST: &str = "IDL:omg.org/CORBA/OBJECT_NOT_EXIST:1.0";

    // NET-01 V-1 (request) — GIOP 1.2 LE, unknown key, `_non_existent`.
    const V1_REQ: &str = "47494f50 01020100 40000000 01000000 03000000 00000000
        17000000 424350524f42452d6e6f6e6578697374656e742d6b6579 00
        0e000000 5f6e6f6e5f6578697374656e7400 0000 00000000";

    #[test]
    fn header_checks() {
        let ok = |b: &[u8]| Header::parse(b.try_into().unwrap_or_else(|_| panic!("len")));
        assert!(ok(&hex("47494f50 01020100 40000000")).is_some());
        assert!(ok(&hex("47494f50 01090100 40000000")).is_none()); // V-11
        assert!(ok(&hex("47494f50 02000100 40000000")).is_none()); // V-11c
        assert!(ok(&hex("47494f50 01020163 08000000")).is_none()); // V-8
        assert!(ok(&[0; 12]).is_none()); // V-2
        assert!(ok(&hex("16030101 74010001 70030300")).is_none()); // TLS, V-20
        let h = ok(&hex("47494f50 01020005 00000001")).unwrap_or_else(|| panic!());
        assert_eq!(
            (h.little_endian, h.size, h.msg_type),
            (false, 1, MsgType::CloseConnection)
        );
    }

    #[test]
    fn v1_request_parses_and_reply_matches() {
        let m = read(&hex(V1_REQ));
        let (h, d) = parse_request(&m).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(h.request_id, 1);
        assert!(h.response_expected);
        assert_eq!(h.object_key, PROBE_KEY);
        assert_eq!(h.operation, "_non_existent");
        assert_eq!(d.remaining(), 0);
        // Re-encoding gives the same bytes.
        assert_eq!(encode_request(2, true, &h, &[]), hex(V1_REQ));

        let body = system_exception_body(NOT_EXIST, 0x4F4D_0001, COMPLETED_NO);
        let reply = encode_reply(2, 1, REPLY_SYSTEM_EXCEPTION, &body);
        // Same as the V-1 reply with a zero padding byte (B-11c).
        let expect = "47494f50 01020101 40000000 01000000 02000000 00000000
            27000000 49444c3a6f6d672e6f72672f434f5242412f4f424a4543545f4e4f545f45584953543a312e3000
            00 01004d4f 01000000";
        assert_eq!(reply, hex(expect));
    }

    #[test]
    fn v1b_big_endian_request() {
        let h = RequestHeader {
            request_id: 1,
            response_expected: true,
            object_key: PROBE_KEY.to_vec(),
            operation: "_non_existent".into(),
            service_contexts: vec![],
        };
        let be = encode_request(2, false, &h, &[]);
        assert_eq!(&be[4..12], &hex("01020000 00000040")[..]);
        let m = read(&be);
        assert_eq!(parse_request(&m).map(|r| r.0), Ok(h));
    }

    #[test]
    fn v5a_v5b_old_versions() {
        let h = RequestHeader {
            request_id: 1,
            response_expected: true,
            object_key: PROBE_KEY.to_vec(),
            operation: "_non_existent".into(),
            service_contexts: vec![],
        };
        for minor in [0u8, 1] {
            let req = encode_request(minor, true, &h, &[]);
            // Both are 64-byte bodies (V-5a, V-5b).
            assert_eq!(
                &req[..12],
                &hex(&format!("47494f50 010{minor}0100 40000000"))[..]
            );
            let m = read(&req);
            assert_eq!(parse_request(&m).map(|r| r.0), Ok(h.clone()));
            let body = system_exception_body(NOT_EXIST, 0x4F4D_0001, COMPLETED_NO);
            let reply = encode_reply(minor, 1, REPLY_SYSTEM_EXCEPTION, &body);
            let expect = format!(
                "47494f50 010{minor}0101 40000000 00000000 01000000 02000000
                27000000 49444c3a6f6d672e6f72672f434f5242412f4f424a4543545f4e4f545f45584953543a312e3000
                00 01004d4f 01000000"
            );
            assert_eq!(reply, hex(&expect));
            let (rh, _) = parse_reply(&read(&reply)).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!((rh.request_id, rh.reply_status), (1, 2));
        }
    }

    #[test]
    fn v5_locate() {
        let req = encode_locate_request(2, 1, PROBE_KEY);
        let mut expect = hex("47494f50 01020103 23000000 01000000 0000 0000 17000000");
        expect.extend_from_slice(PROBE_KEY);
        assert_eq!(req, expect);
        assert_eq!(
            parse_locate_request(&read(&req)),
            Ok((1, PROBE_KEY.to_vec()))
        );
        assert_eq!(
            encode_locate_reply(2, 1, LOCATE_UNKNOWN_OBJECT),
            hex("47494f50 01020104 08000000 01000000 00000000")
        );
    }

    #[test]
    fn close_connection_v17() {
        assert_eq!(
            encode_close_connection(0),
            hex("47494f50 01000105 00000000")
        );
    }

    #[test]
    fn fragments_are_joined_v24_layout() {
        // A 1.2 Reply in two parts, as in NET-01 V-24: first part flags 03,
        // then a Fragment (type 7) whose body starts with the request_id.
        let whole = encode_reply(2, 14, 0, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let mut first = whole[..24 + 8].to_vec();
        first[6] = 3;
        first[8..12].copy_from_slice(&20u32.to_le_bytes());
        let frag = hex("47494f50 01020107 06000000 0e000000 090a");
        let stream = [first, frag].concat();
        let m = read(&stream);
        assert_eq!(m.data, whole);
        assert!(!m.header.more_fragments);
    }

    #[test]
    fn replies_are_fragmented_v24_layout() {
        // Body: 12 octets of reply header + 10 of data = 22; parts of 20,
        // rounded down to 16.
        let whole = encode_reply(2, 14, 0, &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        let out = fragment(&whole, 20);
        assert_eq!(&out[4..12], &hex("01020301 10000000")[..]);
        let frag = hex("47494f50 01020107 0a000000 0e000000 05060708090a");
        assert_eq!(&out[12 + 16..], &frag[..]);
        assert_eq!(read(&out).data, whole);
        // Several fragments, 1.1 (no request_id in Fragments), big-endian.
        let mut e = begin(1, false, MsgType::Reply);
        e.raw(&(0u8..100).collect::<Vec<_>>());
        let big = finish(e);
        let out = fragment(&big, 33);
        assert_eq!(out.len(), big.len() + 12 * 3);
        assert_eq!(read(&out).data, big);
        // Fits, or GIOP 1.0: unchanged.
        assert_eq!(fragment(&whole, 64), whole);
        let old = encode_reply(0, 1, 0, &[0; 40]);
        assert_eq!(fragment(&old, 8), old);
    }

    #[test]
    fn short_and_bad_input() {
        // Partial header then EOF: nothing to process.
        assert!(matches!(
            read_message(&mut &hex("47494f50 0102")[..], 100),
            Ok(None)
        ));
        // Body shorter than announced.
        assert!(read_message(&mut &hex("47494f50 01020100 08000000 00")[..], 100).is_err());
        // Over the size bound.
        assert!(read_message(&mut &hex("47494f50 01020100 ffffff7f")[..], 100).is_err());
        // Stray Fragment.
        assert!(read_message(&mut &hex("47494f50 01020107 04000000 01000000")[..], 100).is_err());
    }
}

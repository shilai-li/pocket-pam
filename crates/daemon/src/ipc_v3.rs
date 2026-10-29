//! IPC v3, daemon side (docs/protocol_v2.md §3).
//!
//! The strict frame codec, checked against `tests/vectors/ipc_v3.json` by
//! `tests/ipc_v3_vectors.rs`. The v1 server in `server.rs` is unchanged.

pub const HEADER_LEN: usize = 26;
pub const MAX_FRAME: usize = 608;

/// Which side sent the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// GREETING, NOTICE, PREPARED, RESULT.
    DaemonToShim,
    /// BEGIN, COMMIT, ABORT.
    ShimToDaemon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    Begin = 0x01,
    Notice = 0x02,
    Prepared = 0x03,
    Commit = 0x04,
    Abort = 0x05,
    Result = 0x06,
    Greeting = 0x07,
}

/// A decoded frame. Fields that a type does not carry are empty or zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub frame_type: FrameType,
    pub ipc_id: [u8; 16],
    pub user: Vec<u8>,
    pub service: Vec<u8>,
    pub ruser: Vec<u8>,
    pub status: u8,
    pub reason: u8,
    pub msg: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcV3Error {
    Truncated,
    BadMagic,
    BadVersion,
    BadType,
    BadFlags,
    BadIpcId,
    BodyTooLong,
    BadLength,
    BadFieldLength,
    BadUtf8,
    BadCharacters,
    NotImplemented,
}

impl IpcV3Error {
    /// The error class used by the vectors.
    pub fn code(&self) -> &'static str {
        match self {
            IpcV3Error::Truncated => "truncated",
            IpcV3Error::BadMagic => "bad_magic",
            IpcV3Error::BadVersion => "bad_version",
            IpcV3Error::BadType => "bad_type",
            IpcV3Error::BadFlags => "bad_flags",
            IpcV3Error::BadIpcId => "bad_ipc_id",
            IpcV3Error::BodyTooLong => "body_too_long",
            IpcV3Error::BadLength => "bad_length",
            IpcV3Error::BadFieldLength => "bad_field_length",
            IpcV3Error::BadUtf8 => "bad_utf8",
            IpcV3Error::BadCharacters => "bad_characters",
            IpcV3Error::NotImplemented => "not_implemented",
        }
    }
}

const MAGIC: &[u8; 4] = b"PPAM";
const VERSION: u8 = 0x03;

impl FrameType {
    fn from_byte(b: u8) -> Option<FrameType> {
        Some(match b {
            0x01 => FrameType::Begin,
            0x02 => FrameType::Notice,
            0x03 => FrameType::Prepared,
            0x04 => FrameType::Commit,
            0x05 => FrameType::Abort,
            0x06 => FrameType::Result,
            0x07 => FrameType::Greeting,
            _ => return None,
        })
    }

    fn max_body(self) -> usize {
        match self {
            FrameType::Begin => 582,
            FrameType::Notice => 258,
            FrameType::Result => 260,
            _ => 0,
        }
    }

    fn direction(self) -> Direction {
        match self {
            FrameType::Begin | FrameType::Commit | FrameType::Abort => Direction::ShimToDaemon,
            _ => Direction::DaemonToShim,
        }
    }
}

/// §3.3: user, service, and ruser contain no C0, DEL, or C1 characters.
fn identity_char_ok(c: char) -> bool {
    let cp = c as u32;
    !(cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp))
}

/// Length, then UTF-8 (the whole field), then characters (§3.3).
pub fn validate_identity(value: &[u8], min: usize, max: usize) -> Result<(), IpcV3Error> {
    if value.len() < min || value.len() > max {
        return Err(IpcV3Error::BadFieldLength);
    }
    let text = std::str::from_utf8(value).map_err(|_| IpcV3Error::BadUtf8)?;
    if text.chars().all(identity_char_ok) {
        Ok(())
    } else {
        Err(IpcV3Error::BadCharacters)
    }
}

fn validate_msg(msg: &[u8]) -> Result<(), IpcV3Error> {
    if msg.len() > 256 {
        return Err(IpcV3Error::BadFieldLength);
    }
    std::str::from_utf8(msg).map(|_| ()).map_err(|_| IpcV3Error::BadUtf8)
}

fn be16(b: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([b[0], b[1]]))
}

/// The header checks, in §3.3 order: length, magic, version, type for the
/// direction, flags, the ipc_id rule (with `expected_id`, the connection's
/// ipc_id, before the body length), and the body length maximum.
/// Returns the type and the body length.
pub fn decode_header(buf: &[u8], dir: Direction, expected_id: Option<&[u8; 16]>) -> Result<(FrameType, usize), IpcV3Error> {
    if buf.len() < HEADER_LEN {
        return Err(IpcV3Error::Truncated);
    }
    if &buf[0..4] != MAGIC {
        return Err(IpcV3Error::BadMagic);
    }
    if buf[4] != VERSION {
        return Err(IpcV3Error::BadVersion);
    }
    let frame_type = FrameType::from_byte(buf[5])
        .filter(|t| t.direction() == dir)
        .ok_or(IpcV3Error::BadType)?;
    if buf[6] != 0 || buf[7] != 0 {
        return Err(IpcV3Error::BadFlags);
    }
    let id = &buf[8..24];
    let zero = id.iter().all(|&b| b == 0);
    if (frame_type == FrameType::Greeting) != zero {
        return Err(IpcV3Error::BadIpcId);
    }
    if let Some(expected) = expected_id {
        if frame_type != FrameType::Greeting && id != expected {
            return Err(IpcV3Error::BadIpcId);
        }
    }
    let body_len = be16(&buf[24..26]);
    if body_len > frame_type.max_body() {
        return Err(IpcV3Error::BodyTooLong);
    }
    Ok((frame_type, body_len))
}

/// Strictly decodes one frame from the start of `buf` (§3.2-§3.3).
/// Returns the frame and the number of bytes it used.
pub fn decode_frame(buf: &[u8], dir: Direction) -> Result<(Frame, usize), IpcV3Error> {
    let (frame_type, body_len) = decode_header(buf, dir, None)?;
    if buf.len() < HEADER_LEN + body_len {
        return Err(IpcV3Error::Truncated);
    }
    let body = &buf[HEADER_LEN..HEADER_LEN + body_len];
    let mut ipc_id = [0u8; 16];
    ipc_id.copy_from_slice(&buf[8..24]);
    let mut frame = Frame {
        frame_type,
        ipc_id,
        user: Vec::new(),
        service: Vec::new(),
        ruser: Vec::new(),
        status: 0,
        reason: 0,
        msg: Vec::new(),
    };
    match frame_type {
        FrameType::Begin => {
            if body.len() < 6 {
                return Err(IpcV3Error::BadLength);
            }
            let (ul, sl, rl) = (be16(&body[0..2]), be16(&body[2..4]), be16(&body[4..6]));
            if 6 + ul + sl + rl != body.len() {
                return Err(IpcV3Error::BadLength);
            }
            let user = &body[6..6 + ul];
            let service = &body[6 + ul..6 + ul + sl];
            let ruser = &body[6 + ul + sl..];
            validate_identity(user, 1, 256)?;
            validate_identity(service, 1, 64)?;
            if rl > 0 {
                validate_identity(ruser, 1, 256)?;
            }
            frame.user = user.to_vec();
            frame.service = service.to_vec();
            frame.ruser = ruser.to_vec();
        }
        FrameType::Notice => {
            if body.len() < 2 {
                return Err(IpcV3Error::BadLength);
            }
            if 2 + be16(&body[0..2]) != body.len() {
                return Err(IpcV3Error::BadLength);
            }
            validate_msg(&body[2..])?;
            frame.msg = body[2..].to_vec();
        }
        FrameType::Result => {
            if body.len() < 4 {
                return Err(IpcV3Error::BadLength);
            }
            if 4 + be16(&body[2..4]) != body.len() {
                return Err(IpcV3Error::BadLength);
            }
            validate_msg(&body[4..])?;
            frame.status = body[0];
            frame.reason = body[1];
            frame.msg = body[4..].to_vec();
        }
        _ => {}
    }
    Ok((frame, HEADER_LEN + body_len))
}

/// Encodes any frame type (the daemon sends GREETING, NOTICE, PREPARED,
/// RESULT). Refuses a frame the decoder would refuse.
pub fn encode_frame(frame: &Frame) -> Result<Vec<u8>, IpcV3Error> {
    let mut body = Vec::new();
    match frame.frame_type {
        FrameType::Begin => {
            for field in [&frame.user, &frame.service, &frame.ruser] {
                let len = u16::try_from(field.len()).map_err(|_| IpcV3Error::BodyTooLong)?;
                body.extend_from_slice(&len.to_be_bytes());
            }
            body.extend_from_slice(&frame.user);
            body.extend_from_slice(&frame.service);
            body.extend_from_slice(&frame.ruser);
        }
        FrameType::Notice => {
            let len = u16::try_from(frame.msg.len()).map_err(|_| IpcV3Error::BodyTooLong)?;
            body.extend_from_slice(&len.to_be_bytes());
            body.extend_from_slice(&frame.msg);
        }
        FrameType::Result => {
            let len = u16::try_from(frame.msg.len()).map_err(|_| IpcV3Error::BodyTooLong)?;
            body.extend_from_slice(&[frame.status, frame.reason]);
            body.extend_from_slice(&len.to_be_bytes());
            body.extend_from_slice(&frame.msg);
        }
        _ => {}
    }
    let body_len = u16::try_from(body.len()).map_err(|_| IpcV3Error::BodyTooLong)?;
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&[VERSION, frame.frame_type as u8, 0, 0]);
    out.extend_from_slice(&frame.ipc_id);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(&body);
    decode_frame(&out, frame.frame_type.direction())?;
    Ok(out)
}

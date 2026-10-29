//! Transport helper socket, docs/protocol_v2.md §9.1: the frame codec used by
//! the daemon and by `pocket-pam-transport`, checked against
//! `tests/vectors/transport_v2.json` by `tests/transport_frames.rs`.

/// Frame types. `Opened`, `Data`, and `Closed` go from the helper to the
/// daemon; the others from the daemon to the helper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportType {
    Opened,
    Data,
    Closed,
    Send,
    Close,
    Ready,
    Want,
}

/// One decoded frame. `body` is the raw body: the kind, reason, or want byte,
/// or one Noise message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportFrame {
    pub frame_type: TransportType,
    pub conn: u32,
    pub body: Vec<u8>,
}

/// Decoder errors, named by the vector error classes, in check order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportCodecError {
    /// More bytes are needed (header or body); fatal only at EOF.
    Incomplete,
    BadType,
    /// `conn` 0 on a per-connection type, or non-zero on `WANT`.
    BadConn,
    BadLength,
    BadValue,
    NotImplemented,
}

impl TransportCodecError {
    /// The vector error class.
    pub fn class(&self) -> &'static str {
        match self {
            TransportCodecError::Incomplete => "incomplete",
            TransportCodecError::BadType => "bad_type",
            TransportCodecError::BadConn => "bad_conn",
            TransportCodecError::BadLength => "bad_length",
            TransportCodecError::BadValue => "bad_value",
            TransportCodecError::NotImplemented => "not_implemented",
        }
    }
}

pub const HEADER_LEN: usize = 7;
/// The largest Noise message (§5.1).
pub const MAX_MESSAGE: usize = 16400;

impl TransportType {
    fn byte(self) -> u8 {
        match self {
            TransportType::Opened => 0x01,
            TransportType::Data => 0x02,
            TransportType::Closed => 0x03,
            TransportType::Send => 0x81,
            TransportType::Close => 0x82,
            TransportType::Ready => 0x83,
            TransportType::Want => 0x84,
        }
    }

    fn from_byte(b: u8) -> Option<TransportType> {
        Some(match b {
            0x01 => TransportType::Opened,
            0x02 => TransportType::Data,
            0x03 => TransportType::Closed,
            0x81 => TransportType::Send,
            0x82 => TransportType::Close,
            0x83 => TransportType::Ready,
            0x84 => TransportType::Want,
            _ => return None,
        })
    }

    fn is_from_helper(self) -> bool {
        matches!(self, TransportType::Opened | TransportType::Data | TransportType::Closed)
    }

    /// The allowed body lengths.
    fn len_bounds(self) -> (usize, usize) {
        match self {
            TransportType::Data | TransportType::Send => (1, MAX_MESSAGE),
            TransportType::Close | TransportType::Ready => (0, 0),
            TransportType::Opened | TransportType::Closed | TransportType::Want => (1, 1),
        }
    }
}

/// The body value checks (the last step).
fn check_value(t: TransportType, body: &[u8]) -> Result<(), TransportCodecError> {
    let ok = match t {
        TransportType::Opened => matches!(body[0], 1 | 2), // 1 TCP, 2 Bluetooth LE (§9.1, §9.3)
        TransportType::Closed => (1..=4).contains(&body[0]),
        TransportType::Want => body[0] <= 1,
        _ => true,
    };
    if ok {
        Ok(())
    } else {
        Err(TransportCodecError::BadValue)
    }
}

/// Decodes one frame from the start of `buf`, as received by the daemon
/// (`from_helper` true) or by the helper. Checks, in order: a complete
/// header, a known type for the direction, the conn rule (0 for `WANT`,
/// non-zero otherwise), `len` within the type's bound (before the body is
/// read), the complete body, then the body's value. Returns the frame and
/// the bytes used; bytes after it are left for the next call.
pub fn decode_transport_frame(buf: &[u8], from_helper: bool) -> Result<(TransportFrame, usize), TransportCodecError> {
    if buf.len() < HEADER_LEN {
        return Err(TransportCodecError::Incomplete);
    }
    let frame_type = TransportType::from_byte(buf[0])
        .filter(|t| t.is_from_helper() == from_helper)
        .ok_or(TransportCodecError::BadType)?;
    let conn = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    if (conn == 0) != (frame_type == TransportType::Want) {
        return Err(TransportCodecError::BadConn);
    }
    let len = usize::from(u16::from_be_bytes([buf[5], buf[6]]));
    let (lo, hi) = frame_type.len_bounds();
    if len < lo || len > hi {
        return Err(TransportCodecError::BadLength);
    }
    if buf.len() < HEADER_LEN + len {
        return Err(TransportCodecError::Incomplete);
    }
    let body = &buf[HEADER_LEN..HEADER_LEN + len];
    check_value(frame_type, body)?;
    Ok((TransportFrame { frame_type, conn, body: body.to_vec() }, HEADER_LEN + len))
}

/// Encodes one frame; refuses a frame the decoder would refuse.
pub fn encode_transport_frame(frame: &TransportFrame) -> Result<Vec<u8>, TransportCodecError> {
    if (frame.conn == 0) != (frame.frame_type == TransportType::Want) {
        return Err(TransportCodecError::BadConn);
    }
    let (lo, hi) = frame.frame_type.len_bounds();
    if frame.body.len() < lo || frame.body.len() > hi {
        return Err(TransportCodecError::BadLength);
    }
    check_value(frame.frame_type, &frame.body)?;
    let mut out = Vec::with_capacity(HEADER_LEN + frame.body.len());
    out.push(frame.frame_type.byte());
    out.extend_from_slice(&frame.conn.to_be_bytes());
    out.extend_from_slice(&(frame.body.len() as u16).to_be_bytes());
    out.extend_from_slice(&frame.body);
    Ok(out)
}

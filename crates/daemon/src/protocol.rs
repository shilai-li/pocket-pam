#![allow(deprecated)]
use thiserror::Error;

pub const MAGIC: &[u8; 4] = b"PPAM";
pub const PROTOCOL_VERSION: u8 = 0x01;
pub const OP_AUTHENTICATE: u8 = 0x01;

pub const REQ_HEADER_SIZE: usize = 28;
pub const RESP_HEADER_SIZE: usize = 26;

pub const MAX_USER_LEN: usize = 256;
pub const MAX_SERVICE_LEN: usize = 64;
pub const MAX_MSG_LEN: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StatusCode {
    Approved = 0x00,
    Denied = 0x01,
    Unavailable = 0x02,
    NoEnrollment = 0x03,
    Internal = 0x04,
}

impl StatusCode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(StatusCode::Approved),
            0x01 => Some(StatusCode::Denied),
            0x02 => Some(StatusCode::Unavailable),
            0x03 => Some(StatusCode::NoEnrollment),
            0x04 => Some(StatusCode::Internal),
            _ => None,
        }
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn name(self) -> &'static str {
        match self {
            StatusCode::Approved => "APPROVED",
            StatusCode::Denied => "DENIED",
            StatusCode::Unavailable => "UNAVAILABLE",
            StatusCode::NoEnrollment => "NO_ENROLLMENT",
            StatusCode::Internal => "INTERNAL",
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("frame too short: {0} bytes, expected at least {1}")]
    FrameTooShort(usize, usize),

    #[error("invalid magic bytes")]
    InvalidMagic,

    #[error("unsupported protocol version: 0x{0:02x}")]
    UnsupportedVersion(u8),

    #[error("unsupported operation: 0x{0:02x}")]
    UnsupportedOp(u8),

    #[error("reserved flags must be zero, received 0x{0:04x}")]
    NonzeroReservedFlags(u16),

    #[error("field '{0}' must not be empty")]
    EmptyField(&'static str),

    #[error("user length {0} exceeds maximum of {MAX_USER_LEN}")]
    UserTooLong(usize),

    #[error("service length {0} exceeds maximum of {MAX_SERVICE_LEN}")]
    ServiceTooLong(usize),

    #[error("message length {0} exceeds maximum of {MAX_MSG_LEN}")]
    MsgTooLong(usize),

    #[error("incomplete payload: expected {expected} bytes, received {actual}")]
    IncompletePayload { expected: usize, actual: usize },

    #[error("trailing data: expected {expected} bytes, received {actual}")]
    TrailingData { expected: usize, actual: usize },

    #[error("field '{0}' contains invalid UTF-8")]
    InvalidUtf8(&'static str),

    #[error("unknown status code: 0x{0:02x}")]
    UnknownStatus(u8),
}

/// Legacy v1 inbound IPC request from the PAM module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcRequest {
    pub version: u8,
    pub op: u8,
    pub flags: u16,
    pub req_id: [u8; 16],
    pub user: String,
    pub service: String,
}

impl IpcRequest {
    pub fn new(req_id: [u8; 16], user: impl Into<String>, service: impl Into<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            op: OP_AUTHENTICATE,
            flags: 0,
            req_id,
            user: user.into(),
            service: service.into(),
        }
    }

    /// Parses a raw IPC request frame according to docs/protocol.md §1.1.
    pub fn parse(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < REQ_HEADER_SIZE {
            return Err(ProtocolError::FrameTooShort(bytes.len(), REQ_HEADER_SIZE));
        }

        if &bytes[0..4] != MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }

        let version = bytes[4];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let op = bytes[5];
        if op != OP_AUTHENTICATE {
            return Err(ProtocolError::UnsupportedOp(op));
        }

        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(ProtocolError::NonzeroReservedFlags(flags));
        }

        let mut req_id = [0u8; 16];
        req_id.copy_from_slice(&bytes[8..24]);

        let user_len = u16::from_be_bytes([bytes[24], bytes[25]]) as usize;
        if user_len == 0 {
            return Err(ProtocolError::EmptyField("user"));
        }
        if user_len > MAX_USER_LEN {
            return Err(ProtocolError::UserTooLong(user_len));
        }

        let service_len = u16::from_be_bytes([bytes[26], bytes[27]]) as usize;
        if service_len == 0 {
            return Err(ProtocolError::EmptyField("service"));
        }
        if service_len > MAX_SERVICE_LEN {
            return Err(ProtocolError::ServiceTooLong(service_len));
        }

        let expected_len = REQ_HEADER_SIZE + user_len + service_len;
        if bytes.len() < expected_len {
            return Err(ProtocolError::IncompletePayload {
                expected: expected_len,
                actual: bytes.len(),
            });
        }
        if bytes.len() > expected_len {
            return Err(ProtocolError::TrailingData {
                expected: expected_len,
                actual: bytes.len(),
            });
        }

        let user_bytes = &bytes[28..28 + user_len];
        let user = std::str::from_utf8(user_bytes)
            .map_err(|_| ProtocolError::InvalidUtf8("user"))?
            .to_string();

        let service_bytes = &bytes[28 + user_len..expected_len];
        let service = std::str::from_utf8(service_bytes)
            .map_err(|_| ProtocolError::InvalidUtf8("service"))?
            .to_string();

        Ok(Self {
            version,
            op,
            flags,
            req_id,
            user,
            service,
        })
    }

    /// Encodes the request frame into bytes.
    pub fn encode(&self) -> Vec<u8> {
        let user_bytes = self.user.as_bytes();
        let service_bytes = self.service.as_bytes();
        let mut buf = Vec::with_capacity(REQ_HEADER_SIZE + user_bytes.len() + service_bytes.len());
        buf.extend_from_slice(MAGIC);
        buf.push(self.version);
        buf.push(self.op);
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(&self.req_id);
        buf.extend_from_slice(&(user_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(&(service_bytes.len() as u16).to_be_bytes());
        buf.extend_from_slice(user_bytes);
        buf.extend_from_slice(service_bytes);
        buf
    }

    /// Helper to attempt extracting req_id from a frame that might be partially malformed.
    pub fn try_extract_req_id(bytes: &[u8]) -> Option<[u8; 16]> {
        if bytes.len() >= 24 {
            let mut req_id = [0u8; 16];
            req_id.copy_from_slice(&bytes[8..24]);
            Some(req_id)
        } else {
            None
        }
    }
}

/// Legacy v1 outbound IPC response from the daemon to the PAM module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcResponse {
    pub version: u8,
    pub status: StatusCode,
    pub flags: u16,
    pub req_id: [u8; 16],
    pub msg: String,
}

impl IpcResponse {
    pub fn new(status: StatusCode, req_id: [u8; 16], msg: impl Into<String>) -> Self {
        Self {
            version: PROTOCOL_VERSION,
            status,
            flags: 0,
            req_id,
            msg: msg.into(),
        }
    }

    pub fn approved(req_id: [u8; 16], msg: impl Into<String>) -> Self {
        Self::new(StatusCode::Approved, req_id, msg)
    }

    pub fn denied(req_id: [u8; 16], msg: impl Into<String>) -> Self {
        Self::new(StatusCode::Denied, req_id, msg)
    }

    pub fn unavailable(req_id: [u8; 16], msg: impl Into<String>) -> Self {
        Self::new(StatusCode::Unavailable, req_id, msg)
    }

    pub fn no_enrollment(req_id: [u8; 16], msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NoEnrollment, req_id, msg)
    }

    pub fn internal(req_id: [u8; 16], msg: impl Into<String>) -> Self {
        Self::new(StatusCode::Internal, req_id, msg)
    }

    /// Parses raw bytes into an IpcResponse per docs/protocol.md §1.2.
    pub fn parse(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < RESP_HEADER_SIZE {
            return Err(ProtocolError::FrameTooShort(bytes.len(), RESP_HEADER_SIZE));
        }

        if &bytes[0..4] != MAGIC {
            return Err(ProtocolError::InvalidMagic);
        }

        let version = bytes[4];
        if version != PROTOCOL_VERSION {
            return Err(ProtocolError::UnsupportedVersion(version));
        }

        let status = StatusCode::from_u8(bytes[5]).ok_or(ProtocolError::UnknownStatus(bytes[5]))?;

        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        if flags != 0 {
            return Err(ProtocolError::NonzeroReservedFlags(flags));
        }

        let mut req_id = [0u8; 16];
        req_id.copy_from_slice(&bytes[8..24]);

        let msg_len = u16::from_be_bytes([bytes[24], bytes[25]]) as usize;
        if msg_len > MAX_MSG_LEN {
            return Err(ProtocolError::MsgTooLong(msg_len));
        }

        let expected_len = RESP_HEADER_SIZE + msg_len;
        if bytes.len() < expected_len {
            return Err(ProtocolError::IncompletePayload {
                expected: expected_len,
                actual: bytes.len(),
            });
        }
        if bytes.len() > expected_len {
            return Err(ProtocolError::TrailingData {
                expected: expected_len,
                actual: bytes.len(),
            });
        }

        let msg_bytes = &bytes[26..expected_len];
        let msg = std::str::from_utf8(msg_bytes)
            .map_err(|_| ProtocolError::InvalidUtf8("msg"))?
            .to_string();

        Ok(Self {
            version,
            status,
            flags,
            req_id,
            msg,
        })
    }

    /// Encodes the response frame into bytes, safely preserving UTF-8 character boundaries.
    pub fn encode(&self) -> Vec<u8> {
        let truncated = truncate_utf8(&self.msg, MAX_MSG_LEN);
        let msg_bytes = truncated.as_bytes();
        let msg_len = msg_bytes.len();
        let mut buf = Vec::with_capacity(RESP_HEADER_SIZE + msg_len);
        buf.extend_from_slice(MAGIC);
        buf.push(self.version);
        buf.push(self.status.to_u8());
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(&self.req_id);
        buf.extend_from_slice(&(msg_len as u16).to_be_bytes());
        buf.extend_from_slice(msg_bytes);
        buf
    }
}

/// Safely truncates a UTF-8 string slice to at most `max_bytes` without splitting code points.
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut boundary = max_bytes;
    while boundary > 0 && !s.is_char_boundary(boundary) {
        boundary -= 1;
    }
    &s[..boundary]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_encode_decode() {
        let req_id = [0x42; 16];
        let req = IpcRequest::new(req_id, "root", "sudo");
        let bytes = req.encode();

        assert_eq!(&bytes[0..4], b"PPAM");
        assert_eq!(bytes[4], 0x01); // version
        assert_eq!(bytes[5], 0x01); // op
        assert_eq!(&bytes[6..8], &[0x00, 0x00]); // flags
        assert_eq!(&bytes[8..24], &[0x42; 16]); // req_id
        assert_eq!(&bytes[24..26], &[0x00, 0x04]); // user_len = 4
        assert_eq!(&bytes[26..28], &[0x00, 0x04]); // service_len = 4
        assert_eq!(&bytes[28..32], b"root");
        assert_eq!(&bytes[32..36], b"sudo");

        let decoded = IpcRequest::parse(&bytes).unwrap();
        assert_eq!(req, decoded);
    }

    #[test]
    fn test_response_encode_decode() {
        let req_id = [0x55; 16];
        let resp = IpcResponse::approved(req_id, "Approved");
        let bytes = resp.encode();

        assert_eq!(&bytes[0..4], b"PPAM");
        assert_eq!(bytes[4], 0x01); // version
        assert_eq!(bytes[5], 0x00); // APPROVED
        assert_eq!(&bytes[6..8], &[0x00, 0x00]); // flags
        assert_eq!(&bytes[8..24], &[0x55; 16]); // req_id
        assert_eq!(&bytes[24..26], &[0x00, 0x08]); // msg_len = 8
        assert_eq!(&bytes[26..34], b"Approved");

        let decoded = IpcResponse::parse(&bytes).unwrap();
        assert_eq!(resp, decoded);
    }

    #[test]
    fn test_malformed_requests() {
        // Too short
        assert!(matches!(
            IpcRequest::parse(&[0u8; 10]),
            Err(ProtocolError::FrameTooShort(10, 28))
        ));

        // Wrong magic
        let mut buf = vec![0u8; 30];
        buf[0..4].copy_from_slice(b"NOPE");
        assert_eq!(IpcRequest::parse(&buf), Err(ProtocolError::InvalidMagic));

        // Oversized user length
        let mut valid_header = vec![0u8; 28];
        valid_header[0..4].copy_from_slice(MAGIC);
        valid_header[4] = PROTOCOL_VERSION;
        valid_header[5] = OP_AUTHENTICATE;
        valid_header[24..26].copy_from_slice(&300u16.to_be_bytes()); // > 256
        assert_eq!(
            IpcRequest::parse(&valid_header),
            Err(ProtocolError::UserTooLong(300))
        );

        let mut nonzero_flags = IpcRequest::new([1; 16], "alice", "sudo").encode();
        nonzero_flags[7] = 1;
        assert!(IpcRequest::parse(&nonzero_flags).is_err());

        let empty_user = IpcRequest::new([2; 16], "", "sudo").encode();
        assert!(IpcRequest::parse(&empty_user).is_err());

        let empty_service = IpcRequest::new([3; 16], "alice", "").encode();
        assert!(IpcRequest::parse(&empty_service).is_err());
    }

    #[test]
    fn test_utf8_truncation() {
        // Construct string with 255 ASCII bytes + 4-byte emoji (total 259 bytes)
        let mut long_msg = "a".repeat(255);
        long_msg.push('🦀'); // 4 bytes

        let resp = IpcResponse::internal([0x12; 16], &long_msg);
        let encoded = resp.encode();

        // Must successfully parse back without invalid UTF-8 error
        let parsed = IpcResponse::parse(&encoded).unwrap();
        assert_eq!(parsed.msg.len(), 255); // Emoji had to be dropped entirely because 255 + 4 > 256
        assert!(parsed.msg.chars().all(|c| c == 'a'));
    }
}

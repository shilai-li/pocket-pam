//! §5.1 framing of a peer's byte stream, as the helper reads it (§9.1):
//! `len:u16` then one Noise message. A `len` of 0 or above 16400 is refused
//! as soon as its two bytes arrive, before any byte of the message is
//! buffered; the framer never holds more than one partial message.

use crate::HelperError;

/// The largest Noise message on any session (§5.1).
pub const MAX_MESSAGE: usize = 16400;

/// What one peer may have read and not yet put in the queue toward the
/// daemon (§9.1: at most 64 KiB buffered per peer in each direction).
pub const PEER_INPUT: usize = 64 * 1024;
/// Each message also costs this much, so a flood of tiny messages is bounded.
pub const MESSAGE_OVERHEAD: usize = 64;
/// The most one wire byte can cost: a one-byte message takes 3 wire bytes
/// and costs 65, under 23 per byte.
const WORST_COST_PER_BYTE: usize = 23;

/// What a message of `len` bytes costs against its peer's input budget.
pub fn message_charge(len: usize) -> usize {
    len + MESSAGE_OVERHEAD
}

/// How many bytes may be read from a peer now, given what its earlier
/// messages still cost (`charged`) and what the framer holds (`buffered`),
/// so that whatever the read holds, the messages it completes stay within
/// [`PEER_INPUT`]. 0 means wait.
pub fn read_limit(charged: usize, buffered: usize) -> usize {
    PEER_INPUT.saturating_sub(charged + buffered + MESSAGE_OVERHEAD) / WORST_COST_PER_BYTE
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramingError {
    /// `len` 0 or above 16400: the connection closes with `CLOSED(4)`.
    OverCap,
}

pub struct PeerFramer {
    len_bytes: [u8; 2],
    len_have: usize,
    /// The current message's length, once its two length bytes are in.
    need: Option<usize>,
    message: Vec<u8>,
}

impl Default for PeerFramer {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerFramer {
    pub fn new() -> Self {
        PeerFramer { len_bytes: [0; 2], len_have: 0, need: None, message: Vec::new() }
    }

    /// Feeds bytes read from the peer; returns every message completed. On
    /// `OverCap` the connection must close; messages completed earlier in
    /// the same call are dropped with it.
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, FramingError> {
        let mut out = Vec::new();
        while !bytes.is_empty() {
            match self.need {
                None => {
                    self.len_bytes[self.len_have] = bytes[0];
                    self.len_have += 1;
                    bytes = &bytes[1..];
                    if self.len_have == 2 {
                        let len = usize::from(u16::from_be_bytes(self.len_bytes));
                        if len == 0 || len > MAX_MESSAGE {
                            return Err(FramingError::OverCap); // refused before any message byte
                        }
                        self.len_have = 0;
                        self.need = Some(len);
                        self.message = Vec::with_capacity(len);
                    }
                }
                Some(len) => {
                    let take = (len - self.message.len()).min(bytes.len());
                    self.message.extend_from_slice(&bytes[..take]);
                    bytes = &bytes[take..];
                    if self.message.len() == len {
                        out.push(std::mem::take(&mut self.message));
                        self.need = None;
                    }
                }
            }
        }
        Ok(out)
    }

    /// Bytes held for an incomplete length or message (at most 2 + 16400).
    pub fn buffered(&self) -> Result<usize, HelperError> {
        Ok(self.len_have + self.message.len())
    }
}

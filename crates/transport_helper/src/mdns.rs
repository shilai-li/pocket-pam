//! A minimal mDNS/DNS-SD querier's message handling (RFC 6762, RFC 6763), for
//! finding `_pocketpam._tcp.local` (docs/protocol_v2.md §9.2), without I/O.
//!
//! Only what the helper needs: PTR, SRV, A, and AAAA answers, with bounded
//! parsing of untrusted packets (name compression followed at most a fixed
//! number of times, every length checked). Instance names must be the
//! phone's 16 lowercase hex characters (§9.2); anything else is ignored.
//! TXT data is never read.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const SERVICE: &str = "_pocketpam._tcp.local";
pub const MDNS_PORT: u16 = 5353;
pub const MDNS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// A DNS message never exceeds this on the link (RFC 6762 §17).
pub const MAX_PACKET: usize = 9000;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_SRV: u16 = 33;
const TYPE_AAAA: u16 = 28;
const CLASS_IN: u16 = 1;
const MAX_POINTERS: usize = 16;
const MAX_NAME: usize = 255;

/// One useful record from a response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// `_pocketpam._tcp.local PTR <instance>._pocketpam._tcp.local`.
    Instance { instance: String, ttl: u32 },
    /// `<instance>._pocketpam._tcp.local SRV port target`.
    Srv { instance: String, port: u16, target: String, ttl: u32 },
    A { host: String, addr: Ipv4Addr, ttl: u32 },
    Aaaa { host: String, addr: Ipv6Addr, ttl: u32 },
}

/// Lower-case, dot-separated name from `msg` at `pos`; returns it and the
/// position after the name in the original stream.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => {
                return Some((name, end.unwrap_or(pos + 1)));
            }
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &b in label {
                    // Labels the helper cares about are ASCII; anything else
                    // cannot match the names it looks for.
                    name.push(if b.is_ascii_graphic() && b != b'.' { b.to_ascii_lowercase() as char } else { '?' });
                }
                if name.len() > MAX_NAME {
                    return None;
                }
                pos += 1 + len;
            }
            0xc0 => {
                let target = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
                end.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > MAX_POINTERS || target >= msg.len() {
                    return None;
                }
                pos = target;
            }
            _ => return None,
        }
    }
}

fn u16_at(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
}

fn u32_at(msg: &[u8], pos: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?, *msg.get(pos + 2)?, *msg.get(pos + 3)?]))
}

/// The instance label of `<label>._pocketpam._tcp.local` if it is the
/// phone's 16 lowercase hex characters.
pub fn instance_label(name: &str) -> Option<&str> {
    let label = name.strip_suffix(&format!(".{SERVICE}"))?;
    (label.len() == 16 && label.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))).then_some(label)
}

/// Every PTR, SRV, A, and AAAA record in a response; `None` if the packet
/// is malformed or is not a response. Records for other names are dropped.
pub fn parse_response(msg: &[u8]) -> Option<Vec<Record>> {
    if msg.len() < 12 || msg.len() > MAX_PACKET {
        return None;
    }
    let flags = u16_at(msg, 2)?;
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None; // a query, or an error response
    }
    let qd = usize::from(u16_at(msg, 4)?);
    let rr = usize::from(u16_at(msg, 6)?) + usize::from(u16_at(msg, 8)?) + usize::from(u16_at(msg, 10)?);
    let mut pos = 12;
    for _ in 0..qd {
        let (_, next) = read_name(msg, pos)?;
        pos = next + 4;
    }
    let mut out = Vec::new();
    for _ in 0..rr {
        let (name, next) = read_name(msg, pos)?;
        let rtype = u16_at(msg, next)?;
        let class = u16_at(msg, next + 2)? & 0x7fff; // top bit: cache flush
        let ttl = u32_at(msg, next + 4)?;
        let rdlen = usize::from(u16_at(msg, next + 8)?);
        let rdata = next + 10;
        let end = rdata.checked_add(rdlen)?;
        if end > msg.len() {
            return None;
        }
        pos = end;
        if class != CLASS_IN {
            continue;
        }
        match rtype {
            // A name inside RDATA must end exactly at RDLENGTH;
            // compression pointers may still point anywhere earlier.
            TYPE_PTR if name == SERVICE => {
                let (instance, name_end) = read_name(msg, rdata)?;
                if name_end != end {
                    return None;
                }
                if instance_label(&instance).is_some() {
                    out.push(Record::Instance { instance, ttl });
                }
            }
            TYPE_SRV if instance_label(&name).is_some() && rdlen >= 7 => {
                let port = u16_at(msg, rdata + 4)?;
                let (target, name_end) = read_name(msg, rdata + 6)?;
                if name_end != end {
                    return None;
                }
                out.push(Record::Srv { instance: name, port, target, ttl });
            }
            TYPE_A if rdlen == 4 => {
                let addr = Ipv4Addr::new(msg[rdata], msg[rdata + 1], msg[rdata + 2], msg[rdata + 3]);
                out.push(Record::A { host: name, addr, ttl });
            }
            TYPE_AAAA if rdlen == 16 => {
                let b: [u8; 16] = msg[rdata..rdata + 16].try_into().ok()?;
                out.push(Record::Aaaa { host: name, addr: Ipv6Addr::from(b), ttl });
            }
            _ => {}
        }
    }
    Some(out)
}

fn push_name(out: &mut Vec<u8>, name: &str) {
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// A query (ID 0, as RFC 6762 §18.1 requires for multicast) for the given
/// questions, each `(name, type)`.
pub fn query(questions: &[(&str, u16)]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0];
    out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    for (name, qtype) in questions {
        push_name(&mut out, name);
        out.extend_from_slice(&qtype.to_be_bytes());
        out.extend_from_slice(&CLASS_IN.to_be_bytes());
    }
    out
}

/// The browse query: PTR for the service.
pub fn browse_query() -> Vec<u8> {
    query(&[(SERVICE, TYPE_PTR)])
}

/// Resolving one instance: SRV for it (A and AAAA follow for its target).
pub fn resolve_query(instance: &str) -> Vec<u8> {
    query(&[(instance, TYPE_SRV)])
}

pub fn address_query(host: &str) -> Vec<u8> {
    query(&[(host, TYPE_A), (host, TYPE_AAAA)])
}

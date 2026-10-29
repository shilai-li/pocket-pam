//! `pocket-pam-transport`, docs/protocol_v2.md §9: unprivileged transport
//! helper logic and runtime. The helper is untrusted by the daemon; it holds
//! no keys and never inspects Noise messages.
//!
//! - [`side`]: the helper's end of `transport.sock` (§9.1).
//! - [`endpoints`]: which DNS-SD endpoints may be dialled (§9.2).
//! - [`dialer`]: when to dial them (§9.2).
//! - [`framing`]: §5.1 framing of a peer's byte stream (§9.1).
//! - [`ble`]: which Bluetooth LE devices to dial, and when to scan (§9.3).
//! - [`tailnet`]: the tailnet address rule, peer file, and route rule (§9.4).
//!
//! Tested by `tests/` (§15 T15).

pub mod ble;
pub mod ble_io;
pub mod bluez;
pub mod dialer;
pub mod discovery;
pub mod endpoints;
pub mod framing;
pub mod l2cap;
pub mod mdns;
pub mod runtime;
pub mod side;
pub mod stream;
pub mod sys;
pub mod tailnet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperError {
    /// Reserved: no function currently fails; faults are events.
    Internal,
}

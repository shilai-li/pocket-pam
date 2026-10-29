//! What the helper needs from Bluetooth (docs/protocol_v2.md §9.3), behind two
//! traits so the runtime can be tested with a fake BlueZ and run on the real one
//! ([`crate::bluez`]): a stream of devices that passed §9.3 point 1, a switch for
//! discovery, and a way to open an LE L2CAP connection to one of them.
//!
//! Nothing here may carry or log a Bluetooth address, a name, or service data
//! beyond what [`Target`] needs to connect (§11).

use std::fmt::Debug;
use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::mpsc;

use crate::ble::Target;

/// A connection in progress: resolves to the connected, non-blocking stream
/// socket. The caller bounds it with the §2 connect timeout.
pub type ConnectFuture = Pin<Box<dyn Future<Output = io::Result<OwnedFd>> + Send>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BleEvent {
    /// A device seen in the current window that passed §9.3 point 1.
    Sighting(Target),
    /// Bluetooth cannot be used now (no BlueZ, or no powered adapter); the
    /// helper goes on with TCP.
    Unavailable,
}

/// Control of one helper session's Bluetooth.
pub trait BleLink: Send + Sync {
    /// Starts (`true`) or stops (`false`) a discovery window. Idempotent.
    fn discovery(&self, on: bool);
    /// Opens an LE L2CAP connection to `target` at the lowest security level,
    /// never pairing or bonding.
    fn connect(&self, target: Target) -> ConnectFuture;
}

/// What [`BleBackend::open`] hands the runtime for one daemon connection.
/// Dropping it stops discovery and releases the back end's resources.
pub struct BleSession {
    pub link: Arc<dyn BleLink>,
    pub events: mpsc::UnboundedReceiver<BleEvent>,
}

pub trait BleBackend: Send + Sync + Debug {
    /// Starts a session. It does nothing on the air until `discovery(true)`.
    fn open(&self) -> BleSession;
}

#![cfg_attr(test, allow(deprecated))]

pub mod admin;
#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod backend;
pub mod ctl;
pub mod engine;
pub mod enrollment;
pub mod helper_link;
pub mod ipc_v3;
pub mod limits;
pub mod peer_cred;
#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod protocol;
pub mod request_actor;
pub mod router;
#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod server;
pub mod sessions;
pub mod shell;
pub mod store;
pub mod supervisor;
pub mod tailnet;
pub mod transport_v2;

#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use backend::{AuthenticatorBackend, BackendDecision, MockBackend};
pub use peer_cred::{get_peer_credentials, PeerCredentials, PeerPolicy};
#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use protocol::{
    truncate_utf8, IpcRequest, IpcResponse, ProtocolError, StatusCode, MAGIC, OP_AUTHENTICATE,
    PROTOCOL_VERSION,
};
#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use server::{DaemonServer, ServerConfig, ServerHandle};

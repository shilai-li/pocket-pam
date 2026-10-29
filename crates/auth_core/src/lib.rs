#![cfg_attr(test, allow(deprecated))]

#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod enrollment;
#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod error;
pub mod noise_v2;
#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod rate_limit;
#[doc(hidden)]
#[deprecated(note = "legacy protocol v1 module; unused by v2 binaries")]
pub mod state_machine;
pub mod wire_v2;

#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use enrollment::{DirectoryEnrollmentStore, EnrolledKey, EnrollmentStore, MockEnrollmentStore};
#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use error::{format_req_id, AuthCoreError};
#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use rate_limit::{RateLimitConfig, RateLimiter};
#[doc(hidden)]
#[allow(deprecated)]
#[deprecated(note = "legacy protocol v1 API; unused by v2 binaries")]
pub use state_machine::{AuthRequest, Decision, RequestManager, RequestState};

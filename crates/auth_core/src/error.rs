use std::fmt;

#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone)]
pub enum AuthCoreError {
    #[error("request {0} is expired")]
    Expired(String),

    #[error("request {0} has already been consumed")]
    AlreadyConsumed(String),

    #[error("request {0} already exists")]
    DuplicateRequestId(String),

    #[error("request {0} not found")]
    NotFound(String),

    #[error("rate limit exceeded for account: {0}")]
    RateLimited(String),

    #[error("account '{0}' has no enrolled authenticator")]
    NoEnrollment(String),

    #[error("enrollment store error: {0}")]
    StoreError(String),

    #[error("invalid request state: {0}")]
    InvalidState(String),
}

pub fn format_req_id(req_id: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for b in req_id {
        use fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

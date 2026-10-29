#![allow(deprecated)]
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::enrollment::EnrollmentStore;
use crate::error::{format_req_id, AuthCoreError};
use crate::rate_limit::{RateLimitConfig, RateLimiter};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Awaiting backend decision
    Pending,
    /// Successfully approved and consumed
    ConsumedApproved,
    /// Explicitly denied and consumed
    ConsumedDenied,
    /// Expired because monotonic deadline was exceeded
    Expired,
    /// Cancelled before completion
    Cancelled,
    /// Failed due to authenticator error or unavailability
    Failed,
}

impl RequestState {
    pub fn is_terminal(&self) -> bool {
        !matches!(self, RequestState::Pending)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Approve,
    Deny,
}

#[derive(Debug, Clone)]
pub struct AuthRequest {
    pub req_id: [u8; 16],
    pub account: String,
    pub service: String,
    pub created_at: Instant,
    pub deadline: Instant,
    pub state: RequestState,
}

struct RequestEntry {
    request: AuthRequest,
    terminal_since: Option<Instant>,
}

struct Inner {
    requests: HashMap<[u8; 16], RequestEntry>,
    rate_limiter: RateLimiter,
}

/// Request manager and state machine.
///
/// Enforces:
/// 1. Enrollment check on creation.
/// 2. Per-account rate limiting.
/// 3. Monotonic deadline expiration.
/// 4. Single-use consumption (a request can be consumed at most once).
/// 5. Req_id uniqueness and terminal-state retention.
pub struct RequestManager {
    enrollment_store: Arc<dyn EnrollmentStore>,
    default_timeout: Duration,
    retention_period: Duration,
    max_retained_requests: usize,
    inner: Mutex<Inner>,
}

impl RequestManager {
    pub fn new(
        enrollment_store: Arc<dyn EnrollmentStore>,
        default_timeout: Duration,
        rate_limit_config: RateLimitConfig,
    ) -> Self {
        Self::with_options(
            enrollment_store,
            default_timeout,
            rate_limit_config,
            Duration::from_secs(300),
            256,
        )
    }

    pub fn with_options(
        enrollment_store: Arc<dyn EnrollmentStore>,
        default_timeout: Duration,
        rate_limit_config: RateLimitConfig,
        retention_period: Duration,
        max_retained_requests: usize,
    ) -> Self {
        Self {
            enrollment_store,
            default_timeout,
            retention_period,
            max_retained_requests,
            inner: Mutex::new(Inner {
                requests: HashMap::new(),
                rate_limiter: RateLimiter::new(rate_limit_config),
            }),
        }
    }

    /// Creates and registers a new pending request.
    ///
    /// Fails if:
    /// - Account is not enrolled
    /// - Req_id already exists (active or retained)
    /// - Rate limit is exceeded
    pub fn create_request(
        &self,
        req_id: [u8; 16],
        account: String,
        service: String,
        timeout_override: Option<Duration>,
    ) -> Result<AuthRequest, AuthCoreError> {
        // 1. Verify account is enrolled
        let enrolled = self.enrollment_store.get_enrolled_key(&account)?;
        if enrolled.is_none() {
            return Err(AuthCoreError::NoEnrollment(account));
        }

        let timeout = timeout_override.unwrap_or(self.default_timeout);
        let now = Instant::now();

        let mut inner = self
            .inner
            .lock()
            .map_err(|e| AuthCoreError::StoreError(format!("mutex poisoned: {}", e)))?;

        // Inline prune of expired requests & terminal retention
        self.prune_inner(&mut inner, now);

        // 2. Reject duplicate req_id
        if inner.requests.contains_key(&req_id) {
            return Err(AuthCoreError::DuplicateRequestId(format_req_id(&req_id)));
        }

        // 3. Count currently active pending requests for this account
        let active_pending = inner
            .requests
            .values()
            .filter(|entry| {
                entry.request.account == account
                    && entry.request.state == RequestState::Pending
                    && now < entry.request.deadline
            })
            .count();

        // 4. Rate limit check
        inner
            .rate_limiter
            .check_and_record(&account, active_pending, now)?;

        // 5. Enforce bounded retention capacity
        if inner.requests.len() >= self.max_retained_requests {
            let mut terminal_entries: Vec<([u8; 16], Instant)> = inner
                .requests
                .iter()
                .filter_map(|(id, entry)| entry.terminal_since.map(|t| (*id, t)))
                .collect();
            terminal_entries.sort_by_key(|(_, t)| *t);
            for (id, _) in terminal_entries {
                inner.requests.remove(&id);
                if inner.requests.len() < self.max_retained_requests {
                    break;
                }
            }
            if inner.requests.len() >= self.max_retained_requests {
                return Err(AuthCoreError::StoreError(
                    "request capacity exhausted by active pending requests".into(),
                ));
            }
        }

        let deadline = now.checked_add(timeout).unwrap_or(now);

        let req = AuthRequest {
            req_id,
            account,
            service,
            created_at: now,
            deadline,
            state: RequestState::Pending,
        };

        inner.requests.insert(
            req_id,
            RequestEntry {
                request: req.clone(),
                terminal_since: None,
            },
        );

        Ok(req)
    }

    /// Correlates and atomically resolves a pending request, transitioning it to a consumed state.
    ///
    /// Enforces:
    /// - Monotonic deadline: if `now >= deadline`, marks Expired and fails.
    /// - Single-use consumption: if already consumed, fails. A second response cannot produce a second approval.
    pub fn resolve_and_consume(
        &self,
        req_id: &[u8; 16],
        decision: Decision,
    ) -> Result<Decision, AuthCoreError> {
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| AuthCoreError::StoreError(format!("mutex poisoned: {}", e)))?;

        let entry = inner
            .requests
            .get_mut(req_id)
            .ok_or_else(|| AuthCoreError::NotFound(format_req_id(req_id)))?;

        // Check if deadline has passed against the monotonic clock
        if now >= entry.request.deadline {
            entry.request.state = RequestState::Expired;
            if entry.terminal_since.is_none() {
                entry.terminal_since = Some(now);
            }
            return Err(AuthCoreError::Expired(format_req_id(req_id)));
        }

        // Check if request was already consumed or in terminal state
        if entry.request.state.is_terminal() {
            return match entry.request.state {
                RequestState::ConsumedApproved | RequestState::ConsumedDenied => {
                    Err(AuthCoreError::AlreadyConsumed(format_req_id(req_id)))
                }
                RequestState::Expired => Err(AuthCoreError::Expired(format_req_id(req_id))),
                other => Err(AuthCoreError::InvalidState(format!(
                    "request {} is in terminal state {:?}",
                    format_req_id(req_id),
                    other
                ))),
            };
        }

        // Atomically transition state
        match decision {
            Decision::Approve => {
                entry.request.state = RequestState::ConsumedApproved;
            }
            Decision::Deny => {
                entry.request.state = RequestState::ConsumedDenied;
            }
        }
        entry.terminal_since = Some(now);

        Ok(decision)
    }

    /// Explicitly terminalizes a pending request (e.g. timeout, failure, or unavailability).
    /// If the request is already in a terminal state, its current terminal state is preserved.
    pub fn terminalize(
        &self,
        req_id: &[u8; 16],
        target_state: RequestState,
    ) -> Result<RequestState, AuthCoreError> {
        if target_state == RequestState::Pending {
            return Err(AuthCoreError::InvalidState(
                "cannot terminalize to Pending state".into(),
            ));
        }
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| AuthCoreError::StoreError(format!("mutex poisoned: {}", e)))?;

        let entry = inner
            .requests
            .get_mut(req_id)
            .ok_or_else(|| AuthCoreError::NotFound(format_req_id(req_id)))?;

        if entry.request.state.is_terminal() {
            return Ok(entry.request.state);
        }

        entry.request.state = target_state;
        entry.terminal_since = Some(now);
        Ok(target_state)
    }

    /// Retrieves the current state of a request, evaluating monotonic expiration if still pending.
    pub fn get_state(&self, req_id: &[u8; 16]) -> Result<RequestState, AuthCoreError> {
        let now = Instant::now();
        let mut inner = self
            .inner
            .lock()
            .map_err(|e| AuthCoreError::StoreError(format!("mutex poisoned: {}", e)))?;

        let entry = inner
            .requests
            .get_mut(req_id)
            .ok_or_else(|| AuthCoreError::NotFound(format_req_id(req_id)))?;

        if entry.request.state == RequestState::Pending && now >= entry.request.deadline {
            entry.request.state = RequestState::Expired;
            if entry.terminal_since.is_none() {
                entry.terminal_since = Some(now);
            }
        }

        Ok(entry.request.state)
    }

    /// Cancels a pending request (e.g. client disconnect).
    pub fn cancel_request(&self, req_id: &[u8; 16]) -> Result<(), AuthCoreError> {
        self.terminalize(req_id, RequestState::Cancelled)
            .map(|_| ())
    }

    fn prune_inner(&self, inner: &mut Inner, now: Instant) {
        let retention = self.retention_period;
        for entry in inner.requests.values_mut() {
            if entry.request.state == RequestState::Pending && now >= entry.request.deadline {
                entry.request.state = RequestState::Expired;
                if entry.terminal_since.is_none() {
                    entry.terminal_since = Some(now);
                }
            }
        }
        inner.requests.retain(|_, entry| {
            if let Some(terminal_time) = entry.terminal_since {
                now.duration_since(terminal_time) < retention
            } else {
                true
            }
        });
        inner.rate_limiter.prune(now);
    }

    /// Prune retained requests older than retention_period.
    pub fn prune(&self) {
        let now = Instant::now();
        if let Ok(mut inner) = self.inner.lock() {
            self.prune_inner(&mut inner, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::MockEnrollmentStore;
    use std::thread;

    fn setup_manager() -> (RequestManager, Arc<MockEnrollmentStore>) {
        let store = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3]));
        let mgr = RequestManager::new(
            store.clone(),
            Duration::from_secs(5),
            RateLimitConfig::default(),
        );
        (mgr, store)
    }

    #[test]
    fn test_create_and_resolve_success() {
        let (mgr, _) = setup_manager();
        let req_id = [1u8; 16];
        let req = mgr
            .create_request(req_id, "alice".into(), "sudo".into(), None)
            .unwrap();
        assert_eq!(req.state, RequestState::Pending);

        let res = mgr.resolve_and_consume(&req_id, Decision::Approve);
        assert_eq!(res, Ok(Decision::Approve));
        assert_eq!(
            mgr.get_state(&req_id).unwrap(),
            RequestState::ConsumedApproved
        );
    }

    #[test]
    fn test_consume_exactly_once() {
        let (mgr, _) = setup_manager();
        let req_id = [2u8; 16];
        mgr.create_request(req_id, "alice".into(), "sudo".into(), None)
            .unwrap();

        // First approval succeeds
        assert_eq!(
            mgr.resolve_and_consume(&req_id, Decision::Approve),
            Ok(Decision::Approve)
        );

        // Second response for the same req_id must fail!
        let second = mgr.resolve_and_consume(&req_id, Decision::Approve);
        assert!(matches!(second, Err(AuthCoreError::AlreadyConsumed(_))));

        // A deny on already consumed must also fail!
        let third = mgr.resolve_and_consume(&req_id, Decision::Deny);
        assert!(matches!(third, Err(AuthCoreError::AlreadyConsumed(_))));
    }

    #[test]
    fn test_expiration_enforced() {
        let (mgr, _) = setup_manager();
        let req_id = [3u8; 16];
        // Short deadline: 50ms
        mgr.create_request(
            req_id,
            "alice".into(),
            "sudo".into(),
            Some(Duration::from_millis(50)),
        )
        .unwrap();

        // Sleep beyond deadline
        thread::sleep(Duration::from_millis(60));

        // Attempting to resolve expired request must fail
        let res = mgr.resolve_and_consume(&req_id, Decision::Approve);
        assert!(matches!(res, Err(AuthCoreError::Expired(_))));
        assert_eq!(mgr.get_state(&req_id).unwrap(), RequestState::Expired);
    }

    #[test]
    fn test_unenrolled_account_rejected() {
        let (mgr, _) = setup_manager();
        let req_id = [4u8; 16];
        let res = mgr.create_request(req_id, "bob".into(), "sudo".into(), None);
        assert!(matches!(res, Err(AuthCoreError::NoEnrollment(_))));
    }

    #[test]
    fn test_duplicate_req_id_rejected() {
        let (mgr, _) = setup_manager();
        let req_id = [5u8; 16];
        mgr.create_request(req_id, "alice".into(), "sudo".into(), None)
            .unwrap();

        // Duplicate req_id must be rejected
        let res = mgr.create_request(req_id, "alice".into(), "sudo".into(), None);
        assert!(matches!(res, Err(AuthCoreError::DuplicateRequestId(_))));
    }

    #[test]
    fn test_terminalize_failed_cannot_approve() {
        let (mgr, _) = setup_manager();
        let req_id = [6u8; 16];
        mgr.create_request(req_id, "alice".into(), "sudo".into(), None)
            .unwrap();

        // Terminalize to Failed
        let term_res = mgr.terminalize(&req_id, RequestState::Failed);
        assert_eq!(term_res, Ok(RequestState::Failed));
        assert_eq!(mgr.get_state(&req_id).unwrap(), RequestState::Failed);

        // Subsequent resolve_and_consume must fail
        let res = mgr.resolve_and_consume(&req_id, Decision::Approve);
        assert!(matches!(res, Err(AuthCoreError::InvalidState(_))));
    }

    #[test]
    fn test_bounded_request_retention_capacity() {
        let store = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3]));
        // Capacity of 2 requests, retention 10ms
        let mgr = RequestManager::with_options(
            store,
            Duration::from_secs(5),
            RateLimitConfig {
                max_active_pending: 10,
                max_requests_per_window: 100,
                window: Duration::from_secs(60),
            },
            Duration::from_millis(10),
            2,
        );

        let id1 = [1u8; 16];
        let id2 = [2u8; 16];
        let id3 = [3u8; 16];

        mgr.create_request(id1, "alice".into(), "sudo".into(), None)
            .unwrap();
        mgr.terminalize(&id1, RequestState::Failed).unwrap();

        mgr.create_request(id2, "alice".into(), "sudo".into(), None)
            .unwrap();
        mgr.terminalize(&id2, RequestState::ConsumedDenied).unwrap();

        // Sleeping briefly allows terminal retention to expire
        thread::sleep(Duration::from_millis(20));

        // Creating 3rd request should succeed by evicting/pruning expired terminal requests
        let res = mgr.create_request(id3, "alice".into(), "sudo".into(), None);
        assert!(res.is_ok());
    }

    #[test]
    fn test_prune_cleans_terminal_requests() {
        let store = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3]));
        let mgr = RequestManager::with_options(
            store,
            Duration::from_secs(5),
            RateLimitConfig {
                max_active_pending: 10,
                max_requests_per_window: 100,
                window: Duration::from_secs(60),
            },
            Duration::from_millis(10),
            10,
        );

        let req_id = [7u8; 16];
        mgr.create_request(req_id, "alice".into(), "sudo".into(), None)
            .unwrap();
        mgr.terminalize(&req_id, RequestState::Failed).unwrap();

        thread::sleep(Duration::from_millis(20));
        mgr.prune();

        // After pruning, get_state should return NotFound
        assert!(matches!(
            mgr.get_state(&req_id),
            Err(AuthCoreError::NotFound(_))
        ));
    }
}

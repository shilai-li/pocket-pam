#![allow(deprecated)]
use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::error::AuthCoreError;

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// Maximum concurrent pending (unresolved) requests allowed for a single account.
    pub max_active_pending: usize,
    /// Maximum number of requests allowed within the rate limit window.
    pub max_requests_per_window: usize,
    /// Duration of the sliding rate limit window.
    pub window: Duration,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_active_pending: 1,
            max_requests_per_window: 5,
            window: Duration::from_secs(30),
        }
    }
}

/// Per-account rate limiter using a monotonic clock.
#[derive(Debug)]
pub struct RateLimiter {
    config: RateLimitConfig,
    history: HashMap<String, Vec<Instant>>,
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            history: HashMap::new(),
        }
    }

    pub fn with_default() -> Self {
        Self::new(RateLimitConfig::default())
    }

    /// Check if a new request for `account` is permitted.
    /// If permitted, records the request timestamp at `now`.
    pub fn check_and_record(
        &mut self,
        account: &str,
        active_pending_count: usize,
        now: Instant,
    ) -> Result<(), AuthCoreError> {
        // Enforce maximum concurrent active pending requests per account
        if active_pending_count >= self.config.max_active_pending {
            return Err(AuthCoreError::RateLimited(format!(
                "account '{}' already has {} active pending request(s)",
                account, active_pending_count
            )));
        }

        let timestamps = self.history.entry(account.to_string()).or_default();

        // Prune entries outside the sliding window
        let cutoff = now.checked_sub(self.config.window).unwrap_or(now);
        timestamps.retain(|&ts| ts > cutoff);

        // Enforce rate limit across the window
        if timestamps.len() >= self.config.max_requests_per_window {
            return Err(AuthCoreError::RateLimited(format!(
                "account '{}' exceeded rate limit of {} requests per {:?}",
                account, self.config.max_requests_per_window, self.config.window
            )));
        }

        timestamps.push(now);
        Ok(())
    }

    /// Prune old history entries across all accounts.
    pub fn prune(&mut self, now: Instant) {
        let cutoff = now.checked_sub(self.config.window).unwrap_or(now);
        self.history.retain(|_, timestamps| {
            timestamps.retain(|&ts| ts > cutoff);
            !timestamps.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_concurrent_active_pending_limit() {
        let mut limiter = RateLimiter::new(RateLimitConfig {
            max_active_pending: 1,
            max_requests_per_window: 10,
            window: Duration::from_secs(60),
        });

        let now = Instant::now();
        assert!(limiter.check_and_record("alice", 0, now).is_ok());
        // Second concurrent request should be rejected
        assert!(matches!(
            limiter.check_and_record("alice", 1, now),
            Err(AuthCoreError::RateLimited(_))
        ));
    }

    #[test]
    fn test_sliding_window_rate_limit() {
        let mut limiter = RateLimiter::new(RateLimitConfig {
            max_active_pending: 10,
            max_requests_per_window: 3,
            window: Duration::from_secs(10),
        });

        let now = Instant::now();
        assert!(limiter.check_and_record("alice", 0, now).is_ok());
        assert!(limiter.check_and_record("alice", 0, now).is_ok());
        assert!(limiter.check_and_record("alice", 0, now).is_ok());
        // 4th request in the same window must fail
        assert!(matches!(
            limiter.check_and_record("alice", 0, now),
            Err(AuthCoreError::RateLimited(_))
        ));

        // After window expires, should succeed again
        let later = now + Duration::from_secs(11);
        assert!(limiter.check_and_record("alice", 0, later).is_ok());
    }
}

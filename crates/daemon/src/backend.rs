#![allow(deprecated)]
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use auth_core::AuthRequest;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendDecision {
    Approved { msg: Option<String> },
    Denied { msg: Option<String> },
    Unavailable { msg: Option<String> },
    Timeout,
    InternalError(String),
}

/// Abstract authenticator backend.
#[async_trait]
pub trait AuthenticatorBackend: Send + Sync {
    async fn authenticate(&self, req: &AuthRequest) -> BackendDecision;
}

#[derive(Clone)]
enum MockMode {
    Always(BackendDecision),
    Scripted(Arc<Mutex<VecDeque<BackendDecision>>>),
    DelayAndThen {
        delay: Duration,
        decision: BackendDecision,
    },
    CommandChannel(
        Arc<tokio::sync::mpsc::Sender<AuthRequest>>,
        Arc<Mutex<Option<BackendDecision>>>,
    ),
}

/// Mock authenticator backend for tests and development.
#[derive(Clone)]
pub struct MockBackend {
    mode: MockMode,
}

impl MockBackend {
    pub fn always_approve() -> Self {
        Self {
            mode: MockMode::Always(BackendDecision::Approved {
                msg: Some("approved by mock backend".into()),
            }),
        }
    }

    pub fn always_deny() -> Self {
        Self {
            mode: MockMode::Always(BackendDecision::Denied {
                msg: Some("denied by mock backend".into()),
            }),
        }
    }

    pub fn always_unavailable() -> Self {
        Self {
            mode: MockMode::Always(BackendDecision::Unavailable {
                msg: Some("mock device unavailable".into()),
            }),
        }
    }

    pub fn always_timeout() -> Self {
        Self {
            mode: MockMode::Always(BackendDecision::Timeout),
        }
    }

    pub fn scripted(decisions: Vec<BackendDecision>) -> Self {
        Self {
            mode: MockMode::Scripted(Arc::new(Mutex::new(VecDeque::from(decisions)))),
        }
    }

    pub fn delay(delay: Duration, decision: BackendDecision) -> Self {
        Self {
            mode: MockMode::DelayAndThen { delay, decision },
        }
    }

    /// Creates a mock backend controlled via a command channel and shared decision.
    pub fn command_channel() -> (
        Self,
        tokio::sync::mpsc::Receiver<AuthRequest>,
        Arc<Mutex<Option<BackendDecision>>>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let decision = Arc::new(Mutex::new(None));
        let backend = Self {
            mode: MockMode::CommandChannel(Arc::new(tx), Arc::clone(&decision)),
        };
        (backend, rx, decision)
    }
}

#[async_trait]
impl AuthenticatorBackend for MockBackend {
    async fn authenticate(&self, req: &AuthRequest) -> BackendDecision {
        match &self.mode {
            MockMode::Always(decision) => {
                if let BackendDecision::Timeout = decision {
                    // Sleep long enough that any normal request deadline expires
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    BackendDecision::Timeout
                } else {
                    decision.clone()
                }
            }
            MockMode::Scripted(queue) => {
                let next = if let Ok(mut q) = queue.lock() {
                    q.pop_front()
                } else {
                    None
                };
                match next {
                    Some(BackendDecision::Timeout) => {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        BackendDecision::Timeout
                    }
                    Some(dec) => dec,
                    None => BackendDecision::Unavailable {
                        msg: Some("no more scripted decisions".into()),
                    },
                }
            }
            MockMode::DelayAndThen { delay, decision } => {
                tokio::time::sleep(*delay).await;
                decision.clone()
            }
            MockMode::CommandChannel(sender, default_decision) => {
                let _ = sender.send(req.clone()).await;
                if let Ok(guard) = default_decision.lock() {
                    guard.clone().unwrap_or(BackendDecision::Approved {
                        msg: Some("approved by default command".into()),
                    })
                } else {
                    BackendDecision::InternalError("mutex poisoned".into())
                }
            }
        }
    }
}

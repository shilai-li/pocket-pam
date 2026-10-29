//! Resource bounds of docs/protocol_v2.md §2 and §4.1, without I/O
//! (`tests/limits.rs`, §15 T7).
//!
//! - [`AdmissionGate`]: ≤ 32 concurrent `auth.sock` connections, each holding
//!   its admission until closed; the excess is closed before `GREETING`.
//! - [`LookupPool`]: ≤ 4 lookup workers and a queue of ≤ 32; a lookup the
//!   router gave up on (after `E`) keeps its worker until it returns.
//! - [`Mailbox`]: an actor's bounded ingress (≤ 32 events) plus its reserved
//!   one-slot health mailbox, which is always taken before the next event.
//! - [`MessageRate`]: ≤ 20 phone messages in any 1 s per session.
//! - [`SendQueue`]: a session's send queue of 8 messages; a full queue makes
//!   `ActorIo::phone_send` return false, and the actor drops the session (I10).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitError {
    NotImplemented,
}

/// IPC admission (§2).
pub struct AdmissionGate {
    limit: usize,
    held: Arc<AtomicUsize>,
}

/// One admitted connection; dropping it (when the connection closes)
/// releases the admission.
pub struct Admission {
    held: Arc<AtomicUsize>,
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::AcqRel);
    }
}

impl AdmissionGate {
    pub fn new(limit: usize) -> Self {
        AdmissionGate { limit, held: Arc::new(AtomicUsize::new(0)) }
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Admits one accepted connection, or `None` if `limit` are held (the
    /// caller then closes it without writing `GREETING`).
    pub fn try_admit(&self) -> Result<Option<Admission>, LimitError> {
        let mut n = self.held.load(Ordering::Acquire);
        loop {
            if n >= self.limit {
                return Ok(None);
            }
            match self.held.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(Some(Admission { held: Arc::clone(&self.held) })),
                Err(cur) => n = cur,
            }
        }
    }

    pub fn held(&self) -> Result<usize, LimitError> {
        Ok(self.held.load(Ordering::Acquire))
    }
}

/// Identifies one submitted lookup.
pub type LookupToken = u64;

/// The account-lookup pool (§2).
pub struct LookupPool {
    workers: usize,
    queue: usize,
    running: Vec<LookupToken>,
    waiting: VecDeque<LookupToken>,
}

/// Where a submitted lookup went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Submitted {
    /// A worker is free: the lookup starts now.
    Started,
    /// All workers busy: queued in order.
    Queued,
}

impl LookupPool {
    pub fn new(workers: usize, queue: usize) -> Self {
        LookupPool { workers, queue, running: Vec::new(), waiting: VecDeque::new() }
    }

    pub fn capacity(&self) -> (usize, usize) {
        (self.workers, self.queue)
    }

    /// `None` if every worker is busy and the queue is full.
    pub fn submit(&mut self, token: LookupToken) -> Result<Option<Submitted>, LimitError> {
        if self.running.len() < self.workers {
            self.running.push(token);
            return Ok(Some(Submitted::Started));
        }
        if self.waiting.len() < self.queue {
            self.waiting.push_back(token);
            return Ok(Some(Submitted::Queued));
        }
        Ok(None)
    }

    /// The lookup `token` returned (whether or not anyone still wants it);
    /// frees its worker and returns the queued lookup that starts in its place.
    /// A token that is not running (unknown, queued, or done) changes nothing.
    pub fn complete(&mut self, token: LookupToken) -> Result<Option<LookupToken>, LimitError> {
        let Some(i) = self.running.iter().position(|&t| t == token) else {
            return Ok(None);
        };
        self.running.swap_remove(i);
        let next = self.waiting.pop_front();
        if let Some(t) = next {
            self.running.push(t);
        }
        Ok(next)
    }

    /// (running, queued).
    pub fn load(&self) -> Result<(usize, usize), LimitError> {
        Ok((self.running.len(), self.waiting.len()))
    }
}

/// An item taken from an actor's mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item<T> {
    /// Answer the supervisor (§4.1).
    Health,
    Event(T),
}

/// An actor's ingress queue and health slot (§2, §4.1).
pub struct Mailbox<T> {
    capacity: usize,
    events: VecDeque<T>,
    health: bool,
}

impl<T> Mailbox<T> {
    pub fn new(capacity: usize) -> Self {
        Mailbox { capacity, events: VecDeque::new(), health: false }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Queues an event; gives it back if the ingress is full.
    pub fn push(&mut self, event: T) -> Result<Result<(), T>, LimitError> {
        if self.events.len() >= self.capacity {
            return Ok(Err(event));
        }
        self.events.push_back(event);
        Ok(Ok(()))
    }

    /// Sets the health flag; setting it again before it is taken does nothing.
    pub fn raise_health(&mut self) -> Result<(), LimitError> {
        self.health = true;
        Ok(())
    }

    /// `Health` if the flag is set, else the oldest event.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<Item<T>>, LimitError> {
        if self.health {
            self.health = false;
            return Ok(Some(Item::Health));
        }
        Ok(self.events.pop_front().map(Item::Event))
    }
}

/// A session's phone message rate (§2), enforced by the session task: a
/// sliding window in which a message counts while the clock is before its
/// arrival + `per_ms`.
pub struct MessageRate {
    max: usize,
    per_ms: u64,
    arrivals: VecDeque<u64>,
}

impl MessageRate {
    pub fn new(max: usize, per_ms: u64) -> Self {
        MessageRate { max, per_ms, arrivals: VecDeque::new() }
    }

    pub fn limits(&self) -> (usize, u64) {
        (self.max, self.per_ms)
    }

    /// Records a message at `now_ms`; false if it is over the rate (the
    /// session is then closed).
    pub fn on_message(&mut self, now_ms: u64) -> Result<bool, LimitError> {
        while self.arrivals.front().is_some_and(|&t| now_ms >= t.saturating_add(self.per_ms)) {
            self.arrivals.pop_front();
        }
        if self.arrivals.len() >= self.max {
            return Ok(false);
        }
        self.arrivals.push_back(now_ms);
        Ok(true)
    }
}

/// A session's send queue (§2).
pub struct SendQueue<T> {
    capacity: usize,
    messages: VecDeque<T>,
}

impl<T> SendQueue<T> {
    pub fn new(capacity: usize) -> Self {
        SendQueue { capacity, messages: VecDeque::new() }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Queues a message; false if the queue is full (the writer is blocked).
    pub fn push(&mut self, message: T) -> Result<bool, LimitError> {
        if self.messages.len() >= self.capacity {
            return Ok(false);
        }
        self.messages.push_back(message);
        Ok(true)
    }

    /// The writer took the oldest message.
    pub fn pop(&mut self) -> Result<Option<T>, LimitError> {
        Ok(self.messages.pop_front())
    }
}

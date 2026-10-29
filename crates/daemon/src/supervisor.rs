//! Health supervision (docs/protocol_v2.md §4.1, §2 `H`, `S`, watchdog),
//! without I/O.
//!
//! Checked by `tests/limits.rs` (§15 T7).
//!
//! Every `H` the supervisor raises each component's health flag (its
//! [`crate::limits::Mailbox`] health slot). A component answers from the same
//! loop that does its work. A component is stalled once the clock reaches its
//! last answer (or its start) + `S`; the systemd watchdog is fed at a tick only
//! if no component is stalled.

pub type ComponentId = usize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickOut {
    /// Components whose health flag to raise (all of them).
    pub raise: Vec<ComponentId>,
    /// Components stalled at this tick.
    pub stalled: Vec<ComponentId>,
    /// Feed the systemd watchdog (no component stalled).
    pub feed_watchdog: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisorError {
    NotImplemented,
}

pub struct Supervisor {
    components: usize,
    start_ms: u64,
    stall_ms: u64,
    /// Each component's last answer, or its start.
    last: Vec<u64>,
}

impl Supervisor {
    /// `components` components, all started at `start_ms`; stall bound `S`
    /// in milliseconds.
    pub fn new(components: usize, start_ms: u64, stall_ms: u64) -> Self {
        Supervisor { components, start_ms, stall_ms, last: vec![start_ms; components] }
    }

    pub fn shape(&self) -> (usize, u64, u64) {
        (self.components, self.start_ms, self.stall_ms)
    }

    /// The health tick (every `H`).
    pub fn tick(&mut self, now_ms: u64) -> Result<TickOut, SupervisorError> {
        let stalled: Vec<ComponentId> = (0..self.components)
            .filter(|&c| now_ms >= self.last[c].saturating_add(self.stall_ms))
            .collect();
        Ok(TickOut { raise: (0..self.components).collect(), feed_watchdog: stalled.is_empty(), stalled })
    }

    /// `component` took its health item at `now_ms`.
    pub fn answered(&mut self, component: ComponentId, now_ms: u64) -> Result<(), SupervisorError> {
        if let Some(last) = self.last.get_mut(component) {
            *last = (*last).max(now_ms);
        }
        Ok(())
    }
}

//! Turns mDNS records into dialable endpoints (docs/protocol_v2.md §9.2),
//! without I/O. Every record is kept per arrival interface: an address is
//! only paired with a port that arrived on the same interface, so an
//! endpoint's interface is always the one its answers came on. Entries live
//! for their TTL, at most 10 min (the §9.2 forgetting bound), and the caches
//! are bounded.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::endpoints::Endpoint;
use crate::mdns::{address_query, resolve_query, Record};

const MAX_ENTRIES: usize = 64;
const MAX_TTL_MS: u64 = 600_000;
/// A resolution query is answered or abandoned within this time.
const RESOLVE_TIMEOUT_MS: u64 = 1_000;
/// The same query is not sent again sooner than this.
const RESOLVE_RETRY_MS: u64 = 5_000;

#[derive(Debug, Clone)]
struct Srv {
    port: u16,
    target: String,
    expires_ms: u64,
}

#[derive(Default)]
pub struct Discovery {
    instances: HashMap<(u32, String), u64>,
    srv: HashMap<(u32, String), Srv>,
    addrs: HashMap<(u32, String, IpAddr), u64>,
}

fn expiry(now: u64, ttl: u32) -> u64 {
    now.saturating_add((u64::from(ttl) * 1000).min(MAX_TTL_MS))
}

/// Inserts, dropping the entry that expires first when full.
fn bounded_insert<K: std::hash::Hash + Eq + Clone, V>(map: &mut HashMap<K, V>, key: K, value: V, exp: impl Fn(&V) -> u64) {
    if !map.contains_key(&key) && map.len() >= MAX_ENTRIES {
        if let Some(k) = map.iter().min_by_key(|(_, v)| exp(v)).map(|(k, _)| k.clone()) {
            map.remove(&k);
        }
    }
    map.insert(key, value);
}

impl Discovery {
    pub fn new() -> Self {
        Discovery::default()
    }

    fn expire(&mut self, now: u64) {
        self.instances.retain(|_, e| now < *e);
        self.srv.retain(|_, s| now < s.expires_ms);
        self.addrs.retain(|_, e| now < *e);
    }

    /// Records from one response that arrived on `ifindex`. A TTL of 0 is a
    /// goodbye and removes the record. `Instance` and `Srv` records are
    /// applied first so same-packet `A`/`AAAA` records are admitted only for
    /// hosts referenced by an active `SRV` target on `ifindex`, preventing
    /// unrelated LAN mDNS chatter from evicting the phone's address.
    pub fn on_records(&mut self, now: u64, ifindex: u32, records: Vec<Record>) {
        self.expire(now);
        let mut addrs = Vec::new();
        for r in records {
            match r {
                Record::Instance { instance, ttl } => {
                    let key = (ifindex, instance);
                    if ttl == 0 {
                        self.instances.remove(&key);
                        self.srv.remove(&key);
                    } else {
                        bounded_insert(&mut self.instances, key, expiry(now, ttl), |e| *e);
                    }
                }
                Record::Srv { instance, port, target, ttl } => {
                    let key = (ifindex, instance);
                    if ttl == 0 {
                        self.srv.remove(&key);
                    } else {
                        bounded_insert(&mut self.srv, key, Srv { port, target, expires_ms: expiry(now, ttl) }, |s| s.expires_ms);
                    }
                }
                Record::A { host, addr, ttl } => addrs.push((host, IpAddr::V4(addr), ttl)),
                Record::Aaaa { host, addr, ttl } => addrs.push((host, IpAddr::V6(addr), ttl)),
            }
        }
        for (host, addr, ttl) in addrs {
            self.address(now, ifindex, host, addr, ttl);
        }
    }

    fn address(&mut self, now: u64, ifindex: u32, host: String, addr: IpAddr, ttl: u32) {
        let key = (ifindex, host, addr);
        if ttl == 0 {
            self.addrs.remove(&key);
            return;
        }
        let referenced = self.srv.iter().any(|((ifi, _), s)| *ifi == ifindex && s.target == key.1);
        if !referenced {
            return;
        }
        bounded_insert(&mut self.addrs, key, expiry(now, ttl), |e| *e);
    }

    /// Every endpoint currently known: an SRV port with an address of its
    /// target, both from the same interface (capped at `MAX_ENTRIES` so forged
    /// SRV/A fan-out stays bounded).
    pub fn endpoints(&mut self, now: u64) -> Vec<Endpoint> {
        self.expire(now);
        let mut out = Vec::new();
        'outer: for ((ifindex, _), s) in &self.srv {
            for (ifi, host, addr) in self.addrs.keys() {
                if ifi == ifindex && *host == s.target {
                    out.push(Endpoint { addr: *addr, port: s.port, ifindex: *ifindex });
                    if out.len() >= MAX_ENTRIES {
                        break 'outer;
                    }
                }
            }
        }
        out.sort_by_key(|e| (e.ifindex, e.addr, e.port));
        out.dedup();
        out
    }

    /// Queries that would complete what is known: SRV for instances without
    /// one, addresses for SRV targets without any. `(ifindex, packet)`.
    pub fn missing(&mut self, now: u64) -> Vec<(u32, Vec<u8>)> {
        self.expire(now);
        let mut out = Vec::new();
        for (ifindex, instance) in self.instances.keys() {
            if !self.srv.contains_key(&(*ifindex, instance.clone())) {
                out.push((*ifindex, resolve_query(instance)));
            }
        }
        for ((ifindex, _), s) in &self.srv {
            if !self.addrs.keys().any(|(i, h, _)| i == ifindex && *h == s.target) {
                out.push((*ifindex, address_query(&s.target)));
            }
        }
        out
    }
}

/// Resolutions in flight (§9.2: at most 4 at a time, counted by the
/// [`crate::dialer::Dialer`]). One lasts from its query until the record is
/// no longer missing or 1 s passes, and the same query waits 5 s before it is
/// sent again; candidates go least recently tried first, so every missing
/// record gets a turn. Keys are `(ifindex, query packet)`.
#[derive(Default)]
pub struct Resolver {
    in_flight: HashMap<(u32, Vec<u8>), u64>,
    sent: HashMap<(u32, Vec<u8>), u64>,
}

impl Resolver {
    pub fn new() -> Self {
        Resolver::default()
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.len()
    }

    /// Ends the resolutions that were answered (not in `missing`) or timed
    /// out. Send times are kept for 5 s even once answered, so an answer
    /// that is withdrawn does not allow an early resend.
    /// Returns how many ended.
    pub fn settle(&mut self, now: u64, missing: &[(u32, Vec<u8>)]) -> usize {
        let before = self.in_flight.len();
        self.in_flight.retain(|k, started| missing.contains(k) && now < started.saturating_add(RESOLVE_TIMEOUT_MS));
        self.sent.retain(|k, t| missing.contains(k) || now < t.saturating_add(RESOLVE_RETRY_MS));
        before - self.in_flight.len()
    }

    /// The next query to send, if any is due, recorded as in flight. The
    /// caller has already reserved a resolution slot.
    pub fn start_next(&mut self, now: u64, missing: &[(u32, Vec<u8>)]) -> Option<(u32, Vec<u8>)> {
        let next = missing
            .iter()
            .filter(|k| !self.in_flight.contains_key(*k))
            .filter(|k| self.sent.get(*k).is_none_or(|t| now >= t.saturating_add(RESOLVE_RETRY_MS)))
            .min_by_key(|k| self.sent.get(*k).copied().map_or(0, |t| t.saturating_add(1)))?
            .clone();
        self.in_flight.insert(next.clone(), now);
        self.sent.insert(next.clone(), now);
        Some(next)
    }
}

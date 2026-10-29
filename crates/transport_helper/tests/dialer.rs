//! The helper's dial scheduling, docs/protocol_v2.md §15 T15 (§9.2): only
//! while wanted, last good endpoint first, at most 4 dials in progress, the
//! 5 s connect timeout, at most 30 dials in any 60 s, per-endpoint backoff,
//! no duplicate dials, at most 32 endpoints, forgetting after 10 min, and at
//! most 4 resolutions.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use transport_helper::dialer::Dialer;
use transport_helper::endpoints::{Endpoint, Route, RouteTable};

/// Every address is on-link through interface 3.
struct OnLink;
impl RouteTable for OnLink {
    fn route(&self, _ep: &Endpoint) -> Option<Route> {
        Some(Route { ifindex: 3, via_gateway: false })
    }
}

/// A routing table the test can change between dials.
#[derive(Default)]
struct Routes(RefCell<HashMap<IpAddr, Route>>);
impl RouteTable for Routes {
    fn route(&self, ep: &Endpoint) -> Option<Route> {
        self.0.borrow().get(&ep.addr).copied()
    }
}

fn ep(n: u8) -> Endpoint {
    Endpoint { addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, n)), port: 47860, ifindex: 3 }
}

fn wanted(endpoints: &[Endpoint]) -> Dialer {
    let mut d = Dialer::new();
    d.set_want(0, true).unwrap();
    for &e in endpoints {
        d.seen(0, e).unwrap();
    }
    d
}

#[test]
fn t15_dial_only_while_wanted() {
    let mut d = Dialer::new();
    d.seen(0, ep(1)).unwrap();
    assert_eq!(d.poll(0, &OnLink), Ok(vec![]), "WANT = 0: no dials");
    assert_eq!(d.start_resolution(), Ok(false), "WANT = 0: no resolutions");
    d.set_want(0, true).unwrap();
    assert_eq!(d.poll(1, &OnLink), Ok(vec![ep(1)]));
}

#[test]
fn t15_last_good_first() {
    let mut d = wanted(&[ep(1), ep(2), ep(3)]);
    let first = d.poll(0, &OnLink).unwrap();
    assert_eq!(first.len(), 3);
    for e in &first {
        d.connected(0, *e).unwrap();
    }
    d.ready(ep(3)).unwrap();
    for e in [ep(1), ep(2), ep(3)] {
        d.closed(100, e).unwrap();
    }
    // 1 and 2 closed before READY and back off; 3 is last good and is dialled first.
    assert_eq!(d.poll(100, &OnLink).unwrap().first(), Some(&ep(3)));

    // With every endpoint eligible, the last good one still leads.
    let mut d = wanted(&[ep(1), ep(2)]);
    for e in d.poll(0, &OnLink).unwrap() {
        d.connected(0, e).unwrap();
    }
    d.ready(ep(2)).unwrap();
    d.closed(0, ep(2)).unwrap();
    d.seen(1, ep(9)).unwrap();
    assert_eq!(d.poll(1, &OnLink).unwrap().first(), Some(&ep(2)));
}

#[test]
fn t15_four_dials_and_timeout() {
    let mut d = wanted(&[ep(1), ep(2), ep(3), ep(4), ep(5), ep(6)]);
    let started = d.poll(0, &OnLink).unwrap();
    assert_eq!(started.len(), 4, "at most 4 dials in progress");
    assert_eq!(d.poll(10, &OnLink), Ok(vec![]), "no room");
    d.failed(20, started[0]).unwrap();
    assert_eq!(d.poll(20, &OnLink).unwrap().len(), 1, "a failed dial frees its slot");
    // The rest are abandoned once 5 s have passed since they started.
    assert_eq!(d.poll(4_999, &OnLink).unwrap().len(), 0, "still 4 in progress");
    let after = d.poll(5_000, &OnLink).unwrap();
    // Three abandoned at 5 s, and they back off; eligible now are the one
    // that failed at 20 ms (its 1 s backoff is over) and the last endpoint.
    assert_eq!(after.len(), 2, "{after:?}");
    assert!(after.contains(&started[0]), "backoff over");
    assert!(!after.iter().any(|e| started[1..].contains(e)), "abandoned endpoints back off");
}

#[test]
fn t15_no_duplicate_dials() {
    let mut d = wanted(&[ep(1)]);
    assert_eq!(d.poll(0, &OnLink), Ok(vec![ep(1)]));
    assert_eq!(d.poll(1, &OnLink), Ok(vec![]), "a dial in progress is not repeated");
    d.connected(2, ep(1)).unwrap();
    d.seen(3, ep(1)).unwrap();
    assert_eq!(d.poll(60_000, &OnLink), Ok(vec![]), "an endpoint with an open connection is not dialled");
    d.closed(60_001, ep(1)).unwrap();
    assert!(d.endpoints(60_001).unwrap().contains(&ep(1)));
}

#[test]
fn t15_backoff_doubling_to_sixty_seconds() {
    let mut d = wanted(&[ep(1)]);
    let mut dials = vec![];
    let mut now = 0;
    while now <= 200_000 {
        let started = d.poll(now, &OnLink).unwrap();
        if started == vec![ep(1)] {
            dials.push(now);
            d.failed(now, ep(1)).unwrap();
        }
        d.seen(now, ep(1)).unwrap(); // re-advertised all along: no reset
        now += 500;
    }
    assert_eq!(dials, vec![0, 1_000, 3_000, 7_000, 15_000, 31_000, 63_000, 123_000, 183_000]);

    // A connection that closes before READY backs off too; READY resets it.
    let mut d = wanted(&[ep(1)]);
    d.poll(0, &OnLink).unwrap();
    d.connected(0, ep(1)).unwrap();
    d.closed(10, ep(1)).unwrap();
    assert_eq!(d.poll(1_009, &OnLink), Ok(vec![]));
    assert_eq!(d.poll(1_010, &OnLink), Ok(vec![ep(1)]));
    d.connected(1_010, ep(1)).unwrap();
    d.ready(ep(1)).unwrap();
    d.closed(2_000, ep(1)).unwrap();
    assert_eq!(d.poll(2_000, &OnLink), Ok(vec![ep(1)]), "after READY no backoff");
}

#[test]
fn t15_thirty_dials_per_minute() {
    let many: Vec<Endpoint> = (1..=32).map(ep).collect();
    let mut d = wanted(&many);
    let mut count = 0;
    loop {
        let started = d.poll(0, &OnLink).unwrap();
        if started.is_empty() {
            break;
        }
        for e in started {
            count += 1;
            d.failed(0, e).unwrap();
        }
    }
    assert_eq!(count, 30, "30 dial attempts at most in any 60 s");
    assert_eq!(d.poll(59_999, &OnLink), Ok(vec![]), "window still full");
    assert_eq!(d.poll(60_000, &OnLink).unwrap().len(), 4, "window free again; 4 in progress at most");
}

#[test]
fn t15_endpoint_table_bounds() {
    let mut d = wanted(&[ep(1)]);
    d.seen(0, ep(1)).unwrap();
    assert_eq!(d.endpoints(0).unwrap(), vec![ep(1)], "deduplicated");

    // Last good endpoint survives eviction.
    let mut d = wanted(&[]);
    d.seen(0, ep(200)).unwrap();
    for e in d.poll(0, &OnLink).unwrap() {
        d.connected(0, e).unwrap();
    }
    d.ready(ep(200)).unwrap();
    for n in 1..=40 {
        d.seen(n as u64, ep(n)).unwrap();
    }
    let mut kept = d.endpoints(41).unwrap();
    kept.sort_by_key(|e| e.addr);
    let mut want: Vec<Endpoint> = (10..=40).map(ep).chain([ep(200)]).collect();
    want.sort_by_key(|e| e.addr);
    assert_eq!(kept, want, "the last good endpoint and the 31 newest others");

    // Forgotten 10 min after last seen.
    let mut d = wanted(&[ep(1)]);
    d.seen(5_000, ep(1)).unwrap();
    assert!(d.endpoints(604_999).unwrap().contains(&ep(1)));
    assert!(!d.endpoints(605_000).unwrap().contains(&ep(1)));
}

#[test]
fn t15_four_resolutions() {
    let mut d = wanted(&[]);
    for _ in 0..4 {
        assert_eq!(d.start_resolution(), Ok(true));
    }
    assert_eq!(d.start_resolution(), Ok(false), "a fifth waits");
    d.end_resolution().unwrap();
    assert_eq!(d.start_resolution(), Ok(true));
}

#[test]
fn t15_route_checked_before_each_dial() {
    let routes = Routes::default();
    let on_link = Route { ifindex: 3, via_gateway: false };
    routes.0.borrow_mut().insert(ep(1).addr, on_link);
    routes.0.borrow_mut().insert(ep(2).addr, Route { ifindex: 3, via_gateway: true });
    let mut d = wanted(&[ep(1), ep(2)]);
    assert_eq!(d.poll(0, &routes), Ok(vec![ep(1)]), "a gateway route is never dialled");
    assert!(!d.endpoints(0).unwrap().contains(&ep(2)), "and is forgotten");

    // The route changes between two dials of the same endpoint.
    d.failed(0, ep(1)).unwrap();
    routes.0.borrow_mut().insert(ep(1).addr, Route { ifindex: 2, via_gateway: false });
    assert_eq!(d.poll(1_000, &routes), Ok(vec![]), "now through another interface");
    assert!(!d.endpoints(1_000).unwrap().contains(&ep(1)));

    // No route at all.
    let empty = Routes::default();
    let mut d = wanted(&[ep(3)]);
    assert_eq!(d.poll(0, &empty), Ok(vec![]));
}

#[test]
fn t15_dial_window_slides() {
    let many: Vec<Endpoint> = (1..=32).map(ep).collect();
    let mut d = wanted(&many);
    let dial_until_blocked = |d: &mut Dialer, now: u64| -> usize {
        let mut n = 0;
        loop {
            let started = d.poll(now, &OnLink).unwrap();
            if started.is_empty() {
                return n;
            }
            for e in started {
                n += 1;
                d.failed(now, e).unwrap();
            }
        }
    };
    // Exactly 20 dials at 0 s (5 polls of 4, each failing at once).
    let mut n0 = 0;
    while n0 < 20 {
        let started = d.poll(0, &OnLink).unwrap();
        for e in started.into_iter().take(20 - n0) {
            n0 += 1;
            d.failed(0, e).unwrap();
        }
    }
    assert_eq!(dial_until_blocked(&mut d, 40_000), 10, "30 in the window");
    assert_eq!(dial_until_blocked(&mut d, 59_999), 0);
    // At 60 s the 20 from 0 s leave the window; the 10 from 40 s stay.
    assert_eq!(dial_until_blocked(&mut d, 60_000), 20, "sliding, not a fixed minute");
}

#[test]
fn t15_want_off_keeps_connections() {
    let mut d = wanted(&[ep(1), ep(2)]);
    for e in d.poll(0, &OnLink).unwrap() {
        d.connected(0, e).unwrap();
    }
    d.set_want(1, false).unwrap();
    d.seen(1, ep(3)).unwrap();
    assert_eq!(d.poll(1, &OnLink), Ok(vec![]), "no dials while WANT = 0");
    assert!(d.endpoints(1).unwrap().contains(&ep(1)), "connections and endpoints are kept");
    d.set_want(2, true).unwrap();
    assert_eq!(d.poll(2, &OnLink), Ok(vec![ep(3)]), "only the endpoint without a connection");
}

#[test]
fn t15_evicted_endpoint_loses_its_backoff() {
    let mut d = wanted(&[ep(1)]);
    assert_eq!(d.poll(0, &OnLink), Ok(vec![ep(1)]));
    d.failed(0, ep(1)).unwrap();
    assert_eq!(d.backoff_until(ep(1)), Ok(Some(1_000)));
    d.set_want(0, false).unwrap();
    for n in 2..=33 {
        d.seen(n as u64, ep(n)).unwrap();
    }
    assert_eq!(d.backoff_until(ep(1)), Ok(None), "evicted as the oldest");
    d.seen(40, ep(1)).unwrap();
    assert_eq!(d.backoff_until(ep(1)), Ok(Some(0)), "re-added fresh, no stale backoff");
}

/// A new daemon connection starts from nothing (§9.1), but
/// the 30-dials-in-60-s window carries over, so reconnecting cannot reset it.
#[test]
fn dial_rate_window_survives_a_new_session() {
    let eps: Vec<Endpoint> = (1..=40).map(ep).collect();
    let mut d = wanted(&eps);
    let mut dialled = 0;
    let mut now = 0;
    while dialled < 30 {
        for e in d.poll(now, &OnLink).unwrap() {
            d.failed(now, e).unwrap();
            dialled += 1;
        }
        now += 1;
    }
    let mut next = d.new_session();
    next.set_want(now, true).unwrap();
    for &e in &eps {
        next.seen(now, e).unwrap();
    }
    assert!(next.poll(now, &OnLink).unwrap().is_empty(), "30 dials already in this 60 s window");
    assert!(!next.poll(60_000, &OnLink).unwrap().is_empty(), "the window has moved on");
}

/// The kernel route check runs in the dial task: an endpoint
/// that fails it is forgotten (§9.2) and its dial slot is free again.
#[test]
fn route_failure_forgets_the_endpoint() {
    let mut d = wanted(&[ep(1), ep(2), ep(3), ep(4), ep(5)]);
    let first = d.poll(0, &OnLink).unwrap();
    assert_eq!(first.len(), 4);
    d.route_failed(first[0]).unwrap();
    assert!(!d.endpoints(0).unwrap().contains(&first[0]));
    assert_eq!(d.poll(0, &OnLink).unwrap(), vec![ep(5)], "the freed slot dials the next endpoint");
}

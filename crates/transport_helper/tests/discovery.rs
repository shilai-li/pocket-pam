//! §9.2: endpoints only from answers on one interface, TTL and goodbye
//! handling, and what is still missing.

use std::net::{IpAddr, Ipv4Addr};
use transport_helper::discovery::Discovery;
use transport_helper::endpoints::Endpoint;
use transport_helper::mdns::Record;

const INST: &str = "0123456789abcdef._pocketpam._tcp.local";

fn records(port: u16, addr: [u8; 4], ttl: u32) -> Vec<Record> {
    vec![
        Record::Instance { instance: INST.into(), ttl },
        Record::Srv { instance: INST.into(), port, target: "phone.local".into(), ttl },
        Record::A { host: "phone.local".into(), addr: Ipv4Addr::from(addr), ttl },
    ]
}

#[test]
fn endpoint_from_one_interface() {
    let mut d = Discovery::new();
    d.on_records(0, 3, records(47860, [192, 168, 0, 189], 120));
    assert_eq!(d.endpoints(0), vec![Endpoint { addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 189)), port: 47860, ifindex: 3 }]);
    assert!(d.missing(0).is_empty());
    // Expired after its TTL; a goodbye removes it at once.
    assert!(d.endpoints(120_000).is_empty());
    d.on_records(0, 3, records(47860, [192, 168, 0, 189], 120));
    d.on_records(1, 3, vec![Record::Srv { instance: INST.into(), port: 47860, target: "phone.local".into(), ttl: 0 }]);
    assert!(d.endpoints(1).is_empty());
}

#[test]
fn no_pairing_across_interfaces() {
    let mut d = Discovery::new();
    // The port on interface 3, the address only on interface 2.
    d.on_records(0, 3, vec![Record::Srv { instance: INST.into(), port: 47860, target: "phone.local".into(), ttl: 120 }]);
    d.on_records(0, 2, vec![Record::A { host: "phone.local".into(), addr: Ipv4Addr::new(10, 0, 0, 7), ttl: 120 }]);
    assert!(d.endpoints(0).is_empty());
    let missing = d.missing(0);
    assert_eq!(missing.len(), 1, "an address query on interface 3");
    assert_eq!(missing[0].0, 3);
}

#[test]
fn ttl_capped_at_ten_minutes_and_caches_bounded() {
    let mut d = Discovery::new();
    d.on_records(0, 3, records(47860, [192, 168, 0, 189], u32::MAX));
    assert_eq!(d.endpoints(599_999).len(), 1);
    assert!(d.endpoints(600_000).is_empty());
    let mut d = Discovery::new();
    for i in 0..500u32 {
        d.on_records(0, 3, vec![Record::A { host: format!("h{i}.local"), addr: Ipv4Addr::from(i), ttl: 120 }]);
    }
    d.on_records(0, 3, records(47860, [192, 168, 0, 189], 120));
    assert_eq!(d.endpoints(0).len(), 1, "the newest answer is kept");
}

/// A resolution is in flight from its query until it is
/// answered (no longer missing) or 1 s passes; the same query is not sent
/// again for 5 s; candidates are taken least recently tried first, so more
/// than 4 missing records all get a turn.
#[test]
fn resolutions_last_until_answer_or_timeout_and_rotate() {
    use transport_helper::discovery::Resolver;
    let q = |n: u8| (3u32, vec![n]);
    let missing: Vec<(u32, Vec<u8>)> = (1..=6).map(q).collect();
    let mut r = Resolver::new();

    // Four start; none of them is free again until answered or timed out.
    let first: Vec<_> = (0..4).map(|_| r.start_next(0, &missing).unwrap()).collect();
    assert_eq!(r.in_flight(), 4);
    assert_eq!(r.settle(500, &missing), 0, "not answered, not timed out");
    assert_eq!(r.in_flight(), 4);

    // One is answered: it ends at once.
    let answered: Vec<_> = missing.iter().filter(|m| **m != first[0]).cloned().collect();
    assert_eq!(r.settle(600, &answered), 1);
    // The next candidate is one never tried, not a resend.
    let next = r.start_next(600, &answered).unwrap();
    assert!(!first.contains(&next), "untried records go first");

    // Timeouts end the rest; resends wait 5 s from their last send.
    assert_eq!(r.settle(1_000, &answered), 3);
    let fifth = r.start_next(1_000, &answered).unwrap();
    assert!(!first.contains(&fifth));
    assert_eq!(r.start_next(1_000, &answered), None, "everything else was sent under 5 s ago");
    assert_eq!(r.settle(2_000, &answered), 2);
    assert_eq!(r.start_next(4_999, &answered), None);
    assert!(r.start_next(5_000, &answered).is_some());
}

/// A query answered and then missing again (the answer was
/// withdrawn or expired) still waits 5 s from its last send.
#[test]
fn a_withdrawn_answer_keeps_the_retry_delay() {
    use transport_helper::discovery::Resolver;
    let q = (1u32, vec![42u8]);
    let mut r = Resolver::new();
    assert_eq!(r.start_next(100, std::slice::from_ref(&q)), Some(q.clone()));
    assert_eq!(r.settle(200, &[]), 1);
    assert_eq!(r.start_next(300, std::slice::from_ref(&q)), None);
    assert_eq!(r.start_next(5_100, std::slice::from_ref(&q)), Some(q));
}

#[test]
fn unrelated_high_ttl_addresses_never_evict_phone_address() {
    let mut d = Discovery::new();
    d.on_records(0, 3, records(47860, [192, 168, 0, 189], 120));
    assert_eq!(d.endpoints(0).len(), 1);
    // Flood 500 unrelated high-TTL A/AAAA records on the same interface.
    for i in 0..500u32 {
        d.on_records(
            1,
            3,
            vec![
                Record::A { host: format!("other-{i}.local"), addr: Ipv4Addr::from(0xc0a8_0001 + i), ttl: 600 },
                Record::Aaaa {
                    host: format!("other-{i}.local"),
                    addr: std::net::Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, (i >> 16) as u16, i as u16),
                    ttl: 600,
                },
            ],
        );
    }
    assert_eq!(
        d.endpoints(1),
        vec![Endpoint { addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 189)), port: 47860, ifindex: 3 }],
        "unrelated LAN A/AAAA records must not evict an active phone address"
    );
}

#[test]
fn same_packet_address_before_srv_is_accepted() {
    let mut d = Discovery::new();
    d.on_records(
        0,
        3,
        vec![
            Record::A { host: "phone.local".into(), addr: Ipv4Addr::new(192, 168, 0, 189), ttl: 120 },
            Record::Srv { instance: INST.into(), port: 47860, target: "phone.local".into(), ttl: 120 },
        ],
    );
    assert_eq!(
        d.endpoints(0),
        vec![Endpoint { addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 189)), port: 47860, ifindex: 3 }]
    );
}

#[test]
fn endpoints_capped_at_max_entries() {
    let mut d = Discovery::new();
    let mut recs = Vec::new();
    for i in 0..16u16 {
        let inst = format!("{i:016x}._pocketpam._tcp.local");
        recs.push(Record::Srv { instance: inst, port: 47860 + i, target: "shared.local".into(), ttl: 120 });
    }
    for j in 1..=16u8 {
        recs.push(Record::A { host: "shared.local".into(), addr: Ipv4Addr::new(192, 168, 0, j), ttl: 120 });
    }
    d.on_records(0, 3, recs);
    assert_eq!(d.endpoints(0).len(), 64, "SRV x A fan-out must be bounded at MAX_ENTRIES");
}

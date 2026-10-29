//! mDNS response parsing for §9.2 discovery: answers with and without name
//! compression, foreign and malformed names ignored, hostile packets refused.

use std::net::{Ipv4Addr, Ipv6Addr};
use transport_helper::mdns::{browse_query, instance_label, parse_response, Record, SERVICE};

fn name(n: &str) -> Vec<u8> {
    let mut v = Vec::new();
    for l in n.split('.') {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

fn rr(owner: &[u8], rtype: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut v = owner.to_vec();
    v.extend_from_slice(&rtype.to_be_bytes());
    v.extend_from_slice(&0x8001u16.to_be_bytes()); // IN, cache flush
    v.extend_from_slice(&ttl.to_be_bytes());
    v.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    v.extend_from_slice(rdata);
    v
}

fn response(answers: &[Vec<u8>]) -> Vec<u8> {
    let mut v = vec![0, 0, 0x84, 0x00, 0, 0];
    v.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    v.extend_from_slice(&[0, 0, 0, 0]);
    for a in answers {
        v.extend_from_slice(a);
    }
    v
}

const INST: &str = "0123456789abcdef._pocketpam._tcp.local";

fn srv(port: u16, target: &[u8]) -> Vec<u8> {
    let mut d = vec![0, 0, 0, 0];
    d.extend_from_slice(&port.to_be_bytes());
    d.extend_from_slice(target);
    d
}

#[test]
fn a_full_answer() {
    let msg = response(&[
        rr(&name(SERVICE), 12, 4500, &name(INST)),
        rr(&name(INST), 33, 120, &srv(47860, &name("android-1.local"))),
        rr(&name("android-1.local"), 1, 120, &[192, 168, 0, 189]),
        rr(&name("android-1.local"), 28, 120, &Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4).octets()),
        rr(&name(INST), 16, 4500, &[0]),
    ]);
    let records = parse_response(&msg).expect("valid");
    assert_eq!(
        records,
        vec![
            Record::Instance { instance: INST.into(), ttl: 4500 },
            Record::Srv { instance: INST.into(), port: 47860, target: "android-1.local".into(), ttl: 120 },
            Record::A { host: "android-1.local".into(), addr: Ipv4Addr::new(192, 168, 0, 189), ttl: 120 },
            Record::Aaaa { host: "android-1.local".into(), addr: Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4), ttl: 120 },
        ]
    );
}

#[test]
fn compressed_names_and_case() {
    // The PTR's rdata points back to the owner name's "_pocketpam" suffix.
    let mut msg = response(&[]);
    let owner_at = msg.len();
    msg.extend(name("_POCKETPAM._tcp.local"));
    msg.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 60]);
    let rdata = {
        let mut d = vec![16];
        d.extend_from_slice(b"0123456789abcdef");
        d.extend_from_slice(&[0xc0, owner_at as u8]);
        d
    };
    msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    msg.extend(rdata);
    msg[7] = 1; // one answer
    assert_eq!(parse_response(&msg), Some(vec![Record::Instance { instance: INST.into(), ttl: 60 }]));
}

#[test]
fn foreign_and_malformed_names_are_ignored() {
    // DNS names are case-insensitive: an upper-case instance is the same name.
    let upper = response(&[rr(&name(SERVICE), 12, 60, &name("0123456789ABCDEF._pocketpam._tcp.local"))]);
    assert_eq!(parse_response(&upper), Some(vec![Record::Instance { instance: INST.into(), ttl: 60 }]));
    for bad in ["0123456789abcde", "0123456789abcdeg", "evil.0123456789abcdef", "0123456789abcdef0"] {
        let inst = format!("{bad}._pocketpam._tcp.local");
        let msg = response(&[rr(&name(SERVICE), 12, 60, &name(&inst))]);
        assert_eq!(parse_response(&msg), Some(vec![]), "{bad}");
    }
    let other = response(&[rr(&name("_http._tcp.local"), 12, 60, &name("x._http._tcp.local"))]);
    assert_eq!(parse_response(&other), Some(vec![]));
    assert_eq!(instance_label(INST), Some("0123456789abcdef"));
}

#[test]
fn hostile_packets_are_refused() {
    // A pointer loop.
    let mut looped = response(&[]);
    looped[7] = 1;
    let at = looped.len();
    looped.extend_from_slice(&[0xc0, at as u8]);
    looped.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 60, 0, 0]);
    assert_eq!(parse_response(&looped), None);
    // Truncated record data, a query, an error response, a too-short packet.
    let full = response(&[rr(&name(SERVICE), 12, 60, &name(INST))]);
    assert_eq!(parse_response(&full[..full.len() - 3]), None);
    assert_eq!(parse_response(&browse_query()), None, "a query is not a response");
    let mut err = full.clone();
    err[3] = 0x03;
    assert_eq!(parse_response(&err), None);
    assert_eq!(parse_response(&[0; 11]), None);
    // A pointer past the end, and a reserved label type.
    let mut past = response(&[]);
    past[7] = 1;
    past.extend_from_slice(&[0xc0, 0xff, 0, 12, 0, 1, 0, 0, 0, 60, 0, 0]);
    assert_eq!(parse_response(&past), None);
    let mut reserved = response(&[]);
    reserved[7] = 1;
    reserved.extend_from_slice(&[0x80, 0, 0, 12, 0, 1, 0, 0, 0, 60, 0, 0]);
    assert_eq!(parse_response(&reserved), None);
}

#[test]
fn browse_query_shape() {
    let q = browse_query();
    assert_eq!(&q[..12], &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&q[12..], &[name(SERVICE), vec![0, 12, 0, 1]].concat()[..]);
}

/// A PTR or SRV name must end exactly at its record's
/// RDLENGTH; one that runs past it (into the next record or beyond) makes
/// the packet malformed. Compression pointers to earlier names still work.
#[test]
fn rdata_names_end_at_rdlength() {
    // SRV whose RDLENGTH covers only the first length byte of its target.
    let mut bad_srv = name(INST);
    bad_srv.extend_from_slice(&[0, 33, 0x80, 1, 0, 0, 0, 120, 0, 7, 0, 0, 0, 0, 0, 80]);
    bad_srv.extend_from_slice(&name("phone.local"));
    assert_eq!(parse_response(&response(&[bad_srv])), None);

    // PTR whose RDLENGTH is one byte short of its name.
    let target = name(INST);
    let mut bad_ptr = name(SERVICE);
    bad_ptr.extend_from_slice(&[0, 12, 0x80, 1, 0, 0, 0, 120]);
    bad_ptr.extend_from_slice(&((target.len() - 1) as u16).to_be_bytes());
    bad_ptr.extend_from_slice(&target);
    assert_eq!(parse_response(&response(&[bad_ptr])), None);

    // Exactly sized names are still accepted, compressed or not.
    let ok = response(&[rr(&name(SERVICE), 12, 120, &name(INST)), rr(&name(INST), 33, 120, &srv(80, &[0xc0, 12]))]);
    assert_eq!(parse_response(&ok).map(|r| r.len()), Some(2));
}

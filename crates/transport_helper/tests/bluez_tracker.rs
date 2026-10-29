//! BlueZ device tracking without D-Bus, docs/protocol_v2.md §9.3 point 1 and
//! revision 39 ("seen now"): synthetic `org.bluez.Device1` properties in, the
//! devices the helper may dial out. The D-Bus plumbing around it is exercised
//! against the real BlueZ in the disposable VM.

use std::collections::HashMap;

use transport_helper::ble::{AddrType, SERVICE_UUID};
use transport_helper::bluez::{discovery_filter, parse_address, psm_from_service_data, Interfaces, ManagedObjects, Props, Tracker};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const HCI0: &str = "/org/bluez/hci0";

fn path(s: &str) -> OwnedObjectPath {
    OwnedObjectPath::try_from(s).unwrap()
}

fn dev(n: u8) -> OwnedObjectPath {
    path(&format!("{HCI0}/dev_AA_BB_CC_DD_EE_{n:02X}"))
}

fn owned<'a>(v: impl Into<Value<'a>>) -> OwnedValue {
    let v: Value<'a> = v.into();
    OwnedValue::try_from(v).unwrap()
}

fn service_data(uuid: &str, bytes: &[u8]) -> OwnedValue {
    let mut d: HashMap<String, Value> = HashMap::new();
    d.insert(uuid.to_string(), Value::from(bytes.to_vec()));
    owned(d)
}

/// The properties BlueZ puts on an advertising device object.
fn props(n: u8, psm: u16, rssi: bool) -> Props {
    let mut p: Props = HashMap::new();
    p.insert("Address".into(), owned(format!("AA:BB:CC:DD:EE:{n:02X}")));
    p.insert("AddressType".into(), owned("public"));
    p.insert("ServiceData".into(), service_data(SERVICE_UUID, &psm.to_be_bytes()));
    if rssi {
        p.insert("RSSI".into(), owned(-52i16));
    }
    p
}

fn ifaces(p: Props) -> Interfaces {
    let mut i: Interfaces = HashMap::new();
    i.insert("org.bluez.Device1".into(), p);
    i
}

fn window() -> Tracker {
    let mut t = Tracker::new();
    t.begin_window(path(HCI0));
    t
}

fn rssi() -> Props {
    let mut p: Props = HashMap::new();
    p.insert("RSSI".into(), owned(-60i16));
    p
}

#[test]
fn t16_bluez_a_cached_device_without_rssi_is_not_reported_until_it_is_received() {
    let mut t = window();
    assert_eq!(t.added(&dev(1), &ifaces(props(1, 0x85, false))), None, "cached: no RSSI, nothing proves it is here now");
    assert_eq!(t.devices(), 1, "but it is remembered, to be reported when it is received");
    let got = t.changed(&dev(1), &rssi(), &[]).expect("RSSI arrived: received now");
    assert_eq!(got.psm, 0x85);
    assert_eq!(got.addr, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
    assert_eq!(got.addr_type, AddrType::Public);
    assert_eq!(got.key.0, dev(1).as_str());
}

#[test]
fn t16_bluez_a_device_added_with_rssi_is_reported_at_once() {
    let mut t = window();
    let got = t.added(&dev(2), &ifaces(props(2, 0x00FF, true))).expect("received now");
    assert_eq!(got.psm, 0x00FF);
}

#[test]
fn t16_bluez_the_snapshot_reports_only_what_has_rssi_and_in_a_stable_order() {
    let mut t = window();
    let mut objects: ManagedObjects = HashMap::new();
    objects.insert(dev(3), ifaces(props(3, 0x85, true)));
    objects.insert(dev(1), ifaces(props(1, 0x85, true)));
    objects.insert(dev(2), ifaces(props(2, 0x85, false)));
    objects.insert(path(HCI0), HashMap::new()); // the adapter itself
    let got = t.load(&objects);
    assert_eq!(got.iter().map(|g| g.addr[5]).collect::<Vec<_>>(), vec![1, 3]);
}

#[test]
fn t16_bluez_service_data_must_be_exactly_the_psm_in_range() {
    for (name, bytes) in [
        ("empty", vec![]),
        ("one byte", vec![0x85]),
        ("three bytes", vec![0x00, 0x00, 0x85]),
        ("psm 0", vec![0x00, 0x00]),
        ("psm 0x7f", vec![0x00, 0x7F]),
        ("psm 0x100", vec![0x01, 0x00]),
        ("psm 0xffff", vec![0xFF, 0xFF]),
    ] {
        let mut t = window();
        let mut p = props(1, 0x85, true);
        p.insert("ServiceData".into(), service_data(SERVICE_UUID, &bytes));
        assert_eq!(psm_from_service_data(&p), None, "{name}");
        assert_eq!(t.added(&dev(1), &ifaces(p)), None, "{name}");
        assert_eq!(t.devices(), 0, "{name}: a device that fails point 1 is not even kept");
    }
}

#[test]
fn t16_bluez_only_our_uuid_counts() {
    let mut t = window();
    let mut p = props(1, 0x85, true);
    p.insert("ServiceData".into(), service_data("0000180f-0000-1000-8000-00805f9b34fb", &[0x00, 0x85]));
    assert_eq!(t.added(&dev(1), &ifaces(p)), None);
    assert_eq!(t.devices(), 0);
    // BlueZ prints UUIDs in lower case; an upper-case spelling is the same UUID.
    let mut q = props(2, 0x85, true);
    q.insert("ServiceData".into(), service_data(&SERVICE_UUID.to_uppercase(), &[0x00, 0x85]));
    assert!(t.added(&dev(2), &ifaces(q)).is_some());
}

#[test]
fn t16_bluez_nothing_is_reported_outside_a_window() {
    let mut t = Tracker::new();
    assert_eq!(t.added(&dev(1), &ifaces(props(1, 0x85, true))), None, "no window yet");
    let mut t = window();
    t.end_window();
    assert_eq!(t.added(&dev(1), &ifaces(props(1, 0x85, true))), None, "the window is over");
    assert_eq!(t.devices(), 0);
}

#[test]
fn t16_bluez_a_device_of_another_adapter_is_ignored() {
    let mut t = window();
    let other = path("/org/bluez/hci1/dev_AA_BB_CC_DD_EE_01");
    assert_eq!(t.added(&other, &ifaces(props(1, 0x85, true))), None);
    let lookalike = path("/org/bluez/hci0x/dev_AA_BB_CC_DD_EE_01");
    assert_eq!(t.added(&lookalike, &ifaces(props(1, 0x85, true))), None);
}

#[test]
fn t16_bluez_a_new_window_forgets_the_old_one() {
    let mut t = window();
    assert!(t.added(&dev(1), &ifaces(props(1, 0x85, true))).is_some());
    t.end_window();
    t.begin_window(path(HCI0));
    assert_eq!(t.devices(), 0);
    // The same device, cached by BlueZ without RSSI, is not reported again until it is received again.
    assert_eq!(t.added(&dev(1), &ifaces(props(1, 0x85, false))), None);
    assert!(t.changed(&dev(1), &rssi(), &[]).is_some());
}

#[test]
fn t16_bluez_a_device_is_reported_once_until_something_about_it_changes() {
    let mut t = window();
    assert!(t.added(&dev(1), &ifaces(props(1, 0x85, true))).is_some());
    assert_eq!(t.changed(&dev(1), &rssi(), &[]), None, "the same device, received again");
    // A private address rotates: the new address is news.
    let mut p: Props = HashMap::new();
    p.insert("Address".into(), owned("11:22:33:44:55:66"));
    let got = t.changed(&dev(1), &p, &[]).expect("a new address");
    assert_eq!(got.addr, [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    // A new PSM is news too.
    let mut q: Props = HashMap::new();
    q.insert("ServiceData".into(), service_data(SERVICE_UUID, &[0x00, 0x86]));
    assert_eq!(t.changed(&dev(1), &q, &[]).expect("a new PSM").psm, 0x86);
}

#[test]
fn t16_bluez_losing_rssi_or_service_data_withdraws_the_device() {
    let mut t = window();
    assert!(t.added(&dev(1), &ifaces(props(1, 0x85, true))).is_some());
    // RSSI invalidated (discovery stopped): a later change that is not a reception is not news.
    assert_eq!(t.changed(&dev(1), &HashMap::new(), &["RSSI".to_string()]), None);
    let mut n: Props = HashMap::new();
    n.insert("Alias".into(), owned("x"));
    assert_eq!(t.changed(&dev(1), &n, &[]), None, "no RSSI now, so not seen now");
    // ServiceData invalidated: not a PocketPAM phone any more.
    t.changed(&dev(1), &HashMap::new(), &["ServiceData".to_string()]);
    assert_eq!(t.changed(&dev(1), &rssi(), &[]), None);
}

#[test]
fn t16_bluez_a_removed_device_is_forgotten() {
    let mut t = window();
    t.added(&dev(1), &ifaces(props(1, 0x85, false)));
    assert_eq!(t.devices(), 1);
    t.removed(&dev(1), &["org.bluez.Device1".to_string()]);
    assert_eq!(t.devices(), 0);
    t.added(&dev(2), &ifaces(props(2, 0x85, false)));
    t.removed(&dev(2), &["org.bluez.Battery1".to_string()]);
    assert_eq!(t.devices(), 1, "another interface going away is not the device going away");
}

#[test]
fn t16_bluez_at_most_thirty_two_devices_are_kept() {
    let mut t = window();
    for n in 0..40u8 {
        t.added(&dev(n), &ifaces(props(n, 0x85, false)));
    }
    assert_eq!(t.devices(), 32);
}

#[test]
fn t16_bluez_a_random_address_keeps_its_type() {
    let mut t = window();
    let mut p = props(1, 0x85, true);
    p.insert("AddressType".into(), owned("random"));
    assert_eq!(t.added(&dev(1), &ifaces(p)).unwrap().addr_type, AddrType::Random);
}

#[test]
fn t16_bluez_addresses_parse_strictly() {
    assert_eq!(parse_address("AA:BB:CC:DD:EE:0F"), Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x0F]));
    assert_eq!(parse_address("aa:bb:cc:dd:ee:ff"), Some([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]));
    for bad in ["", "AA:BB:CC:DD:EE", "AA:BB:CC:DD:EE:FF:00", "AA-BB-CC-DD-EE-FF", "AAA:BB:CC:DD:EE:FF", "A:BB:CC:DD:EE:FF", "GG:BB:CC:DD:EE:FF"] {
        assert_eq!(parse_address(bad), None, "{bad:?}");
    }
}

/// BlueZ 5.87 crashes (`bluetoothd` SIGSEGV in `is_filter_match`, swapped
/// `queue_find` arguments) when a client sets a discovery filter with UUIDs and a
/// device advertises a service UUID. The helper never sets one.
#[test]
fn t16_bluez_the_discovery_filter_never_names_a_uuid() {
    let f = discovery_filter();
    assert!(!f.contains_key("UUIDs"), "a UUID filter crashes bluetoothd 5.87");
    assert!(!f.contains_key("Pathloss") && !f.contains_key("RSSI"), "no proximity filter either");
    let mut keys: Vec<_> = f.keys().copied().collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["DuplicateData", "Transport"]);
    assert_eq!(f["Transport"], Value::new("le"), "LE only: no BR/EDR inquiry");
    assert_eq!(f["DuplicateData"], Value::new(true), "RSSI follows each reception");
}

// ---- a device first heard in a signal, whose address BlueZ has not given us ----------
//
// Observed on BlueZ (2026-10-03): when BlueZ already had the phone's
// object but had not cached its ServiceData, the snapshot at the start of the window
// did not keep it, and every later PropertiesChanged carried RSSI and ServiceData but
// never Address. The window was lost; the next one, 20 s later, worked (38 s in all).

fn heard(n: u8, psm: u16) -> Props {
    let mut p: Props = HashMap::new();
    p.insert("RSSI".into(), owned(-60i16));
    p.insert("ServiceData".into(), service_data(SERVICE_UUID, &psm.to_be_bytes()));
    let _ = n;
    p
}

fn address_only(n: u8) -> Props {
    let mut p: Props = HashMap::new();
    p.insert("Address".into(), owned(format!("AA:BB:CC:DD:EE:{n:02X}")));
    p.insert("AddressType".into(), owned("random"));
    p
}

#[test]
fn t16_bluez_a_device_heard_without_its_address_is_completed_by_one_read() {
    let mut t = window();
    // Heard in a signal, never in the snapshot: no address to dial yet.
    assert_eq!(t.changed(&dev(1), &heard(1, 0x85), &[]), None);
    assert_eq!(t.take_incomplete(), vec![dev(1)], "it passed point 1 and was received now, so its address is asked for");
    assert_eq!(t.take_incomplete(), vec![], "once per device and window");
    // The read comes back with the address: now it is reported, with the PSM it advertised.
    let got = t.update(&dev(1), &address_only(1)).expect("complete now");
    assert_eq!(got.psm, 0x85);
    assert_eq!(got.addr, [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01]);
    assert_eq!(got.addr_type, AddrType::Random);
    assert_eq!(t.take_incomplete(), vec![]);
}

#[test]
fn t16_bluez_a_device_that_fails_point_one_is_never_asked_about() {
    let mut t = window();
    for (n, psm) in [(1u8, 0x0040u16), (2, 0x0100), (3, 0)] {
        assert_eq!(t.changed(&dev(n), &heard(n, psm), &[]), None);
    }
    let mut other_uuid = heard(4, 0x85);
    other_uuid.insert("ServiceData".into(), service_data("0000180f-0000-1000-8000-00805f9b34fb", &[0x00, 0x85]));
    assert_eq!(t.changed(&dev(4), &other_uuid, &[]), None);
    assert_eq!(t.take_incomplete(), vec![], "no BlueZ call on a device that did not pass point 1 (§9.3)");
    assert_eq!(t.devices(), 0);
}

#[test]
fn t16_bluez_a_device_with_its_address_from_the_snapshot_needs_no_read() {
    let mut t = window();
    let mut objects: ManagedObjects = HashMap::new();
    objects.insert(dev(1), ifaces(props(1, 0x85, false)));
    assert!(t.load(&objects).is_empty(), "cached, not received yet");
    assert!(t.changed(&dev(1), &rssi(), &[]).is_some());
    assert_eq!(t.take_incomplete(), vec![]);
}

#[test]
fn t16_bluez_a_device_not_yet_received_is_not_asked_about() {
    // ServiceData but no RSSI (cached, not seen now): nothing proves it is here, so no call.
    let mut t = window();
    let mut p: Props = HashMap::new();
    p.insert("ServiceData".into(), service_data(SERVICE_UUID, &[0x00, 0x85]));
    assert_eq!(t.added(&dev(1), &ifaces(p)), None);
    assert_eq!(t.take_incomplete(), vec![]);
    // Once it is received (RSSI), its address is asked for.
    assert_eq!(t.changed(&dev(1), &rssi(), &[]), None);
    assert_eq!(t.take_incomplete(), vec![dev(1)]);
}

#[test]
fn t16_bluez_nothing_is_asked_outside_a_window() {
    let mut t = window();
    assert_eq!(t.changed(&dev(1), &heard(1, 0x85), &[]), None);
    t.end_window();
    assert_eq!(t.take_incomplete(), vec![]);
}

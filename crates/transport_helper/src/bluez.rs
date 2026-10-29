//! BlueZ over D-Bus for the helper (docs/protocol_v2.md §9.3): discovery
//! windows (LE only, no UUID filter, see [`discovery_filter`]), the "seen now"
//! rule, and LE L2CAP connections from [`crate::l2cap`].
//!
//! The helper changes no adapter setting other than discovery: it never powers
//! the adapter, never pairs, never connects through BlueZ, and calls no method
//! on a device. A device is reported only when its `ServiceData` for the service
//! UUID is exactly the 2-byte PSM in range (point 1) **and** its `RSSI`
//! property is present after the window's discovery started: BlueZ keeps
//! device objects for minutes and clears `RSSI` when discovery stops, so a
//! cached object proves nothing about a phone being here now (revision 39).
//!
//! Nothing here logs a Bluetooth address, a device name, or service data (§11).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use tokio::sync::mpsc;
use zbus::message::Type as MessageType;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::{Connection, MatchRule, MessageStream};

use crate::ble::{parse_service_data, AddrType, DeviceKey, Target, SERVICE_UUID};
use crate::ble_io::{BleBackend, BleEvent, BleLink, BleSession, ConnectFuture};
use crate::l2cap;

const BLUEZ: &str = "org.bluez";
const ADAPTER_IFACE: &str = "org.bluez.Adapter1";
const DEVICE_IFACE: &str = "org.bluez.Device1";
const OBJECT_MANAGER: &str = "org.freedesktop.DBus.ObjectManager";
const PROPERTIES: &str = "org.freedesktop.DBus.Properties";

pub type Props = HashMap<String, OwnedValue>;
pub type Interfaces = HashMap<String, Props>;
pub type ManagedObjects = HashMap<OwnedObjectPath, Interfaces>;

/// Devices kept per window (the §2 bound of 32, with room for the ones that
/// advertise nothing of ours being skipped before they are counted).
const MAX_TRACKED: usize = 32;

/// `AA:BB:CC:DD:EE:FF` as bytes, in the order printed.
pub fn parse_address(text: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = text.split(':');
    for byte in &mut out {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

fn addr_type(text: &str) -> Option<AddrType> {
    match text {
        "public" => Some(AddrType::Public),
        "random" => Some(AddrType::Random),
        _ => None,
    }
}

fn string(props: &Props, key: &str) -> Option<String> {
    props.get(key).and_then(|v| String::try_from(v.try_clone().ok()?).ok())
}

/// The PSM in the device's `ServiceData` for the service UUID, if it passes
/// §9.3 point 1: the entry exists and is exactly the 2-byte PSM in range.
pub fn psm_from_service_data(props: &Props) -> Option<u16> {
    let value = props.get("ServiceData")?.try_clone().ok()?;
    let data: HashMap<String, OwnedValue> = HashMap::try_from(value).ok()?;
    let entry = data.iter().find(|(uuid, _)| uuid.eq_ignore_ascii_case(SERVICE_UUID))?.1.try_clone().ok()?;
    let bytes: Vec<u8> = Vec::try_from(entry).ok()?;
    parse_service_data(&bytes)
}

/// What the helper remembers of a device that advertises the service.
#[derive(Debug, Clone, Default)]
struct Device {
    addr: Option<[u8; 6]>,
    addr_type: Option<AddrType>,
    psm: Option<u16>,
    /// `RSSI` is present: BlueZ received the device since discovery started.
    rssi: bool,
    /// What was last reported, so a repeat is not sent again.
    reported: Option<([u8; 6], AddrType, u16)>,
    /// Its address was asked for in this window (once).
    asked: bool,
}

impl Device {
    /// Applies properties (a snapshot, an added object, or a change).
    fn apply(&mut self, props: &Props) {
        if let Some(a) = string(props, "Address").as_deref().and_then(parse_address) {
            self.addr = Some(a);
        }
        if let Some(t) = string(props, "AddressType").as_deref().and_then(addr_type) {
            self.addr_type = Some(t);
        }
        if props.contains_key("ServiceData") {
            self.psm = psm_from_service_data(props);
        }
        if props.contains_key("RSSI") {
            self.rssi = true;
        }
    }

    fn invalidate(&mut self, names: &[String]) {
        for n in names {
            match n.as_str() {
                "RSSI" => self.rssi = false,
                "ServiceData" => self.psm = None,
                _ => {}
            }
        }
    }

    /// The target to report now, if the device qualifies and is news.
    fn news(&mut self, key: &OwnedObjectPath) -> Option<Target> {
        let (addr, addr_type, psm) = (self.addr?, self.addr_type?, self.psm?);
        if !self.rssi || self.reported == Some((addr, addr_type, psm)) {
            return None;
        }
        self.reported = Some((addr, addr_type, psm));
        Some(Target { key: DeviceKey(key.as_str().to_string()), addr, addr_type, psm })
    }
}

#[derive(Debug, Clone, Copy)]
struct Adapter {
    addr: [u8; 6],
    addr_type: AddrType,
}

enum Cmd {
    /// A window opens (`true`) or ends (`false`).
    Discovery(bool),
    /// Scanning stops while a connection is made, and the task says when it has
    /// (measured on virtual controllers: an LE connection did not complete while
    /// BlueZ was scanning, and did at once when it was not).
    Pause(tokio::sync::oneshot::Sender<()>),
    /// The connection did not succeed: scanning goes on if the window is still open.
    Resume,
}

/// The real BlueZ.
#[derive(Debug, Clone, Default)]
pub struct BluezBackend;

impl BleBackend for BluezBackend {
    fn open(&self) -> BleSession {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (ev_tx, ev_rx) = mpsc::unbounded_channel();
        let adapter = Arc::new(Mutex::new(None));
        tokio::spawn(task(cmd_rx, ev_tx, Arc::clone(&adapter)));
        BleSession { link: Arc::new(BluezLink { cmd: cmd_tx, adapter }), events: ev_rx }
    }
}

struct BluezLink {
    cmd: mpsc::UnboundedSender<Cmd>,
    adapter: Arc<Mutex<Option<Adapter>>>,
}

impl Drop for BluezLink {
    /// The session is over: the task stops, which stops discovery.
    fn drop(&mut self) {
        let _ = self.cmd.send(Cmd::Discovery(false));
        // The task sees the closed command channel after StopDiscovery.
    }
}

impl BleLink for BluezLink {
    fn discovery(&self, on: bool) {
        let _ = self.cmd.send(Cmd::Discovery(on));
    }

    fn connect(&self, target: Target) -> ConnectFuture {
        let from = self.adapter.lock().ok().and_then(|a| a.map(|a| (a.addr, a.addr_type)));
        let cmd = self.cmd.clone();
        Box::pin(async move {
            /// Scanning resumes unless the connection succeeded: on an error, a
            /// timeout (the future is dropped), or any other end.
            struct ResumeUnlessDone {
                cmd: mpsc::UnboundedSender<Cmd>,
                done: bool,
            }
            impl Drop for ResumeUnlessDone {
                fn drop(&mut self) {
                    if !self.done {
                        let _ = self.cmd.send(Cmd::Resume);
                    }
                }
            }
            let mut guard = ResumeUnlessDone { cmd: cmd.clone(), done: false };
            let (tx, rx) = tokio::sync::oneshot::channel();
            if cmd.send(Cmd::Pause(tx)).is_ok() {
                let _ = rx.await;
            }
            // The adapter BlueZ named is the one the connection leaves from.
            let fd = l2cap::connect(&target, from).await?;
            guard.done = true;
            Ok(fd)
        })
    }
}

/// The first powered adapter BlueZ lists.
async fn find_adapter(conn: &Connection) -> Option<(OwnedObjectPath, Adapter)> {
    let reply = conn.call_method(Some(BLUEZ), "/", Some(OBJECT_MANAGER), "GetManagedObjects", &()).await.ok()?;
    let objects: ManagedObjects = reply.body().deserialize().ok()?;
    let mut found: Vec<(OwnedObjectPath, Adapter)> = objects
        .into_iter()
        .filter_map(|(path, ifaces)| {
            let props = ifaces.get(ADAPTER_IFACE)?;
            let powered = props.get("Powered").and_then(|v| bool::try_from(v.try_clone().ok()?).ok()).unwrap_or(false);
            if !powered {
                return None;
            }
            let addr = string(props, "Address").as_deref().and_then(parse_address)?;
            let addr_type = string(props, "AddressType").as_deref().and_then(addr_type).unwrap_or(AddrType::Public);
            Some((path, Adapter { addr, addr_type }))
        })
        .collect();
    found.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    found.into_iter().next()
}

/// All properties of one device (`org.freedesktop.DBus.Properties.GetAll`): only
/// for a device the tracker says has passed §9.3 point 1.
async fn read_device(conn: &Connection, path: &OwnedObjectPath) -> Option<Props> {
    let reply = conn.call_method(Some(BLUEZ), path.as_str(), Some(PROPERTIES), "GetAll", &(DEVICE_IFACE,)).await.ok()?;
    reply.body().deserialize().ok()
}

/// Reads every device the tracker named and reports those that are now complete.
async fn complete_devices(conn: &Connection, tracker: &mut Tracker, ev: &mpsc::UnboundedSender<BleEvent>) {
    for path in tracker.take_incomplete() {
        if let Some(props) = read_device(conn, &path).await {
            if let Some(t) = tracker.update(&path, &props) {
                let _ = ev.send(BleEvent::Sighting(t));
            }
        }
    }
}

async fn snapshot(conn: &Connection) -> Option<ManagedObjects> {
    let reply = conn.call_method(Some(BLUEZ), "/", Some(OBJECT_MANAGER), "GetManagedObjects", &()).await.ok()?;
    reply.body().deserialize().ok()
}

/// The helper's picture of the devices in the current discovery window: which
/// advertise the service, and which of those BlueZ has received since discovery
/// started. It does no I/O, so its rules are tested with synthetic properties
/// (`tests/bluez_tracker.rs`).
#[derive(Default)]
pub struct Tracker {
    devices: HashMap<OwnedObjectPath, Device>,
    adapter_path: Option<OwnedObjectPath>,
    window: bool,
}

impl Tracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// A window opens on `adapter`: nothing seen before counts, and a cached
    /// device without `RSSI` proves nothing (revision 39).
    pub fn begin_window(&mut self, adapter: OwnedObjectPath) {
        self.devices.clear();
        self.adapter_path = Some(adapter);
        self.window = true;
    }

    pub fn end_window(&mut self) {
        self.window = false;
        self.devices.clear();
    }

    pub fn window_open(&self) -> bool {
        self.window
    }

    /// Devices kept (only those that advertise the service).
    pub fn devices(&self) -> usize {
        self.devices.len()
    }

    fn under_adapter(&self, path: &OwnedObjectPath) -> bool {
        self.adapter_path.as_ref().is_some_and(|a| path.as_str().starts_with(&format!("{}/", a.as_str())))
    }

    /// Records a device's properties; returns it as a target if it qualifies
    /// inside a window and is news.
    pub fn update(&mut self, path: &OwnedObjectPath, props: &Props) -> Option<Target> {
        // Outside a window nothing is recorded: the next window starts from a
        // fresh snapshot of BlueZ's objects.
        if !self.window || !self.under_adapter(path) {
            return None;
        }
        // Only devices that advertise the service are kept; the rest are never
        // looked at again (and none is contacted).
        if !self.devices.contains_key(path) && (self.devices.len() >= MAX_TRACKED || psm_from_service_data(props).is_none()) {
            return None;
        }
        let dev = self.devices.entry(path.clone()).or_default();
        dev.apply(props);
        dev.news(path)
    }

    /// A snapshot of BlueZ's managed objects (`GetManagedObjects`).
    pub fn load(&mut self, objects: &ManagedObjects) -> Vec<Target> {
        let mut found: Vec<Target> = objects
            .iter()
            .filter_map(|(path, ifaces)| ifaces.get(DEVICE_IFACE).and_then(|props| self.update(path, props)))
            .collect();
        found.sort_by(|a, b| a.key.0.cmp(&b.key.0));
        found
    }

    /// `InterfacesAdded`.
    pub fn added(&mut self, path: &OwnedObjectPath, ifaces: &Interfaces) -> Option<Target> {
        ifaces.get(DEVICE_IFACE).and_then(|props| self.update(path, props))
    }

    /// `InterfacesRemoved`.
    pub fn removed(&mut self, path: &OwnedObjectPath, ifaces: &[String]) {
        if ifaces.iter().any(|i| i == DEVICE_IFACE) {
            self.devices.remove(path);
        }
    }

    /// Devices that passed point 1 and were received in this window but whose
    /// address or its type is not known: BlueZ's `PropertiesChanged` carries
    /// `RSSI` and `ServiceData`, never `Address`, so a device whose object was
    /// created before its service data was cached (or whose private address
    /// rotated) is complete only after one read of its properties, a call on a
    /// device that already passed point 1 (§9.3, revision 39). Each is named once
    /// per window; the caller reads it and feeds the result to
    /// [`Tracker::update`].
    pub fn take_incomplete(&mut self) -> Vec<OwnedObjectPath> {
        let mut out: Vec<OwnedObjectPath> = Vec::new();
        if !self.window {
            return out;
        }
        for (path, dev) in self.devices.iter_mut() {
            if dev.psm.is_some() && dev.rssi && (dev.addr.is_none() || dev.addr_type.is_none()) && !dev.asked {
                dev.asked = true;
                out.push(path.clone());
            }
        }
        out.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        out
    }

    /// `PropertiesChanged` on `org.bluez.Device1`.
    pub fn changed(&mut self, path: &OwnedObjectPath, changed: &Props, invalidated: &[String]) -> Option<Target> {
        if let Some(dev) = self.devices.get_mut(path) {
            dev.invalidate(invalidated);
        }
        self.update(path, changed)
    }
}

async fn task(mut cmd: mpsc::UnboundedReceiver<Cmd>, ev: mpsc::UnboundedSender<BleEvent>, shared: Arc<Mutex<Option<Adapter>>>) {
    let conn = match Connection::system().await {
        Ok(c) => c,
        Err(_) => {
            let _ = ev.send(BleEvent::Unavailable);
            return dead(&mut cmd, &ev).await;
        }
    };
    let rule = MatchRule::builder().msg_type(MessageType::Signal).sender(BLUEZ).expect("a valid bus name").build();
    let mut signals = match MessageStream::for_match_rule(rule, &conn, Some(256)).await {
        Ok(s) => s,
        Err(_) => {
            let _ = ev.send(BleEvent::Unavailable);
            return dead(&mut cmd, &ev).await;
        }
    };
    let mut tracker = Tracker::new();
    let mut adapter_path: Option<OwnedObjectPath> = None;
    // BlueZ is scanning for this window (false while paused for a connection).
    let mut scanning = false;
    // Log the missing-adapter condition once per state transition (§9.3).
    let mut logged_no_adapter = false;
    loop {
        tokio::select! {
            c = cmd.recv() => match c {
                None => {
                    if let (true, Some(a)) = (scanning, adapter_path.as_ref()) {
                        stop(&conn, a).await;
                    }
                    return;
                }
                Some(Cmd::Discovery(true)) => {
                    if tracker.window_open() {
                        continue;
                    }
                    let Some((path, adapter)) = find_adapter(&conn).await else {
                        if !logged_no_adapter {
                            logged_no_adapter = true;
                            eprintln!("pocket-pam-transport: Bluetooth: BlueZ lists no powered adapter");
                        }
                        let _ = ev.send(BleEvent::Unavailable);
                        continue;
                    };
                    logged_no_adapter = false;
                    if let Ok(mut s) = shared.lock() {
                        *s = Some(adapter);
                    }
                    tracker.begin_window(path.clone());
                    adapter_path = Some(path.clone());
                    if let Err(e) = start(&conn, &path).await {
                        // BlueZ's error name (org.bluez.Error.…) says why; it holds no address.
                        eprintln!("pocket-pam-transport: Bluetooth: starting discovery failed ({e})");
                        tracker.end_window();
                        let _ = ev.send(BleEvent::Unavailable);
                        continue;
                    }
                    scanning = true;
                    // Devices received since discovery started carry RSSI.
                    if let Some(objects) = snapshot(&conn).await {
                        for t in tracker.load(&objects) {
                            let _ = ev.send(BleEvent::Sighting(t));
                        }
                    }
                    complete_devices(&conn, &mut tracker, &ev).await;
                }
                Some(Cmd::Discovery(false)) => {
                    if let (true, Some(a)) = (scanning, adapter_path.as_ref()) {
                        stop(&conn, a).await;
                    }
                    scanning = false;
                    tracker.end_window();
                }
                Some(Cmd::Pause(done)) => {
                    if let (true, Some(a)) = (scanning, adapter_path.as_ref()) {
                        stop(&conn, a).await;
                        scanning = false;
                    }
                    let _ = done.send(());
                }
                Some(Cmd::Resume) => {
                    // Only inside the window, and never twice.
                    if let (true, false, Some(a)) = (tracker.window_open(), scanning, adapter_path.clone()) {
                        match start(&conn, &a).await {
                            Ok(()) => scanning = true,
                            Err(e) => eprintln!("pocket-pam-transport: Bluetooth: resuming discovery failed ({e})"),
                        }
                    }
                }
            },
            msg = signals.next() => {
                let Some(Ok(msg)) = msg else { break };
                if let Some(t) = handle_signal(&mut tracker, &msg) {
                    let _ = ev.send(BleEvent::Sighting(t));
                }
                complete_devices(&conn, &mut tracker, &ev).await;
            }
        }
    }
    let _ = ev.send(BleEvent::Unavailable);
    dead(&mut cmd, &ev).await;
}

/// A back end without BlueZ until the session ends: it answers every window
/// start with `Unavailable`, so the helper never holds TCP for a window that
/// cannot scan (§9.3, revision 44, review BTF-02).
async fn dead(cmd: &mut mpsc::UnboundedReceiver<Cmd>, ev: &mpsc::UnboundedSender<BleEvent>) {
    while let Some(c) = cmd.recv().await {
        match c {
            Cmd::Discovery(true) => {
                let _ = ev.send(BleEvent::Unavailable);
            }
            Cmd::Pause(done) => {
                let _ = done.send(());
            }
            Cmd::Discovery(false) | Cmd::Resume => {}
        }
    }
}

fn handle_signal(tracker: &mut Tracker, msg: &zbus::Message) -> Option<Target> {
    let header = msg.header();
    let (iface, member) = (header.interface()?, header.member()?);
    match (iface.as_str(), member.as_str()) {
        (OBJECT_MANAGER, "InterfacesAdded") => {
            let (path, ifaces) = msg.body().deserialize::<(OwnedObjectPath, Interfaces)>().ok()?;
            tracker.added(&path, &ifaces)
        }
        (OBJECT_MANAGER, "InterfacesRemoved") => {
            let (path, ifaces) = msg.body().deserialize::<(OwnedObjectPath, Vec<String>)>().ok()?;
            tracker.removed(&path, &ifaces);
            None
        }
        (PROPERTIES, "PropertiesChanged") => {
            let path = OwnedObjectPath::from(header.path()?.to_owned());
            let (iface, changed, invalidated) = msg.body().deserialize::<(String, Props, Vec<String>)>().ok()?;
            if iface == DEVICE_IFACE {
                tracker.changed(&path, &changed, &invalidated)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The discovery filter the helper sets: LE only, and duplicates reported so
/// that `RSSI` follows each reception ("seen now", revision 39). **It has no
/// `UUIDs` entry**, on purpose: BlueZ 5.87 crashes (`bluetoothd` dies with
/// SIGSEGV) in `is_filter_match()` when any client sets a UUID filter and a
/// nearby device advertises a service UUID, because `src/adapter.c` calls
/// `queue_find(eir_data->services, m->data, g_strcmp)` with the function and the
/// match data swapped (measured 2026-10-03 on virtual controllers, and read in
/// the source of the only published 5.87). The helper selects devices by their
/// `ServiceData` itself ([`psm_from_service_data`]), which is what §9.3 point 1
/// requires anyway; a crash of the host's `bluetoothd` would also drop the
/// other paired devices.
pub fn discovery_filter() -> HashMap<&'static str, Value<'static>> {
    let mut filter: HashMap<&'static str, Value<'static>> = HashMap::new();
    filter.insert("Transport", Value::new("le"));
    filter.insert("DuplicateData", Value::new(true));
    filter
}

/// `SetDiscoveryFilter` ([`discovery_filter`]) and `StartDiscovery`.
async fn start(conn: &Connection, adapter: &OwnedObjectPath) -> zbus::Result<()> {
    conn.call_method(Some(BLUEZ), adapter.as_str(), Some(ADAPTER_IFACE), "SetDiscoveryFilter", &(discovery_filter(),)).await?;
    conn.call_method(Some(BLUEZ), adapter.as_str(), Some(ADAPTER_IFACE), "StartDiscovery", &()).await?;
    Ok(())
}

async fn stop(conn: &Connection, adapter: &OwnedObjectPath) {
    let _ = conn.call_method(Some(BLUEZ), adapter.as_str(), Some(ADAPTER_IFACE), "StopDiscovery", &()).await;
}

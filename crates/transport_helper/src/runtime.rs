//! `pocket-pam-transport`'s I/O (docs/protocol_v2.md §9): the daemon
//! connection, TCP connections to the phone, DNS-SD discovery, and the
//! tailnet peer file (§9.4) around [`HelperSide`], [`Dialer`], and
//! [`Discovery`].
//!
//! The helper holds no keys and never looks inside Noise messages; it logs
//! no message contents, instance names, or TXT data.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::net::{TcpSocket, TcpStream, UnixStream};
use tokio::sync::{mpsc, watch, Notify};
use tokio::task::{AbortHandle, JoinSet};

use crate::ble::{BleDialer, DeviceKey, DiscoveryAction, Target, CONNECT_TIMEOUT_MS, PSM_MAX, PSM_MIN};
use crate::ble_io::{BleBackend, BleEvent};
use crate::dialer::Dialer;
use crate::discovery::{Discovery, Resolver};
use crate::endpoints::{src_on_link, validate, Endpoint, Interface, Route, RouteTable};
use crate::framing::{message_charge, read_limit, FramingError, PeerFramer};
use crate::mdns::{browse_query, parse_response, MAX_PACKET};
use crate::side::{HelperEvent, HelperIo, HelperSide, KIND_BLE};
use crate::stream::PeerStream;
use crate::sys::{interface_name, interfaces, kernel_route_ok, tailnet_dial_interface, MdnsSocket};
use crate::tailnet::{self, PeerFileError, NO_INTERFACE};
use transport_codec::transport_v2::{decode_transport_frame, TransportCodecError, HEADER_LEN, MAX_MESSAGE};

const RECONNECT: Duration = Duration::from_secs(1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(250);
const BROWSE_EVERY_MS: u64 = 5_000;
const INTERFACES_EVERY_MS: u64 = 30_000;
/// A phone that stops reading is dropped after this long (its 64 KiB
/// output limit is the other bound, §9.1).
const PEER_WRITE_STALL: Duration = Duration::from_secs(10);
/// The largest single read from a peer; [`read_limit`] usually allows less.
const READ_CHUNK: usize = 16 * 1024;
/// After the daemon's `CLOSE`, a peer's queued output gets this long to be
/// written before the socket closes (revision 35; the daemon waits 5 s for
/// `CLOSED`).
const CLOSE_FLUSH: Duration = Duration::from_secs(2);
/// The kernel route check before a dial gets this long within the overall
/// `CONNECT_TIMEOUT` budget.
const ROUTE_CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// mDNS packets handled per wake-up before other work gets a turn; the socket
/// stays readable, so the rest follow on the next turn.
const MDNS_PACKETS_PER_TURN: usize = 32;

#[derive(Debug, Clone)]
pub struct HelperConfig {
    pub daemon_socket: PathBuf,
    /// Browse `_pocketpam._tcp.local` (the product always does).
    pub mdns: bool,
    /// Endpoints dialled as if discovered, without §9.2 validation or the
    /// route check. Tests only: the binary passes none.
    pub static_endpoints: Vec<Endpoint>,
    /// Bluetooth LE (§9.3): `None` leaves the helper exactly as TCP-only. The
    /// product binary passes a back end only when started with `--bluetooth`.
    pub ble: Option<Arc<dyn BleBackend>>,
    /// Where the tailnet peers come from (§9.4).
    pub tailnet: TailnetPeers,
}

/// The source of the tailnet peers (§9.4).
#[derive(Debug, Clone)]
pub enum TailnetPeers {
    /// No tailnet peers.
    None,
    /// The root-owned peer file, read at each daemon connection and every
    /// 30 s; a missing file means no peers. The product binary uses
    /// [`tailnet::PEER_FILE`].
    File(PathBuf),
    /// A fixed list, already checked with [`tailnet::parse_peer_file`]'s
    /// rules. Test hosts only (they cannot have a root-owned file).
    Fixed(Vec<Ipv4Addr>),
}

/// What the last read of the tailnet peer file gave, so that each change is
/// logged once: the number of peers, or why the file was refused (§11: never
/// an address).
type TailnetNote = Option<Result<usize, PeerFileError>>;

/// Reads the tailnet peer file and brings the dialler's tailnet endpoints in
/// line with it (§9.4): each listed peer is seen now, so it never goes stale;
/// one no longer listed (or every one, when the file is refused) is forgotten
/// once it is idle.
fn refresh_tailnet(source: &TailnetPeers, now: u64, dialer: &mut Dialer, note: &mut TailnetNote) {
    let read = match source {
        TailnetPeers::None => return,
        TailnetPeers::File(path) => tailnet::read_peer_file(path),
        TailnetPeers::Fixed(peers) => Ok(peers.iter().copied().filter(|&a| tailnet::is_tailnet(a)).collect()),
    };
    let summary = read.as_ref().map(Vec::len).map_err(|e| *e);
    if *note != Some(summary) {
        match summary {
            Ok(n) => eprintln!("pocket-pam-transport: tailnet: {n} peer(s) listed"),
            Err(e) => eprintln!("pocket-pam-transport: tailnet: peer file refused ({}); no tailnet peers", e.code()),
        }
        *note = Some(summary);
    }
    let peers: Vec<Ipv4Addr> = read.unwrap_or_default();
    for ep in dialer.endpoints(now).unwrap_or_default() {
        let listed = matches!(ep.addr, IpAddr::V4(a) if peers.contains(&a));
        if ep.ifindex == NO_INTERFACE && !listed {
            dialer.forget(ep);
        }
    }
    for &a in &peers {
        let _ = dialer.seen(now, tailnet::endpoint(a));
    }
}

fn boot_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is valid for the call.
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    (ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

/// Runs forever: one daemon connection at a time, reconnecting after 1 s.
/// Each connection starts from nothing except the dial-rate window.
pub async fn run(cfg: HelperConfig) {
    let mut dialer = Dialer::new();
    let mut ble_dialer = BleDialer::new();
    loop {
        if let Ok(stream) = UnixStream::connect(&cfg.daemon_socket).await {
            eprintln!("pocket-pam-transport: connected to the daemon");
            dialer = dialer.new_session();
            ble_dialer = ble_dialer.new_session();
            session(&cfg, stream, &mut dialer, &mut ble_dialer).await;
            eprintln!("pocket-pam-transport: daemon connection ended");
        }
        tokio::time::sleep(RECONNECT).await;
    }
}

enum PeerMsg {
    Data { conn: u32, message: Vec<u8> },
    OverCap { conn: u32 },
    Ended { conn: u32, reason: u8 },
    Written { conn: u32, bytes: usize },
}

impl PeerMsg {
    fn conn(&self) -> u32 {
        match self {
            PeerMsg::Data { conn, .. } | PeerMsg::OverCap { conn } | PeerMsg::Ended { conn, .. } | PeerMsg::Written { conn, .. } => *conn,
        }
    }
}

/// What the main loop asks of a peer task.
enum PeerCmd {
    /// A framed `SEND` to write.
    Write(Vec<u8>),
    /// The daemon's `CLOSE`: finish writing, then close and report.
    Finish,
}

/// Why a dial produced no connection.
enum DialFailure {
    /// The kernel route check failed: the endpoint is forgotten (§9.2).
    Route,
    /// The connect failed or timed out: the endpoint backs off.
    Connect,
}

/// Effects of one `HelperSide` step, applied after it.
#[derive(Default)]
struct Effects {
    to_daemon: Vec<u8>,
    close_daemon: bool,
    writes: Vec<(u32, Vec<u8>)>,
    closes: Vec<u32>,
    finishes: Vec<u32>,
    close_all: bool,
    good: Vec<u32>,
    want: Option<bool>,
}

impl HelperIo for Effects {
    fn to_daemon(&mut self, bytes: &[u8]) {
        self.to_daemon.extend_from_slice(bytes);
    }
    fn close_daemon(&mut self) {
        self.close_daemon = true;
    }
    fn peer_write(&mut self, conn: u32, bytes: &[u8]) {
        self.writes.push((conn, bytes.to_vec()));
    }
    fn peer_close(&mut self, conn: u32) {
        self.closes.push(conn);
    }
    fn peer_close_after_writes(&mut self, conn: u32) {
        self.finishes.push(conn);
    }
    fn close_all_peers(&mut self) {
        self.close_all = true;
    }
    fn good_endpoint(&mut self, conn: u32) {
        self.good.push(conn);
    }
    fn want(&mut self, want: bool) {
        self.want = Some(want);
    }
}

/// The dialer's own route check passes every endpoint on its own
/// interface: the real check, [`kernel_route_ok`], runs in each dial task
/// off the runtime, and static test endpoints have none.
struct CheckedInDial;

impl RouteTable for CheckedInDial {
    fn route(&self, ep: &Endpoint) -> Option<Route> {
        Some(Route { ifindex: ep.ifindex, via_gateway: false })
    }
}

/// Says why a Bluetooth connection hit an I/O error: the OS error number only
/// (§11: no address, no contents). TCP stays as it was.
fn log_io_error(stream: &PeerStream, what: &str, e: &io::Error) {
    if !matches!(stream, PeerStream::Tcp(_)) {
        eprintln!("pocket-pam-transport: Bluetooth: {what} failed (os error {})", e.raw_os_error().unwrap_or(-1));
    }
}

/// What a peer connection is known by to its dialler.
#[derive(Clone)]
enum PeerId {
    Tcp(Endpoint),
    Ble(DeviceKey),
}

struct Peer {
    id: PeerId,
    /// The daemon sent `READY` for it.
    ready: bool,
    /// Framed `SEND`s for the peer task to write, and the daemon's `CLOSE`.
    writes: mpsc::UnboundedSender<PeerCmd>,
    stream: Arc<PeerStream>,
    task: AbortHandle,
    /// Bytes (with overhead) read from this peer and not yet in the daemon
    /// queue, and the peer task's wake-up when that falls.
    input: Arc<AtomicUsize>,
    wake: Arc<Notify>,
}

impl Drop for Peer {
    /// A peer ends (`CLOSE`, a full buffer, a frame over the caps, or the
    /// daemon connection ending) by closing its socket at once and dropping
    /// what was queued for it: nothing is drained after `CLOSED` (§9.1).
    fn drop(&mut self) {
        self.stream.close_now();
        self.task.abort();
    }
}

/// Starts the task of a new peer connection and returns its handle.
fn start_peer(
    conn: u32,
    id: PeerId,
    stream: PeerStream,
    peer_tx: &mpsc::UnboundedSender<PeerMsg>,
    gate_rx: &watch::Receiver<bool>,
) -> Peer {
    let (tx, rx) = mpsc::unbounded_channel();
    let stream = Arc::new(stream);
    let input = Arc::new(AtomicUsize::new(0));
    let wake = Arc::new(Notify::new());
    let task = tokio::spawn(peer_task(
        conn,
        Arc::clone(&stream),
        rx,
        peer_tx.clone(),
        gate_rx.clone(),
        Arc::clone(&input),
        Arc::clone(&wake),
    ))
    .abort_handle();
    Peer { id, ready: false, writes: tx, stream, task, input, wake }
}

/// Connects to `ep` from a socket bound to the endpoint's interface, so the
/// connection leaves where the route check looked (§9.2).
async fn connect_on(ep: Endpoint) -> io::Result<TcpStream> {
    let name = interface_name(ep.ifindex).ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
    let socket = if ep.addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.bind_device(Some(&name))?;
    socket.connect(SocketAddr::new(ep.addr, ep.port)).await
}

async fn session(cfg: &HelperConfig, daemon: UnixStream, dialer: &mut Dialer, ble_dialer: &mut BleDialer) {
    let mut side = HelperSide::new();
    let mut discovery = Discovery::new();
    let mut resolver = Resolver::new();
    let mut fx = Effects::default();
    let _ = side.step(HelperEvent::DaemonConnected, &mut fx);
    let mut ifs: Vec<Interface> = interfaces();
    let mdns = if cfg.mdns {
        let ids: Vec<u32> = ifs.iter().filter(|i| !i.v4.is_empty()).map(|i| i.index).collect();
        match MdnsSocket::open(&ids).and_then(AsyncFd::new) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("pocket-pam-transport: mDNS unavailable ({e}); discovery is off");
                None
            }
        }
    } else {
        None
    };
    for &ep in &cfg.static_endpoints {
        let _ = dialer.seen(boot_ms(), ep);
    }
    let mut tailnet_note: TailnetNote = None;
    refresh_tailnet(&cfg.tailnet, boot_ms(), dialer, &mut tailnet_note);
    // Peer messages wait in `held`, in order, until DATA fits the daemon
    // queue; each peer's input budget bounds how much can wait.
    let (peer_tx, mut peer_rx) = mpsc::unbounded_channel::<PeerMsg>();
    let mut held: VecDeque<PeerMsg> = VecDeque::new();
    let (gate_tx, gate_rx) = watch::channel(true);
    let mut peers: HashMap<u32, Peer> = HashMap::new();
    let mut dials: JoinSet<(Endpoint, Result<TcpStream, DialFailure>)> = JoinSet::new();
    // Bluetooth LE (§9.3), when the helper was started with it.
    let (ble_link, mut ble_rx) = match cfg.ble.as_ref().map(|b| b.open()) {
        Some(s) => (Some(s.link), Some(s.events)),
        None => (None, None),
    };
    let mut ble_dials: JoinSet<(Target, io::Result<OwnedFd>)> = JoinSet::new();
    let mut ble_said_unavailable = false;
    let mut ble_logged_keys: HashSet<DeviceKey> = HashSet::new();
    let mut inbuf: Vec<u8> = Vec::with_capacity(HEADER_LEN + MAX_MESSAGE);
    let mut out: Vec<u8> = Vec::new();
    let mut want = false;
    let mut last_browse = 0u64;
    let mut last_ifs = boot_ms();
    let mut poll = tokio::time::interval(POLL);
    let mut pkt = vec![0u8; MAX_PACKET];

    loop {
        // Hand held peer messages to the side. A connection's messages keep
        // their order, and its DATA enters the daemon queue only while a
        // maximal frame still fits, so a waiting DATA holds back only its own
        // connection; DATA of a peer already closed is dropped (§9.1). Each
        // peer's socket is already closed when it ends, whatever waits here.
        let mut i = 0;
        let mut waiting: Vec<u32> = Vec::new();
        while i < held.len() && !fx.close_daemon {
            let conn = held[i].conn();
            let data = matches!(held[i], PeerMsg::Data { .. });
            if data && !peers.contains_key(&conn) {
                held.remove(i);
                continue;
            }
            if waiting.contains(&conn) || (data && !side.read_peers().unwrap_or(false)) {
                if !waiting.contains(&conn) {
                    waiting.push(conn);
                }
                i += 1;
                continue;
            }
            let event = match held.remove(i).expect("index in range") {
                PeerMsg::Data { conn, message } => {
                    if let Some(p) = peers.get(&conn) {
                        p.input.fetch_sub(message_charge(message.len()), Ordering::SeqCst);
                        p.wake.notify_one();
                    }
                    HelperEvent::PeerMessage { conn, message }
                }
                PeerMsg::OverCap { conn } => HelperEvent::PeerOverCap { conn },
                PeerMsg::Ended { conn, reason } => {
                    if let Some(p) = peers.remove(&conn) {
                        match &p.id {
                            PeerId::Tcp(ep) => {
                                let _ = dialer.closed(boot_ms(), *ep);
                            }
                            PeerId::Ble(key) => {
                                // The reason code only (§9.1: 1 closed, 2 I/O error, 3 buffer, 4 caps).
                                eprintln!("pocket-pam-transport: Bluetooth: connection ended (reason {reason})");
                                ble_dialer.closed(boot_ms(), key);
                            }
                        }
                    }
                    HelperEvent::PeerEnded { conn, reason }
                }
                PeerMsg::Written { conn, bytes } => HelperEvent::PeerWritten { conn, bytes },
            };
            let _ = side.step(event, &mut fx);
        }

        // Apply the effects of the steps so far.
        out.extend_from_slice(&std::mem::take(&mut fx.to_daemon));
        if fx.close_daemon || fx.close_all {
            // Every peer and pending dial goes; their queued bytes with them.
            peers.clear();
            dials.abort_all();
            ble_dials.abort_all();
            if fx.close_daemon {
                if let Some(link) = ble_link.as_ref() {
                    if ble_dialer.window_open() {
                        link.discovery(false);
                    }
                }
                return;
            }
            fx.close_all = false;
        }
        for (conn, bytes) in std::mem::take(&mut fx.writes) {
            if let Some(p) = peers.get(&conn) {
                let _ = p.writes.send(PeerCmd::Write(bytes));
            }
        }
        for conn in std::mem::take(&mut fx.finishes) {
            if let Some(p) = peers.get(&conn) {
                if matches!(p.id, PeerId::Ble(_)) {
                    eprintln!("pocket-pam-transport: Bluetooth: the daemon closed the connection");
                }
                let _ = p.writes.send(PeerCmd::Finish);
            }
        }
        let now = boot_ms();
        for conn in std::mem::take(&mut fx.closes) {
            // Dropping the peer closes its socket now.
            if let Some(p) = peers.remove(&conn) {
                match &p.id {
                    PeerId::Tcp(ep) => {
                        let _ = dialer.closed(now, *ep);
                    }
                    PeerId::Ble(key) => ble_dialer.closed(now, key),
                }
            }
        }
        let mut tcp_ready = false;
        let mut lan_ready = false;
        let mut ble_ready = false;
        for conn in std::mem::take(&mut fx.good) {
            if let Some(p) = peers.get_mut(&conn) {
                p.ready = true;
                match &p.id {
                    PeerId::Tcp(ep) => {
                        let _ = dialer.ready(*ep);
                        tcp_ready = true;
                        lan_ready |= ep.ifindex != NO_INTERFACE;
                    }
                    PeerId::Ble(key) => {
                        ble_dialer.ready(key);
                        ble_ready = true;
                    }
                }
            }
        }
        if lan_ready || ble_ready {
            // A session that is ready on a preferred carrier wins (§9.3, §9.4,
            // revisions 43 and 44): a LAN one over the tailnet, a Bluetooth
            // one over all TCP. The other connections not yet ready are
            // closed and reported CLOSED(1), and dials in progress are dropped
            // when they end; neither adds backoff. A ready connection
            // (another enrollment's session) is kept.
            let preempted = if ble_ready { dialer.on_ble_ready(now) } else { dialer.on_lan_ready(now) }.unwrap_or_default();
            let tail_conns: Vec<u32> = peers
                .iter()
                .filter(|(_, p)| matches!(&p.id, PeerId::Tcp(ep) if preempted.contains(ep)))
                .map(|(c, _)| *c)
                .collect();
            for conn in tail_conns {
                if peers.remove(&conn).is_some() {
                    let _ = side.step(HelperEvent::PeerEnded { conn, reason: 1 }, &mut fx);
                }
            }
            out.extend_from_slice(&std::mem::take(&mut fx.to_daemon));
        }
        if tcp_ready {
            // A TCP session that is ready wins over a Bluetooth connection not
            // yet ready (§9.3): close it and report CLOSED(1). A ready one is
            // kept (revision 44): stale ones end by §5.3 and the idle close.
            let ble_conns: Vec<u32> =
                peers.iter().filter(|(_, p)| matches!(p.id, PeerId::Ble(_)) && !p.ready).map(|(c, _)| *c).collect();
            for conn in ble_conns {
                if let Some(p) = peers.remove(&conn) {
                    if let PeerId::Ble(key) = &p.id {
                        ble_dialer.closed(now, key);
                    }
                    let _ = side.step(HelperEvent::PeerEnded { conn, reason: 1 }, &mut fx);
                }
            }
            out.extend_from_slice(&std::mem::take(&mut fx.to_daemon));
        }
        if let Some(w) = fx.want.take() {
            ble_dialer.set_want(now, w);
            let _ = dialer.set_want(now, w);
            if w && !want {
                last_browse = 0; // browse at once
            }
            want = w;
        }
        out.extend_from_slice(&std::mem::take(&mut fx.to_daemon));
        let _ = gate_tx.send_if_modified(|g| {
            let open = side.read_peers().unwrap_or(false);
            let changed = *g != open;
            *g = open;
            changed
        });

        tokio::select! {
            ready = daemon.readable() => {
                if ready.is_err() {
                    let _ = side.step(HelperEvent::DaemonEof, &mut fx);
                    continue;
                }
                let room = (HEADER_LEN + MAX_MESSAGE).saturating_sub(inbuf.len()).max(1);
                let mut chunk = vec![0u8; room];
                match daemon.try_read(&mut chunk) {
                    Ok(0) => { let _ = side.step(HelperEvent::DaemonEof, &mut fx); }
                    Ok(n) => {
                        inbuf.extend_from_slice(&chunk[..n]);
                        loop {
                            match decode_transport_frame(&inbuf, false) {
                                Ok((frame, used)) => {
                                    inbuf.drain(..used);
                                    let _ = side.step(HelperEvent::DaemonFrame(frame), &mut fx);
                                    if fx.close_daemon { break; }
                                }
                                Err(TransportCodecError::Incomplete) => break,
                                Err(_) => { let _ = side.step(HelperEvent::DaemonInvalid, &mut fx); break; }
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => { let _ = side.step(HelperEvent::DaemonEof, &mut fx); }
                }
            }
            ready = daemon.writable(), if !out.is_empty() => {
                if ready.is_ok() {
                    match daemon.try_write(&out) {
                        Ok(n) => { out.drain(..n); let _ = side.step(HelperEvent::DaemonWritten(n), &mut fx); }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(_) => { let _ = side.step(HelperEvent::DaemonEof, &mut fx); }
                    }
                }
            }
            Some(msg) = peer_rx.recv() => {
                // Output progress needs no order; the rest waits its turn.
                if let PeerMsg::Written { conn, bytes } = msg {
                    let _ = side.step(HelperEvent::PeerWritten { conn, bytes }, &mut fx);
                } else {
                    held.push_back(msg);
                }
            }
            Some(done) = dials.join_next(), if !dials.is_empty() => {
                let Ok((ep, result)) = done else { continue };
                let now = boot_ms();
                match result {
                    Err(DialFailure::Route) => { let _ = dialer.route_failed(ep); }
                    // A tailnet dial that a LAN READY overtook (§9.4, revision
                    // 43): the stream is dropped without OPENED.
                    Ok(stream) if dialer.take_preempted(ep) => drop(stream),
                    Ok(stream) => match side.peer_connected(&mut fx) {
                        Ok(Some(conn)) => {
                            let _ = dialer.connected(now, ep);
                            peers.insert(conn, start_peer(conn, PeerId::Tcp(ep), PeerStream::Tcp(stream), &peer_tx, &gate_rx));
                        }
                        _ => { let _ = dialer.failed(now, ep); }
                    },
                    Err(DialFailure::Connect) => { let _ = dialer.failed(now, ep); }
                }
            }
            event = async { ble_rx.as_mut().expect("guarded").recv().await }, if ble_rx.is_some() => {
                match event {
                    // The back end vets a device (§9.3 point 1); the range is checked
                    // here too, so nothing outside it is ever dialled.
                    Some(BleEvent::Sighting(t)) if (PSM_MIN..=PSM_MAX).contains(&t.psm) => {
                        if ble_logged_keys.insert(t.key.clone()) {
                            eprintln!("pocket-pam-transport: Bluetooth: a device advertising the service was seen");
                        }
                        ble_dialer.seen(boot_ms(), t);
                    }
                    Some(BleEvent::Sighting(_)) => {}
                    Some(BleEvent::Unavailable) => {
                        // TCP is not held for Bluetooth that cannot run (§9.3, revision 44).
                        ble_dialer.unavailable();
                        if !ble_said_unavailable {
                            ble_said_unavailable = true;
                            eprintln!("pocket-pam-transport: Bluetooth is unavailable (BlueZ or a powered adapter is missing)");
                        }
                    }
                    None => {
                        ble_rx = None;
                        eprintln!("pocket-pam-transport: the Bluetooth back end ended");
                    }
                }
            }
            Some(done) = ble_dials.join_next(), if !ble_dials.is_empty() => {
                let Ok((target, result)) = done else { continue };
                let now = boot_ms();
                // A write on an LE L2CAP channel is one SDU, within its outgoing MTU.
                match result.and_then(|fd| {
                    let cap = crate::l2cap::send_mtu(&fd).unwrap_or(crate::l2cap::LE_MIN_MTU);
                    PeerStream::from_fd_capped(fd, cap)
                }) {
                    Ok(stream) => match side.peer_connected_kind(KIND_BLE, &mut fx) {
                        Ok(Some(conn)) => {
                            eprintln!("pocket-pam-transport: Bluetooth: connected");
                            ble_dialer.connected(now, &target.key);
                            peers.insert(conn, start_peer(conn, PeerId::Ble(target.key), stream, &peer_tx, &gate_rx));
                        }
                        _ => ble_dialer.failed(now, &target.key),
                    },
                    Err(e) => {
                        // The error kind only: it names no address (§11).
                        eprintln!("pocket-pam-transport: Bluetooth: connect failed ({:?})", e.kind());
                        ble_dialer.failed(now, &target.key);
                    }
                }
            }
            ready = async { mdns.as_ref().expect("guarded").readable().await }, if mdns.is_some() => {
                let Ok(mut guard) = ready else { continue };
                let sock = mdns.as_ref().expect("guarded");
                for _ in 0..MDNS_PACKETS_PER_TURN {
                    match sock.get_ref().recv(&mut pkt) {
                        Ok(mp) => {
                            // Reject off-link unicast/spoofed UDP/5353 packets.
                            if !src_on_link(mp.src, mp.ifindex, &ifs) {
                                continue;
                            }
                            if let Some(records) = parse_response(&pkt[..mp.len]) {
                                let now = boot_ms();
                                discovery.on_records(now, mp.ifindex, records);
                                for ep in discovery.endpoints(now) {
                                    // Version 1 dials IPv4; each endpoint passes §9.2 first.
                                    if ep.addr.is_ipv4() && matches!(validate(&ep, &ifs), Ok(Ok(()))) {
                                        let _ = dialer.seen(now, ep);
                                    }
                                }
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => { guard.clear_ready(); break; }
                        Err(_) => break,
                    }
                }
            }
            _ = poll.tick() => {
                let now = boot_ms();
                if now >= last_ifs + INTERFACES_EVERY_MS {
                    ifs = interfaces();
                    last_ifs = now;
                    refresh_tailnet(&cfg.tailnet, now, dialer, &mut tailnet_note);
                    if let Some(s) = mdns.as_ref() {
                        for i in ifs.iter().filter(|i| !i.v4.is_empty()) {
                            let _ = s.get_ref().join(i.index);
                        }
                    }
                }
                if let Some(s) = mdns.as_ref() {
                    if want && now >= last_browse + BROWSE_EVERY_MS {
                        last_browse = now;
                        for i in ifs.iter().filter(|i| !i.v4.is_empty()) {
                            let _ = s.get_ref().send(i.index, &browse_query());
                        }
                    }
                    // Resolutions: at most 4 in flight (§9.2), each until it
                    // is answered or times out.
                    let missing = discovery.missing(now);
                    for _ in 0..resolver.settle(now, &missing) {
                        let _ = dialer.end_resolution();
                    }
                    while dialer.start_resolution().unwrap_or(false) {
                        match resolver.start_next(now, &missing) {
                            Some((ifindex, query)) => { let _ = s.get_ref().send(ifindex, &query); }
                            None => { let _ = dialer.end_resolution(); break; }
                        }
                    }
                }
                // Bluetooth decides on a window before any TCP dial starts
                // (§9.3, §9.4, revision 44: Bluetooth, then Wi-Fi, then the
                // tailnet).
                if let Some(link) = ble_link.as_ref() {
                    // Its first window starts at once; a later one waits for TCP:
                    // no scan while a TCP connection is open or a TCP dial is
                    // under way (§9.3, revision 39).
                    let tcp_active = !dials.is_empty() || peers.values().any(|p| matches!(p.id, PeerId::Tcp(_)));
                    ble_dialer.set_tcp_active(tcp_active);
                    match ble_dialer.discovery(now) {
                        Some(DiscoveryAction::Start) => {
                            ble_logged_keys.clear();
                            eprintln!("pocket-pam-transport: Bluetooth discovery window opened");
                            link.discovery(true);
                        }
                        Some(DiscoveryAction::Stop) => {
                            ble_logged_keys.clear();
                            eprintln!("pocket-pam-transport: Bluetooth discovery window closed");
                            link.discovery(false);
                        }
                        None => {}
                    }
                    dialer.set_held(now, ble_dialer.holds_tcp(now));
                    if side.can_open().unwrap_or(false) {
                        for target in ble_dialer.poll(now) {
                            let link = Arc::clone(link);
                            ble_dials.spawn(async move {
                                let r = match tokio::time::timeout(Duration::from_millis(CONNECT_TIMEOUT_MS), link.connect(target.clone())).await {
                                    Ok(r) => r,
                                    Err(_) => Err(io::Error::from(io::ErrorKind::TimedOut)),
                                };
                                (target, r)
                            });
                        }
                    }
                }
                // Then Wi-Fi and tailnet dials, unless Bluetooth has its first
                // chance; a later window sees them as TCP in progress.
                if side.can_open().unwrap_or(false) {
                    let check = cfg.static_endpoints.is_empty();
                    let started = dialer.poll(now, &CheckedInDial);
                    for ep in started.unwrap_or_default() {
                        dials.spawn(async move {
                            // Bound the combined route check + connect inside
                            // one CONNECT_TIMEOUT (5 s) so it matches Dialer's
                            // own 5 s timeout and never overlaps a retry.
                            let attempt = async {
                                // A tailnet peer (§9.4): the kernel chooses the
                                // interface, which must be a tailnet one; a failed
                                // check backs off (the file still lists the peer).
                                if let (NO_INTERFACE, IpAddr::V4(a)) = (ep.ifindex, ep.addr) {
                                    let oif = tokio::time::timeout(
                                        ROUTE_CHECK_TIMEOUT,
                                        tokio::task::spawn_blocking(move || tailnet_dial_interface(a)),
                                    )
                                    .await;
                                    let Ok(Ok(Some(ifindex))) = oif else {
                                        return Err(DialFailure::Connect);
                                    };
                                    return connect_on(Endpoint { ifindex, ..ep }).await.map_err(|_| DialFailure::Connect);
                                }
                                // Immediately before the dial, off the runtime (§9.2).
                                if check {
                                    let ok = tokio::time::timeout(
                                        ROUTE_CHECK_TIMEOUT,
                                        tokio::task::spawn_blocking(move || kernel_route_ok(&ep)),
                                    )
                                    .await;
                                    if !matches!(ok, Ok(Ok(true))) {
                                        return Err(DialFailure::Route);
                                    }
                                }
                                connect_on(ep).await.map_err(|_| DialFailure::Connect)
                            };
                            let r = match tokio::time::timeout(CONNECT_TIMEOUT, attempt).await {
                                Ok(r) => r,
                                Err(_) => Err(DialFailure::Connect),
                            };
                            (ep, r)
                        });
                    }
                }
            }
        }
    }
}

/// One phone connection: §5.1 framing in, framed `SEND`s out. It reads
/// only while the daemon queue has room (`gate`), and only as much as its
/// input budget can take (`input`, released as its messages reach the daemon
/// queue, with `wake`). It ends by being aborted when its [`Peer`] is
/// dropped, or by reporting `Ended` or `OverCap`.
async fn peer_task(
    conn: u32,
    stream: Arc<PeerStream>,
    mut writes: mpsc::UnboundedReceiver<PeerCmd>,
    events: mpsc::UnboundedSender<PeerMsg>,
    mut gate: watch::Receiver<bool>,
    input: Arc<AtomicUsize>,
    wake: Arc<Notify>,
) {
    // However the task ends (returning, or aborted when its Peer is
    // dropped), the socket closes then, not when the main loop gets to the
    // task's last message.
    struct CloseOnExit(Arc<PeerStream>);
    impl Drop for CloseOnExit {
        fn drop(&mut self) {
            self.0.close_now();
        }
    }
    let _close = CloseOnExit(Arc::clone(&stream));
    // Every report that the peer ended goes out after its socket is closed.
    let ended = |reason: u8| {
        stream.close_now();
        let _ = events.send(PeerMsg::Ended { conn, reason });
    };
    stream.set_nodelay();
    let mut framer = PeerFramer::new();
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; READ_CHUNK];
    let mut stalled_since: Option<tokio::time::Instant> = None;
    // Set by the daemon's CLOSE: the time by which the queued output must be
    // written (revision 35).
    let mut finish_by: Option<tokio::time::Instant> = None;
    loop {
        if finish_by.is_some() && pending.is_empty() {
            return ended(1);
        }
        // Read only as much as the input budget can take, whatever it holds;
        // nothing once the daemon has closed it.
        let limit = read_limit(input.load(Ordering::SeqCst), framer.buffered().unwrap_or(usize::MAX / 2)).min(READ_CHUNK);
        let reading = limit > 0 && finish_by.is_none() && *gate.borrow();
        let finish_deadline = async {
            match finish_by {
                Some(t) => tokio::time::sleep_until(t).await,
                None => std::future::pending().await,
            }
        };
        let stall_check = async {
            match stalled_since {
                Some(t) => tokio::time::sleep_until(t + PEER_WRITE_STALL).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            cmd = writes.recv() => match cmd {
                Some(PeerCmd::Write(bytes)) => {
                    if pending.is_empty() {
                        stalled_since = Some(tokio::time::Instant::now());
                    }
                    pending.extend_from_slice(&bytes);
                }
                Some(PeerCmd::Finish) => {
                    finish_by.get_or_insert(tokio::time::Instant::now() + CLOSE_FLUSH);
                }
                None => return,
            },
            _ = finish_deadline => return ended(1),
            ready = stream.writable(), if !pending.is_empty() => {
                if ready.is_err() {
                    return ended(2);
                }
                match stream.try_write(&pending) {
                    Ok(n) => {
                        pending.drain(..n);
                        stalled_since = if pending.is_empty() { None } else { Some(tokio::time::Instant::now()) };
                        if events.send(PeerMsg::Written { conn, bytes: n }).is_err() {
                            return;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => {
                        log_io_error(&stream, "write", &e);
                        return ended(2);
                    }
                }
            }
            _ = stall_check => {
                return ended(2);
            }
            changed = gate.changed() => {
                if changed.is_err() {
                    return; // the session is over
                }
            }
            _ = wake.notified() => {}
            ready = stream.readable(), if reading => {
                if ready.is_err() {
                    return ended(2);
                }
                match stream.try_read(&mut buf[..limit]) {
                    Ok(0) => return ended(1),
                    Ok(n) => match framer.push(&buf[..n]) {
                        Ok(messages) => {
                            for message in messages {
                                input.fetch_add(message_charge(message.len()), Ordering::SeqCst);
                                if events.send(PeerMsg::Data { conn, message }).is_err() {
                                    return;
                                }
                            }
                        }
                        Err(FramingError::OverCap) => {
                            stream.close_now();
                            let _ = events.send(PeerMsg::OverCap { conn });
                            return;
                        }
                    },
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => {
                        log_io_error(&stream, "read", &e);
                        return ended(2);
                    }
                }
            }
        }
    }
}

//! The daemon's I/O layer around [`Engine`] (docs/protocol_v2.md §3.1, §4.1,
//! §7.2, §9.1, §12).
//!
//! Components, each a task that answers its health mailbox from the loop
//! that does its work (§4.1): the `auth.sock` accept loop, the engine loop,
//! and the helper-socket loop. Per-connection IPC tasks only write
//! `GREETING`, read `BEGIN` within `B`, and then forward `ShimStream` events;
//! lookup workers are threads and are not supervised. The supervisor feeds
//! the systemd watchdog only while no component is stalled.
//!
//! No task logs keys, PSKs, invitation secrets, request contents, or phone
//! text.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::Duration;

use auth_core::wire_v2::escape_display;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, Notify};
use zeroize::Zeroize;

use crate::admin::{decode_admin_frame, AdminCodecError};
use crate::engine::{format_audit_record, AuditRecord, Engine, EngineConfig, EngineEvent, EngineIo, LinkCommand, LookupFor};
use crate::enrollment::{startup, Record};
use crate::helper_link::{HelperLink, LinkEvent, LinkIo};
use crate::ipc_v3::{self, Direction, Frame, FrameType, HEADER_LEN, MAX_FRAME};
use crate::limits::AdmissionGate;
use crate::peer_cred::get_peer_credentials;
use crate::request_actor::{status, ShimStream};
use crate::router::Lookup;
use crate::store::{random_bytes, Store};
use crate::supervisor::Supervisor;
use crate::transport_v2::{decode_transport_frame, TransportCodecError, TransportType, HEADER_LEN as LINK_HEADER};

/// §2 bounds used by the shell (times in milliseconds).
const BEGIN_WAIT_MS: u64 = 2_000;
const E_MS: u64 = 2_000;
const IPC_ADMISSION: usize = 32;
const LOOKUP_WORKERS: usize = 4;
const LOOKUP_QUEUE: usize = 32;
const HEALTH_MS: u64 = 2_000;
const STALL_MS: u64 = 10_000;
const TICK_MS: u64 = 100;
const CORE_QUEUE: usize = 1_024;
const LINK_COMMANDS: usize = 256;
const ADMIN_MAX: usize = 2 + 2048;
const ADMIN_WRITE_MS: u64 = 5_000;
const ACCEPT_ERR_BACKOFF_MS: u64 = 50;

/// Supervised components (§4.1).
const IPC_ACCEPT: usize = 0;
const CORE: usize = 1;
const HELPER: usize = 2;
const COMPONENTS: usize = 3;

#[derive(Debug, Clone)]
pub struct ShellConfig {
    /// `/run/pocket-pam`: `auth.sock`, `admin.sock`, `transport.sock`.
    pub runtime_dir: PathBuf,
    /// `/var/lib/pocket-pam`.
    pub state_dir: PathBuf,
    pub host_label: String,
    /// The transport helper's UID (checked with `SO_PEERCRED`) and group
    /// (owner group of `transport.sock`).
    pub helper_uid: u32,
    pub helper_gid: u32,
    /// The UID `auth.sock` and `admin.sock` peers must have: 0 (§3.1, §7.2).
    /// Only tests, which run unprivileged, pass anything else.
    pub peer_uid: u32,
}

/// `CLOCK_BOOTTIME` in milliseconds (§3.6 rule 3, §4.1): advances across
/// system suspend so authentication and protocol deadlines cannot be stretched.
pub fn boot_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid timespec for the call to fill.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

/// `CLOCK_MONOTONIC` in milliseconds: pauses across system suspend, matching
/// systemd's `WatchdogSec` and tokio timers so suspend > 10 s does not cause
/// false liveness-stall aborts.
pub fn mono_ms() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid timespec for the call to fill.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    (ts.tv_sec as u64).saturating_mul(1000).saturating_add(ts.tv_nsec as u64 / 1_000_000)
}

fn unix_now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Supervision
// ---------------------------------------------------------------------------

/// The reserved one-slot health mailboxes (a `Notify` keeps at most one
/// permit, so raising an already-raised flag does nothing) and the supervisor.
pub struct Health {
    mailbox: [Notify; COMPONENTS],
    supervisor: Mutex<Supervisor>,
}

impl Health {
    fn new() -> Self {
        Health {
            mailbox: [Notify::new(), Notify::new(), Notify::new()],
            supervisor: Mutex::new(Supervisor::new(COMPONENTS, mono_ms(), STALL_MS)),
        }
    }

    fn answer(&self, component: usize) {
        if let Ok(mut s) = self.supervisor.lock() {
            let _ = s.answered(component, mono_ms());
        }
    }
}

/// `sd_notify(3)` without libsystemd; does nothing outside systemd.
fn sd_notify(state: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let Ok(sock) = UnixDatagram::unbound() else { return };
    let bytes = path.as_encoded_bytes();
    let _ = if let Some(name) = bytes.strip_prefix(b"@") {
        use std::os::linux::net::SocketAddrExt;
        match std::os::unix::net::SocketAddr::from_abstract_name(name) {
            Ok(addr) => sock.send_to_addr(state.as_bytes(), &addr),
            Err(e) => Err(e),
        }
    } else {
        sock.send_to(state.as_bytes(), Path::new(&path))
    };
}

async fn supervisor_task(health: Arc<Health>) {
    let mut every = tokio::time::interval(Duration::from_millis(HEALTH_MS));
    loop {
        every.tick().await;
        let out = match health.supervisor.lock() {
            Ok(mut s) => s.tick(mono_ms()).ok(),
            Err(_) => None,
        };
        let Some(out) = out else { continue };
        for c in out.raise {
            health.mailbox[c].notify_one();
        }
        if out.feed_watchdog {
            sd_notify("WATCHDOG=1");
        } else {
            eprintln!("pocket-pam-daemon: component stalled {:?}; watchdog not fed", out.stalled);
        }
    }
}

// ---------------------------------------------------------------------------
// The engine loop
// ---------------------------------------------------------------------------

enum AdminCmd {
    Write(Vec<u8>),
    Close,
}

enum CoreMsg {
    Event(EngineEvent),
    /// A `BEGIN`, with the connection the engine now writes to.
    Begin { attempt: u64, stream: Arc<UnixStream>, stop: oneshot::Sender<()>, event: EngineEvent },
    AdminConnected { admin: u64, tx: mpsc::Sender<AdminCmd> },
}

struct IpcConn {
    stream: Arc<UnixStream>,
    stop: Option<oneshot::Sender<()>>,
}

struct ShellIo {
    ipcs: HashMap<u64, IpcConn>,
    lookups: std_mpsc::SyncSender<(LookupFor, String)>,
    link: mpsc::Sender<LinkCommand>,
    link_reset_flag: Arc<AtomicBool>,
    link_reset_notify: Arc<Notify>,
    admins: HashMap<u64, mpsc::Sender<AdminCmd>>,
    store: Store,
}

/// One IPC frame with `send(2)`, `MSG_NOSIGNAL | MSG_DONTWAIT` (§3.1): true
/// only if every byte was written; a partial write, `EAGAIN`, or an error is
/// a failed write (§4.2). Independent of the runtime's readiness cache.
fn send_frame(stream: &UnixStream, frame: &[u8]) -> bool {
    use std::os::unix::io::AsRawFd;
    loop {
        // SAFETY: the fd is open for the stream's lifetime; the buffer is valid.
        let n = unsafe {
            libc::send(stream.as_raw_fd(), frame.as_ptr().cast(), frame.len(), libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT)
        };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return n >= 0 && n as usize == frame.len();
    }
}

impl EngineIo for ShellIo {
    fn ipc_write(&mut self, attempt: u64, frame: &[u8]) -> bool {
        self.ipcs.get(&attempt).is_some_and(|c| send_frame(&c.stream, frame))
    }
    fn ipc_close(&mut self, attempt: u64) {
        if let Some(mut c) = self.ipcs.remove(&attempt) {
            if let Some(stop) = c.stop.take() {
                let _ = stop.send(());
            }
        }
    }
    fn submit_lookup(&mut self, lookup: LookupFor, account: &str) -> bool {
        self.lookups.try_send((lookup, account.to_string())).is_ok()
    }
    fn link(&mut self, command: LinkCommand) -> bool {
        self.link.try_send(command).is_ok()
    }
    fn link_reset(&mut self) {
        self.link_reset_flag.store(true, Ordering::Release);
        self.link_reset_notify.notify_one();
    }
    fn admin_write(&mut self, admin: u64, frame: &[u8]) -> bool {
        self.admins.get(&admin).is_some_and(|tx| tx.try_send(AdminCmd::Write(frame.to_vec())).is_ok())
    }
    fn admin_close(&mut self, admin: u64) {
        if let Some(tx) = self.admins.remove(&admin) {
            let _ = tx.try_send(AdminCmd::Close);
        }
    }
    fn write_and_rename(&mut self, record: &Record) -> bool {
        self.store.write_and_rename(record)
    }
    fn unlink(&mut self, account: &str) -> bool {
        self.store.unlink(account)
    }
    fn fsync_dir(&mut self) -> bool {
        self.store.fsync_dir()
    }
    fn read_record(&mut self, account: &str) -> Option<Record> {
        self.store.read_record(account)
    }
    fn random(&mut self, out: &mut [u8]) {
        if random_bytes(out).is_err() {
            // No CSPRNG: stop rather than use predictable IDs or keys.
            eprintln!("pocket-pam-daemon: getrandom failed; exiting");
            std::process::abort();
        }
    }
    fn unix_now_s(&mut self) -> u64 {
        unix_now_s()
    }
    fn audit(&mut self, record: &AuditRecord) {
        eprintln!("{}", format_audit_record(record));
    }
    fn log_needs_repairing(&mut self, account: &str, enrollment_id: &[u8; 16]) {
        let id: String = enrollment_id.iter().map(|b| format!("{b:02x}")).collect();
        eprintln!(
            "pocket-pam-daemon: enrollment {} for account \"{}\" needs re-pairing",
            id,
            escape_display(account).unwrap_or_default()
        );
    }
}

async fn core_task(mut engine: Engine, mut rx: mpsc::Receiver<CoreMsg>, mut io: ShellIo, health: Arc<Health>) {
    let mut tick = tokio::time::interval(Duration::from_millis(TICK_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            biased;
            _ = health.mailbox[CORE].notified() => health.answer(CORE),
            msg = rx.recv() => {
                let Some(msg) = msg else { return };
                let event = match msg {
                    CoreMsg::Event(e) => e,
                    CoreMsg::Begin { attempt, stream, stop, event } => {
                        io.ipcs.insert(attempt, IpcConn { stream, stop: Some(stop) });
                        event
                    }
                    CoreMsg::AdminConnected { admin, tx } => {
                        io.admins.insert(admin, tx);
                        EngineEvent::AdminConnected { admin }
                    }
                };
                let _ = engine.step(boot_ms(), event, &mut io);
            }
            _ = tick.tick() => {
                let _ = engine.step(boot_ms(), EngineEvent::Tick, &mut io);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// auth.sock (§3.1, §4.2)
// ---------------------------------------------------------------------------

async fn read_exact(stream: &UnixStream, buf: &mut [u8]) -> io::Result<()> {
    let mut have = 0;
    while have < buf.len() {
        stream.readable().await?;
        match stream.try_read(&mut buf[have..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => have += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// One frame, header checked before the body is read (§3.3).
async fn read_begin(stream: &UnixStream) -> Option<Frame> {
    let mut buf = [0u8; MAX_FRAME];
    read_exact(stream, &mut buf[..HEADER_LEN]).await.ok()?;
    let (frame_type, body_len) = ipc_v3::decode_header(&buf[..HEADER_LEN], Direction::ShimToDaemon, None).ok()?;
    if frame_type != FrameType::Begin {
        return None;
    }
    read_exact(stream, &mut buf[HEADER_LEN..HEADER_LEN + body_len]).await.ok()?;
    let (frame, _) = ipc_v3::decode_frame(&buf[..HEADER_LEN + body_len], Direction::ShimToDaemon).ok()?;
    Some(frame)
}

fn plain_frame(frame_type: FrameType, ipc_id: [u8; 16], st: u8, reason: u8) -> Vec<u8> {
    let frame =
        Frame { frame_type, ipc_id, user: vec![], service: vec![], ruser: vec![], status: st, reason, msg: vec![] };
    ipc_v3::encode_frame(&frame).unwrap_or_default()
}

async fn ipc_conn(stream: UnixStream, attempt: u64, core: mpsc::Sender<CoreMsg>) {
    let stream = Arc::new(stream);
    if !send_frame(&stream, &plain_frame(FrameType::Greeting, [0; 16], 0, 0)) {
        return;
    }
    // F1: no complete, valid BEGIN within B of the GREETING write: close
    // without writing anything. The runtime's timer bounds the wait; the
    // boot clock decides.
    let b_deadline = boot_ms().saturating_add(BEGIN_WAIT_MS);
    let Ok(Some(begin)) = tokio::time::timeout(Duration::from_millis(BEGIN_WAIT_MS), read_begin(&stream)).await else {
        return;
    };
    if boot_ms() >= b_deadline {
        return;
    }
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap_or_default();
    let event = EngineEvent::Begin {
        attempt,
        ipc_id: begin.ipc_id,
        user: text(&begin.user),
        service: text(&begin.service),
        ruser: text(&begin.ruser),
        e_deadline_ms: boot_ms().saturating_add(E_MS),
    };
    let (stop_tx, mut stop_rx) = oneshot::channel();
    let msg = CoreMsg::Begin { attempt, stream: Arc::clone(&stream), stop: stop_tx, event };
    if core.try_send(msg).is_err() {
        // The engine's ingress is full; this task still owns the attempt (§2).
        let _ = send_frame(&stream, &plain_frame(FrameType::Result, begin.ipc_id, status::NOT_DISPATCHED, 5));
        return;
    }
    let mut shim = ShimStream::new(begin.ipc_id);
    let mut buf = [0u8; MAX_FRAME];
    let mut ended = false;
    loop {
        tokio::select! {
            _ = &mut stop_rx => return,
            ready = stream.readable(), if !ended => {
                if ready.is_err() {
                    ended = true;
                    continue;
                }
                let events = match stream.try_read(&mut buf) {
                    Ok(0) => shim.eof(),
                    Ok(n) => shim.push(&buf[..n]),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => shim.eof(),
                };
                for event in events.unwrap_or_default() {
                    ended |= matches!(event, crate::request_actor::ShimEvent::Eof | crate::request_actor::ShimEvent::Other);
                    if core.send(CoreMsg::Event(EngineEvent::Shim { attempt, event })).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn ipc_accept_task(
    listener: UnixListener,
    core: mpsc::Sender<CoreMsg>,
    health: Arc<Health>,
    peer_uid: u32,
) {
    let gate = AdmissionGate::new(IPC_ADMISSION);
    let next = AtomicU64::new(1);
    loop {
        tokio::select! {
            biased;
            _ = health.mailbox[IPC_ACCEPT].notified() => health.answer(IPC_ACCEPT),
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else {
                    tokio::time::sleep(Duration::from_millis(ACCEPT_ERR_BACKOFF_MS)).await;
                    continue;
                };
                // Over the admission limit: closed before GREETING (§2).
                let Ok(Some(admission)) = gate.try_admit() else { continue };
                if !get_peer_credentials(&stream).is_ok_and(|c| c.uid == peer_uid) {
                    continue;
                }
                let attempt = next.fetch_add(1, Ordering::Relaxed);
                let core = core.clone();
                tokio::spawn(async move {
                    ipc_conn(stream, attempt, core).await;
                    drop(admission);
                });
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Account lookups (§2 lookup pool)
// ---------------------------------------------------------------------------

fn lookup_account(account: &str) -> Lookup {
    let Ok(name) = CString::new(account) else { return Lookup::NotFound };
    let mut size = 16 * 1024;
    loop {
        let mut buf = vec![0 as libc::c_char; size];
        // SAFETY: zeroed passwd is valid for getpwnam_r to fill.
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: every pointer is valid for the call and `buf` outlives it.
        let rc = unsafe { libc::getpwnam_r(name.as_ptr(), &mut pwd, buf.as_mut_ptr(), buf.len(), &mut result) };
        if rc == libc::ERANGE && size < 1024 * 1024 {
            size *= 4;
            continue;
        }
        return match (rc, result.is_null()) {
            (0, true) => Lookup::NotFound,
            (0, false) => Lookup::Found { uid: pwd.pw_uid },
            _ => Lookup::Error,
        };
    }
}

fn spawn_lookup_workers(core: mpsc::Sender<CoreMsg>) -> std_mpsc::SyncSender<(LookupFor, String)> {
    let (tx, rx) = std_mpsc::sync_channel::<(LookupFor, String)>(LOOKUP_QUEUE);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..LOOKUP_WORKERS {
        let rx = Arc::clone(&rx);
        let core = core.clone();
        std::thread::spawn(move || loop {
            let job = match rx.lock() {
                Ok(r) => r.recv(),
                Err(_) => return,
            };
            let Ok((lookup, account)) = job else { return };
            let result = lookup_account(&account);
            if core.blocking_send(CoreMsg::Event(EngineEvent::LookupDone { lookup, result })).is_err() {
                return;
            }
        });
    }
    tx
}

// ---------------------------------------------------------------------------
// transport.sock (§9.1)
// ---------------------------------------------------------------------------

/// The engine's ID for a helper connection: the helper connection's
/// generation above its connection number, so nothing from before a helper
/// reconnect can reach a reused number.
pub fn link_id(generation: u64, conn: u32) -> u64 {
    (generation << 32) | u64::from(conn)
}

pub fn split_link_id(id: u64) -> (u64, u32) {
    (id >> 32, id as u32)
}

#[derive(Default)]
struct LinkOut {
    generation: u64,
    out: Vec<u8>,
    close: bool,
    events: Vec<EngineEvent>,
}

impl LinkIo for LinkOut {
    fn write(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    fn close_helper(&mut self) {
        self.close = true;
    }
    fn opened(&mut self, conn: u32, at_ms: u64) {
        self.opened_kind(conn, 1, at_ms);
    }
    fn opened_kind(&mut self, conn: u32, kind: u8, at_ms: u64) {
        self.events.push(EngineEvent::LinkOpened { conn: link_id(self.generation, conn), kind, at_ms });
    }
    fn data(&mut self, conn: u32, message: &[u8]) {
        self.events.push(EngineEvent::LinkData { conn: link_id(self.generation, conn), message: message.to_vec() });
    }
    fn closed(&mut self, conn: u32) {
        self.events.push(EngineEvent::LinkClosed { conn: link_id(self.generation, conn) });
    }
    fn queued(&mut self, conn: u32, at_ms: u64) {
        self.events.push(EngineEvent::LinkQueued { conn: link_id(self.generation, conn), at_ms });
    }
}

/// A command for the current helper connection, or `None` if it was meant
/// for an earlier one (dropped).
pub fn command_event(generation: u64, command: LinkCommand) -> Option<LinkEvent> {
    let current = |id: u64| {
        let (g, conn) = split_link_id(id);
        (g == generation).then_some(conn)
    };
    Some(match command {
        LinkCommand::Send { conn, message } => LinkEvent::Send { conn: current(conn)?, message },
        LinkCommand::Close { conn } => LinkEvent::Close { conn: current(conn)? },
        LinkCommand::Ready { conn } => LinkEvent::Ready { conn: current(conn)? },
        LinkCommand::Mode { conn, mode } => LinkEvent::Mode { conn: current(conn)?, mode },
        LinkCommand::Want(w) => LinkEvent::Want(w),
    })
}

struct HelperConn {
    stream: UnixStream,
    inbuf: Vec<u8>,
    /// Queued frames toward the helper; drained as bytes are written so partial
    /// writes never leave dead memory behind (bounded by `OUTPUT_LIMIT`).
    out: VecDeque<u8>,
}

/// Whether `c.inbuf` already holds a complete (or immediately invalid) helper
/// frame, so the loop can process one frame without blocking in `readable()`.
fn has_buffered_frame(link: &HelperLink, c: &HelperConn) -> bool {
    if c.inbuf.len() < LINK_HEADER {
        return false;
    }
    let kind = c.inbuf[0];
    let id = u32::from_be_bytes([c.inbuf[1], c.inbuf[2], c.inbuf[3], c.inbuf[4]]);
    let len = usize::from(u16::from_be_bytes([c.inbuf[5], c.inbuf[6]]));
    let data = kind == 0x02 && len <= crate::transport_v2::MAX_MESSAGE;
    let over = data && link.data_cap(id).ok().flatten().is_some_and(|cap| len > usize::from(cap));
    if over {
        return c.inbuf.len() >= LINK_HEADER + len;
    }
    !matches!(decode_transport_frame(&c.inbuf, true), Err(TransportCodecError::Incomplete))
}

async fn helper_task(
    listener: UnixListener,
    core: mpsc::Sender<CoreMsg>,
    mut commands: mpsc::Receiver<LinkCommand>,
    health: Arc<Health>,
    helper_uid: u32,
    reset_flag: Arc<AtomicBool>,
    reset_notify: Arc<Notify>,
) {
    let mut link = HelperLink::new();
    let mut conn: Option<HelperConn> = None;
    let mut generation: u64 = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(TICK_MS));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let max_frame = LINK_HEADER + crate::transport_v2::MAX_MESSAGE;
    loop {
        let mut io = LinkOut { generation, ..LinkOut::default() };
        let pending_out = conn.as_ref().is_some_and(|c| !c.out.is_empty());
        let buffered_frame = conn.as_ref().is_some_and(|c| has_buffered_frame(&link, c));
        if reset_flag.swap(false, Ordering::AcqRel) && conn.is_some() {
            let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io);
        } else {
            tokio::select! {
                biased;
                _ = health.mailbox[HELPER].notified() => health.answer(HELPER),
                _ = reset_notify.notified(), if conn.is_some() => {
                    if reset_flag.swap(false, Ordering::AcqRel) {
                        let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io);
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        tokio::time::sleep(Duration::from_millis(ACCEPT_ERR_BACKOFF_MS)).await;
                        continue;
                    };
                    // One helper at a time, from the helper's UID only (§9.1).
                    if link.has_helper() || !get_peer_credentials(&stream).is_ok_and(|c| c.uid == helper_uid) {
                        continue;
                    }
                    // Generations fill 32 bits of a connection ID and are never
                    // reused: after 2^32 - 1 helper connections the daemon takes no more.
                    if generation >= u64::from(u32::MAX) {
                        eprintln!("pocket-pam-daemon: helper connection generations exhausted; restart the daemon");
                        continue;
                    }
                    generation += 1;
                    io.generation = generation;
                    reset_flag.store(false, Ordering::Release);
                    conn = Some(HelperConn { stream, inbuf: Vec::with_capacity(max_frame), out: VecDeque::new() });
                    let _ = link.step(boot_ms(), LinkEvent::Connected, &mut io);
                }
                command = commands.recv() => {
                    let Some(command) = command else { return };
                    if let Some(event) = command_event(generation, command) {
                        let _ = link.step(boot_ms(), event, &mut io);
                    }
                }
                ready = async { conn.as_ref().expect("guarded").stream.writable().await }, if pending_out => {
                    let c = conn.as_mut().expect("guarded");
                    if ready.is_err() {
                        let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io);
                    } else {
                        let (front, _) = c.out.as_slices();
                        match c.stream.try_write(front) {
                            Ok(n) => {
                                c.out.drain(..n);
                                let _ = link.step(boot_ms(), LinkEvent::Written(n), &mut io);
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => { let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io); }
                        }
                    }
                }
                _ = tick.tick() => { let _ = link.step(boot_ms(), LinkEvent::Tick, &mut io); }
                _ = std::future::ready(()), if buffered_frame => {
                    let c = conn.as_mut().expect("guarded");
                    parse_one_link_frame(&mut link, c, &mut io);
                }
                ready = async { conn.as_ref().expect("guarded").stream.readable().await }, if conn.is_some() && !buffered_frame => {
                    let c = conn.as_mut().expect("guarded");
                    if ready.is_err() {
                        let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io);
                    } else {
                        let room = max_frame.saturating_sub(c.inbuf.len());
                        let mut chunk = vec![0u8; room.max(1)];
                        match c.stream.try_read(&mut chunk) {
                            Ok(0) => { let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io); }
                            Ok(n) => {
                                c.inbuf.extend_from_slice(&chunk[..n]);
                                parse_one_link_frame(&mut link, c, &mut io);
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                            Err(_) => { let _ = link.step(boot_ms(), LinkEvent::Eof, &mut io); }
                        }
                    }
                }
            }
        }
        if let Some(c) = conn.as_mut() {
            c.out.extend(&io.out);
        }
        if io.close {
            conn = None; // every open connection was reported closed
        }
        for event in io.events {
            if core.send(CoreMsg::Event(event)).await.is_err() {
                return;
            }
        }
    }
}

/// Processes at most one complete frame from `c.inbuf`, so the outer loop
/// services health checks, engine commands, and outgoing writes between frames.
/// The `DATA` cap is checked from the header, and an over-cap body (already
/// bounded by the codec's 16400) is discarded.
fn parse_one_link_frame(link: &mut HelperLink, c: &mut HelperConn, io: &mut LinkOut) {
    if io.close || c.inbuf.len() < LINK_HEADER {
        return;
    }
    let kind = c.inbuf[0];
    let id = u32::from_be_bytes([c.inbuf[1], c.inbuf[2], c.inbuf[3], c.inbuf[4]]);
    let len = usize::from(u16::from_be_bytes([c.inbuf[5], c.inbuf[6]]));
    let data = kind == 0x02 && len <= crate::transport_v2::MAX_MESSAGE;
    let over = data && link.data_cap(id).ok().flatten().is_some_and(|cap| len > usize::from(cap));
    if over {
        if c.inbuf.len() < LINK_HEADER + len {
            return;
        }
        c.inbuf.drain(..LINK_HEADER + len);
        let _ = link.step(boot_ms(), LinkEvent::OverCap { conn: id }, io);
        return;
    }
    match decode_transport_frame(&c.inbuf, true) {
        Ok((frame, used)) => {
            c.inbuf.drain(..used);
            debug_assert!(frame.frame_type != TransportType::Send);
            let _ = link.step(boot_ms(), LinkEvent::Frame(frame), io);
        }
        Err(TransportCodecError::Incomplete) => {}
        Err(_) => {
            let _ = link.step(boot_ms(), LinkEvent::Invalid, io);
        }
    }
}

// ---------------------------------------------------------------------------
// admin.sock (§7.2)
// ---------------------------------------------------------------------------

async fn admin_conn(stream: UnixStream, admin: u64, core: mpsc::Sender<CoreMsg>) {
    let (tx, mut rx) = mpsc::channel(16);
    if core.send(CoreMsg::AdminConnected { admin, tx }).await.is_err() {
        return;
    }
    let mut inbuf: Vec<u8> = Vec::with_capacity(ADMIN_MAX);
    let mut reading = true;
    loop {
        tokio::select! {
            cmd = rx.recv() => match cmd {
                Some(AdminCmd::Write(mut bytes)) => {
                    let write = async {
                        let mut done = 0;
                        while done < bytes.len() {
                            stream.writable().await?;
                            match stream.try_write(&bytes[done..]) {
                                Ok(n) => done += n,
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                                Err(e) => return Err(e),
                            }
                        }
                        Ok::<(), io::Error>(())
                    };
                    let ok = matches!(tokio::time::timeout(Duration::from_millis(ADMIN_WRITE_MS), write).await, Ok(Ok(())));
                    bytes.zeroize();
                    if !ok {
                        inbuf.zeroize();
                        let _ = core.send(CoreMsg::Event(EngineEvent::AdminEof { admin })).await;
                        return;
                    }
                }
                Some(AdminCmd::Close) | None => {
                    inbuf.zeroize();
                    return;
                }
            },
            ready = stream.readable(), if reading => {
                if ready.is_err() {
                    inbuf.zeroize();
                    let _ = core.send(CoreMsg::Event(EngineEvent::AdminEof { admin })).await;
                    return;
                }
                let mut chunk = [0u8; 512];
                let n = match stream.try_read(&mut chunk[..(ADMIN_MAX - inbuf.len()).clamp(1, 512)]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(_) => 0,
                };
                if n == 0 {
                    chunk.zeroize();
                    inbuf.zeroize();
                    let _ = core.send(CoreMsg::Event(EngineEvent::AdminEof { admin })).await;
                    return;
                }
                inbuf.extend_from_slice(&chunk[..n]);
                chunk.zeroize();
                loop {
                    match decode_admin_frame(&inbuf, true) {
                        Ok((frame, used)) => {
                            inbuf.drain(..used);
                            if core.send(CoreMsg::Event(EngineEvent::AdminFrame { admin, frame })).await.is_err() {
                                inbuf.zeroize();
                                return;
                            }
                        }
                        Err(AdminCodecError::Invalid("truncated")) if inbuf.len() < ADMIN_MAX => break,
                        Err(_) => {
                            // Nothing more on this connection is processed (§7.2).
                            reading = false;
                            inbuf.zeroize();
                            let _ = core.send(CoreMsg::Event(EngineEvent::AdminInvalid { admin })).await;
                            break;
                        }
                    }
                }
            }
        }
    }
}

async fn admin_accept_task(listener: UnixListener, core: mpsc::Sender<CoreMsg>, peer_uid: u32) {
    let next = AtomicU64::new(1);
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(ACCEPT_ERR_BACKOFF_MS)).await;
            continue;
        };
        if !get_peer_credentials(&stream).is_ok_and(|c| c.uid == peer_uid) {
            continue;
        }
        let admin = next.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(admin_conn(stream, admin, core.clone()));
    }
}

// ---------------------------------------------------------------------------
// Startup
// ---------------------------------------------------------------------------

/// Core dumps off and not dumpable, so an abort writes no keys (§4.1).
fn harden() {
    // SAFETY: plain syscalls with valid arguments.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::umask(0o077);
    }
}

fn bind(path: &Path, mode: u32, group: Option<u32>) -> io::Result<UnixListener> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    if let Some(gid) = group {
        let c = CString::new(path.as_os_str().as_encoded_bytes()).map_err(|_| io::ErrorKind::InvalidInput)?;
        // SAFETY: `c` is a valid path; -1 keeps the owner.
        if unsafe { libc::chown(c.as_ptr(), u32::MAX, gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Ensures `runtime_dir` exists as a real directory (not a symlink) owned by
/// the daemon's effective UID and not writable by group or others.
fn ensure_runtime_dir(dir: &Path) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "runtime directory must be a non-symlink directory owned by daemon and not writable by others",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
            let meta = std::fs::symlink_metadata(dir)?;
            if !meta.file_type().is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "runtime directory permissions/ownership invalid after create",
                ));
            }
        }
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Runs the daemon until the process is stopped.
pub async fn run(cfg: ShellConfig) -> io::Result<()> {
    harden();
    let store = Store::open(&cfg.state_dir)?;
    let (mut host_private, host_public) = store.host_key()?;
    let (files, unreadable) = store.scan()?;
    for name in &unreadable {
        eprintln!("pocket-pam-daemon: unreadable record file {name} left in place and not loaded");
    }
    let plan = startup(&files).map_err(|_| io::Error::other("startup plan"))?;
    for name in &plan.remove_temps {
        store.remove_temp(name);
    }
    for account in &plan.uid_zero {
        eprintln!(
            "pocket-pam-daemon: refusing and deleting UID 0 enrollment record for account \"{}\"",
            escape_display(account).unwrap_or_default()
        );
    }
    for account in &plan.delete {
        // Pending, revoked, or UID 0: deleted durably, never loaded (§7.4).
        if !(store.unlink(account) && store.fsync_dir()) {
            eprintln!("pocket-pam-daemon: could not delete a non-active record; it is not loaded");
        }
    }
    let loaded = plan.load.len();
    let engine = Engine::new(EngineConfig::new(&cfg.host_label, host_private, host_public), plan.load)
        .map_err(|_| io::Error::other("engine"))?;
    host_private.zeroize();

    // 0755 like systemd's RuntimeDirectoryMode: the sockets carry their own
    // modes, and the helper account must reach transport.sock.
    ensure_runtime_dir(&cfg.runtime_dir)?;
    let health = Arc::new(Health::new());
    let (core_tx, core_rx) = mpsc::channel(CORE_QUEUE);
    let (link_tx, link_rx) = mpsc::channel(LINK_COMMANDS);
    let link_reset_flag = Arc::new(AtomicBool::new(false));
    let link_reset_notify = Arc::new(Notify::new());
    let lookups = spawn_lookup_workers(core_tx.clone());

    let helper = bind(&cfg.runtime_dir.join("transport.sock"), 0o660, Some(cfg.helper_gid))?;
    let admin = bind(&cfg.runtime_dir.join("admin.sock"), 0o600, None)?;
    let io = ShellIo {
        ipcs: HashMap::new(),
        lookups,
        link: link_tx,
        link_reset_flag: Arc::clone(&link_reset_flag),
        link_reset_notify: Arc::clone(&link_reset_notify),
        admins: HashMap::new(),
        store,
    };
    tokio::spawn(core_task(engine, core_rx, io, Arc::clone(&health)));
    tokio::spawn(helper_task(
        helper,
        core_tx.clone(),
        link_rx,
        Arc::clone(&health),
        cfg.helper_uid,
        link_reset_flag,
        link_reset_notify,
    ));
    tokio::spawn(admin_accept_task(admin, core_tx.clone(), cfg.peer_uid));
    tokio::spawn(supervisor_task(Arc::clone(&health)));
    // auth.sock last: it exists only once the daemon can serve (§12).
    let auth = bind(&cfg.runtime_dir.join("auth.sock"), 0o600, None)?;
    tokio::spawn(ipc_accept_task(auth, core_tx, Arc::clone(&health), cfg.peer_uid));
    eprintln!("pocket-pam-daemon: ready ({loaded} enrollment(s) loaded)");
    sd_notify("READY=1");

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut int = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    // Remove auth.sock first so new attempts fall back at once (§3.6 rule 1).
    let _ = std::fs::remove_file(cfg.runtime_dir.join("auth.sock"));
    sd_notify("STOPPING=1");
    Ok(())
}

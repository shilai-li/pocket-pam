#![allow(deprecated)]
use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use auth_core::{AuthCoreError, Decision, RequestManager, RequestState};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

use crate::backend::{AuthenticatorBackend, BackendDecision};
use crate::peer_cred::{get_peer_credentials, PeerPolicy};
use crate::protocol::{truncate_utf8, IpcRequest, IpcResponse, MAX_MSG_LEN, REQ_HEADER_SIZE};

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub socket_path: PathBuf,
    pub peer_policy: PeerPolicy,
    pub request_timeout: Duration,
    pub max_concurrent_connections: usize,
    pub max_connections_per_sec: u32,
}

impl ServerConfig {
    pub fn new(socket_path: PathBuf, peer_policy: PeerPolicy, request_timeout: Duration) -> Self {
        Self {
            socket_path,
            peer_policy,
            request_timeout,
            max_concurrent_connections: 32,
            max_connections_per_sec: 50,
        }
    }
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/pocket-pam/auth.sock"),
            peer_policy: PeerPolicy::RootOnly,
            request_timeout: Duration::from_secs(30),
            max_concurrent_connections: 32,
            max_connections_per_sec: 50,
        }
    }
}

#[derive(Debug)]
pub struct ConnectionRateLimiter {
    max_per_sec: u32,
    timestamps: Mutex<VecDeque<Instant>>,
}

impl ConnectionRateLimiter {
    pub fn new(max_per_sec: u32) -> Self {
        Self {
            max_per_sec,
            timestamps: Mutex::new(VecDeque::new()),
        }
    }

    pub fn check_and_record(&self, now: Instant) -> bool {
        if self.max_per_sec == 0 {
            return true;
        }
        let mut queue = match self.timestamps.lock() {
            Ok(q) => q,
            Err(_) => return false,
        };
        let cutoff = now.checked_sub(Duration::from_secs(1)).unwrap_or(now);
        while let Some(&t) = queue.front() {
            if t <= cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.max_per_sec as usize {
            false
        } else {
            queue.push_back(now);
            true
        }
    }
}

pub struct DaemonServer {
    config: ServerConfig,
    request_manager: Arc<RequestManager>,
    backend: Arc<dyn AuthenticatorBackend>,
    shutdown_rx: watch::Receiver<bool>,
}

pub struct ServerHandle {
    shutdown_tx: watch::Sender<bool>,
}

impl ServerHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl DaemonServer {
    pub fn new(
        config: ServerConfig,
        request_manager: Arc<RequestManager>,
        backend: Arc<dyn AuthenticatorBackend>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            config,
            request_manager,
            backend,
            shutdown_rx,
        }
    }

    /// Binds the Unix listener at `socket_path` following safe socket startup rules.
    ///
    /// Checks if target path exists:
    /// - If not a Unix socket, fails immediately without unlinking.
    /// - If an active live socket, fails immediately with AddrInUse without unlinking.
    /// - If a stale socket, unlinks it and proceeds.
    ///
    /// Sets socket permissions to 0600 and records bound inode and dev.
    pub fn bind_listener(socket_path: &Path) -> Result<(UnixListener, u64, u64), std::io::Error> {
        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if !meta.file_type().is_socket() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!(
                            "refusing to replace non-socket path: {}",
                            socket_path.display()
                        ),
                    ));
                }
                if is_socket_active(socket_path)? {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        format!(
                            "refusing to overwrite active live socket: {}",
                            socket_path.display()
                        ),
                    ));
                }
                fs::remove_file(socket_path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Socket path does not exist, can bind safely
            }
            Err(e) => {
                return Err(e);
            }
        }

        let listener = UnixListener::bind(socket_path)?;
        let created_meta = fs::symlink_metadata(socket_path)?;
        let created_ino = created_meta.ino();
        let created_dev = created_meta.dev();

        let setup_result = (|| -> Result<(u64, u64), std::io::Error> {
            // Fail closed if the protected socket mode cannot be established.
            let mut permissions = created_meta.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(socket_path, permissions)?;

            let bound_meta = fs::symlink_metadata(socket_path)?;
            if bound_meta.permissions().mode() & 0o777 != 0o600 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "daemon socket mode is not 0600 after chmod",
                ));
            }
            Ok((bound_meta.ino(), bound_meta.dev()))
        })();

        let (bound_ino, bound_dev) = match setup_result {
            Ok(ids) => ids,
            Err(error) => {
                if let Ok(meta) = fs::symlink_metadata(socket_path) {
                    if meta.ino() == created_ino && meta.dev() == created_dev {
                        let _ = fs::remove_file(socket_path);
                    }
                }
                return Err(error);
            }
        };

        Ok((listener, bound_ino, bound_dev))
    }

    /// Spawns the daemon server on a background task only after successful socket binding and listener startup.
    /// Returns a handle to shut it down.
    pub async fn spawn(
        config: ServerConfig,
        request_manager: Arc<RequestManager>,
        backend: Arc<dyn AuthenticatorBackend>,
    ) -> Result<
        (
            ServerHandle,
            tokio::task::JoinHandle<Result<(), std::io::Error>>,
        ),
        std::io::Error,
    > {
        let (listener, bound_ino, bound_dev) = Self::bind_listener(&config.socket_path)?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server = Self::new(config, request_manager, backend, shutdown_rx);
        let handle = ServerHandle { shutdown_tx };
        let join = tokio::spawn(async move {
            server
                .run_with_listener(listener, bound_ino, bound_dev)
                .await
        });
        Ok((handle, join))
    }

    /// Binds the socket and runs the accept loop until shutdown is signaled.
    pub async fn run(self) -> Result<(), std::io::Error> {
        let (listener, bound_ino, bound_dev) = Self::bind_listener(&self.config.socket_path)?;
        self.run_with_listener(listener, bound_ino, bound_dev).await
    }

    async fn run_with_listener(
        mut self,
        listener: UnixListener,
        bound_ino: u64,
        bound_dev: u64,
    ) -> Result<(), std::io::Error> {
        let socket_path = self.config.socket_path.clone();
        let conn_semaphore = Arc::new(tokio::sync::Semaphore::new(
            self.config.max_concurrent_connections,
        ));
        let rate_limiter = Arc::new(ConnectionRateLimiter::new(
            self.config.max_connections_per_sec,
        ));

        let mut prune_interval = tokio::time::interval(Duration::from_secs(10));
        prune_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = self.shutdown_rx.changed() => {
                    if *self.shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = prune_interval.tick() => {
                    self.request_manager.prune();
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _)) => {
                            let now = Instant::now();
                            if !rate_limiter.check_and_record(now) {
                                drop(stream);
                                continue;
                            }

                            let permit = match conn_semaphore.clone().try_acquire_owned() {
                                Ok(p) => p,
                                Err(_) => {
                                    drop(stream);
                                    continue;
                                }
                            };

                            let request_manager = Arc::clone(&self.request_manager);
                            let backend = Arc::clone(&self.backend);
                            let peer_policy = self.config.peer_policy.clone();
                            let default_timeout = self.config.request_timeout;

                            tokio::spawn(async move {
                                let _permit = permit;
                                handle_connection(
                                    stream,
                                    request_manager,
                                    backend,
                                    peer_policy,
                                    default_timeout,
                                ).await;
                            });
                        }
                        Err(e) => {
                            eprintln!("pocket-pam-daemon: accept error: {}", e);
                        }
                    }
                }
            }
        }

        if let Ok(meta) = fs::symlink_metadata(&socket_path) {
            if meta.file_type().is_socket() && meta.ino() == bound_ino && meta.dev() == bound_dev {
                let _ = fs::remove_file(&socket_path);
            }
        }
        Ok(())
    }
}

fn is_socket_active(path: &Path) -> Result<bool, std::io::Error> {
    use std::os::unix::ffi::OsStrExt;
    let path_bytes = path.as_os_str().as_bytes();
    if path_bytes.len() >= 108 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "socket path too long for sockaddr_un",
        ));
    }

    unsafe {
        let fd = libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        );
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }

        let mut addr: libc::sockaddr_un = std::mem::zeroed();
        addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        std::ptr::copy_nonoverlapping(
            path_bytes.as_ptr() as *const libc::c_char,
            addr.sun_path.as_mut_ptr(),
            path_bytes.len(),
        );

        let addr_len =
            (std::mem::size_of::<libc::sa_family_t>() + path_bytes.len() + 1) as libc::socklen_t;
        let res = libc::connect(fd, &addr as *const _ as *const libc::sockaddr, addr_len);
        let err = if res < 0 {
            Some(std::io::Error::last_os_error())
        } else {
            None
        };
        libc::close(fd);

        match err {
            None => Ok(true),
            Some(e) => match e.raw_os_error() {
                Some(libc::ECONNREFUSED) => Ok(false),
                Some(libc::EINPROGRESS) | Some(libc::EALREADY) | Some(libc::EAGAIN) => Ok(true),
                Some(libc::ENOENT) => Ok(false),
                _ => Err(e),
            },
        }
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    request_manager: Arc<RequestManager>,
    backend: Arc<dyn AuthenticatorBackend>,
    peer_policy: PeerPolicy,
    default_timeout: Duration,
) {
    // 1. Peer check per protocol.md §1:
    // "The daemon authenticates the peer with SO_PEERCRED and never trusts in-band identity."
    // Acceptance criterion 4:
    // "Peer check: a connection whose credentials are rejected is closed without a decision, and the test proves it rather than asserting it."
    let creds = match get_peer_credentials(&stream) {
        Ok(c) => c,
        Err(_) => {
            // Cannot verify peer credentials -> drop stream immediately without response
            return;
        }
    };

    if !peer_policy.verify(&creds) {
        // Peer credentials rejected: close connection immediately with zero bytes written.
        return;
    }

    // 2. Read request frame with an absolute transmission timeout (5s)
    let mut buf = Vec::with_capacity(1024);
    let mut temp = [0u8; 512];
    let read_result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match stream.read(&mut temp).await {
                Ok(0) => break Ok(()),
                Ok(n) => {
                    buf.extend_from_slice(&temp[..n]);
                    // Maximum allowed request frame: 28 + 256 + 64 = 348 bytes.
                    if buf.len() > 1024 {
                        break Err("request exceeded maximum buffer size");
                    }
                    // If we have at least the header, check if we received full expected length
                    if buf.len() >= REQ_HEADER_SIZE {
                        let user_len = u16::from_be_bytes([buf[24], buf[25]]) as usize;
                        let service_len = u16::from_be_bytes([buf[26], buf[27]]) as usize;
                        if user_len <= 256 && service_len <= 64 {
                            let total_expected = REQ_HEADER_SIZE + user_len + service_len;
                            if buf.len() >= total_expected {
                                break Ok(());
                            }
                        } else {
                            // Length field invalid or oversized
                            break Err("oversized length field");
                        }
                    }
                }
                Err(_) => break Err("read error"),
            }
        }
    })
    .await;

    if read_result.is_err() {
        // Transmission timed out or read error occurred
        let req_id = IpcRequest::try_extract_req_id(&buf).unwrap_or([0u8; 16]);
        let resp = IpcResponse::internal(req_id, "read timeout or network error");
        let _ = stream.write_all(&resp.encode()).await;
        return;
    }

    // 3. Parse request frame per §1.1
    // Acceptance criterion 7:
    // "No unwrap()/expect() on any path reachable from network or socket input; a malformed frame yields INTERNAL or an ERROR frame and never success."
    let req = match IpcRequest::parse(&buf) {
        Ok(r) => r,
        Err(err) => {
            let req_id = IpcRequest::try_extract_req_id(&buf).unwrap_or([0u8; 16]);
            let err_msg = format!("malformed frame: {}", err);
            let resp = IpcResponse::internal(req_id, truncate_utf8(&err_msg, MAX_MSG_LEN));
            let _ = stream.write_all(&resp.encode()).await;
            return;
        }
    };

    // 4. Create request in auth_core
    let auth_req = match request_manager.create_request(
        req.req_id,
        req.user.clone(),
        req.service.clone(),
        Some(default_timeout),
    ) {
        Ok(r) => r,
        Err(AuthCoreError::NoEnrollment(_)) => {
            let resp = IpcResponse::no_enrollment(req.req_id, "account has no enrolled device");
            let _ = stream.write_all(&resp.encode()).await;
            return;
        }
        Err(AuthCoreError::RateLimited(msg)) => {
            let resp = IpcResponse::internal(req.req_id, format!("rate limited: {}", msg));
            let _ = stream.write_all(&resp.encode()).await;
            return;
        }
        Err(AuthCoreError::DuplicateRequestId(_)) => {
            let resp = IpcResponse::internal(req.req_id, "duplicate request id");
            let _ = stream.write_all(&resp.encode()).await;
            return;
        }
        Err(e) => {
            let resp = IpcResponse::internal(req.req_id, format!("internal error: {}", e));
            let _ = stream.write_all(&resp.encode()).await;
            return;
        }
    };

    // 5. Query backend within the remaining monotonic deadline
    let now = Instant::now();
    let remaining_duration = auth_req.deadline.saturating_duration_since(now);

    let backend_res =
        tokio::time::timeout(remaining_duration, backend.authenticate(&auth_req)).await;

    let response = match backend_res {
        Err(_) => {
            // Monotonic deadline expired waiting for backend
            let _ = request_manager.terminalize(&req.req_id, RequestState::Expired);
            IpcResponse::unavailable(req.req_id, "request timed out waiting for authenticator")
        }
        Ok(BackendDecision::Timeout) => {
            let _ = request_manager.terminalize(&req.req_id, RequestState::Expired);
            IpcResponse::unavailable(req.req_id, "authenticator backend timed out")
        }
        Ok(BackendDecision::Unavailable { msg }) => {
            let _ = request_manager.terminalize(&req.req_id, RequestState::Failed);
            IpcResponse::unavailable(
                req.req_id,
                msg.unwrap_or_else(|| "authenticator unavailable".into()),
            )
        }
        Ok(BackendDecision::InternalError(msg)) => {
            let _ = request_manager.terminalize(&req.req_id, RequestState::Failed);
            IpcResponse::internal(req.req_id, msg)
        }
        Ok(BackendDecision::Denied { msg }) => {
            let _ = request_manager.resolve_and_consume(&req.req_id, Decision::Deny);
            IpcResponse::denied(
                req.req_id,
                msg.unwrap_or_else(|| "authentication denied by user".into()),
            )
        }
        Ok(BackendDecision::Approved { msg }) => {
            match request_manager.resolve_and_consume(&req.req_id, Decision::Approve) {
                Ok(Decision::Approve) => IpcResponse::approved(
                    req.req_id,
                    msg.unwrap_or_else(|| "authentication approved".into()),
                ),
                Err(AuthCoreError::Expired(_)) => {
                    let _ = request_manager.terminalize(&req.req_id, RequestState::Expired);
                    IpcResponse::unavailable(req.req_id, "request expired before consumption")
                }
                Err(AuthCoreError::AlreadyConsumed(_)) => {
                    IpcResponse::internal(req.req_id, "request was already consumed")
                }
                Err(e) => {
                    let _ = request_manager.terminalize(&req.req_id, RequestState::Failed);
                    IpcResponse::internal(req.req_id, format!("failed to consume request: {}", e))
                }
                _ => {
                    let _ = request_manager.terminalize(&req.req_id, RequestState::Failed);
                    IpcResponse::internal(req.req_id, "unexpected resolution state")
                }
            }
        }
    };

    // 6. Send response
    let send_res = stream.write_all(&response.encode()).await;
    let _ = stream.flush().await;
    if send_res.is_err() {
        let _ = request_manager.cancel_request(&req.req_id);
    }
}

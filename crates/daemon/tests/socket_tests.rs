#![allow(deprecated)]

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use auth_core::{
    DirectoryEnrollmentStore, MockEnrollmentStore, RateLimitConfig, RequestManager, RequestState,
};
use daemon::{
    BackendDecision, DaemonServer, IpcRequest, IpcResponse, MockBackend, PeerPolicy, ServerConfig,
    StatusCode,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

async fn setup_test_server(
    mock_backend: MockBackend,
    peer_policy: PeerPolicy,
    request_timeout: Duration,
) -> (tempfile::TempDir, std::path::PathBuf, daemon::ServerHandle) {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("auth.sock");

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment,
        request_timeout,
        RateLimitConfig {
            max_active_pending: 2,
            max_requests_per_window: 10,
            window: Duration::from_secs(60),
        },
    ));

    let config = ServerConfig::new(socket_path.clone(), peer_policy, request_timeout);

    let (handle, _) = DaemonServer::spawn(config, request_manager, Arc::new(mock_backend))
        .await
        .unwrap();

    let mode = std::fs::metadata(&socket_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    (dir, socket_path, handle)
}

#[tokio::test]
async fn test_socket_round_trip_approved() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x11; 16];
    let req = IpcRequest::new(req_id, "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();

    // Verify response bytes per docs/protocol.md §1.2
    assert!(resp_bytes.len() >= 26);
    assert_eq!(&resp_bytes[0..4], b"PPAM"); // magic
    assert_eq!(resp_bytes[4], 0x01); // version
    assert_eq!(resp_bytes[5], 0x00); // status = APPROVED (0x00)
    assert_eq!(&resp_bytes[6..8], &[0x00, 0x00]); // flags = 0
    assert_eq!(&resp_bytes[8..24], &[0x11; 16]); // echoed req_id
    let msg_len = u16::from_be_bytes([resp_bytes[24], resp_bytes[25]]) as usize;
    assert_eq!(resp_bytes.len(), 26 + msg_len);

    let parsed = IpcResponse::parse(&resp_bytes).unwrap();
    assert_eq!(parsed.status, StatusCode::Approved);
    assert_eq!(parsed.req_id, req_id);

    server_handle.shutdown();
}

#[tokio::test]
async fn test_status_code_denied() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_deny(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x22; 16];
    let req = IpcRequest::new(req_id, "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();

    assert_eq!(&resp_bytes[0..4], b"PPAM");
    assert_eq!(resp_bytes[4], 0x01); // version
    assert_eq!(resp_bytes[5], 0x01); // status = DENIED (0x01)
    assert_eq!(&resp_bytes[8..24], &[0x22; 16]);

    let parsed = IpcResponse::parse(&resp_bytes).unwrap();
    assert_eq!(parsed.status, StatusCode::Denied);
    assert_eq!(parsed.req_id, req_id);

    server_handle.shutdown();
}

#[tokio::test]
async fn test_status_code_unavailable_timeout() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_timeout(),
        PeerPolicy::CurrentUid,
        Duration::from_millis(100), // Short deadline so test finishes fast
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x33; 16];
    let req = IpcRequest::new(req_id, "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();

    assert_eq!(&resp_bytes[0..4], b"PPAM");
    assert_eq!(resp_bytes[4], 0x01); // version
    assert_eq!(resp_bytes[5], 0x02); // status = UNAVAILABLE (0x02)
    assert_eq!(&resp_bytes[8..24], &[0x33; 16]);

    let parsed = IpcResponse::parse(&resp_bytes).unwrap();
    assert_eq!(parsed.status, StatusCode::Unavailable);
    assert_eq!(parsed.req_id, req_id);

    server_handle.shutdown();
}

#[tokio::test]
async fn test_status_code_no_enrollment() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x44; 16];
    // "mallory" is not in the enrollment store
    let req = IpcRequest::new(req_id, "mallory", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();

    assert_eq!(&resp_bytes[0..4], b"PPAM");
    assert_eq!(resp_bytes[4], 0x01); // version
    assert_eq!(resp_bytes[5], 0x03); // status = NO_ENROLLMENT (0x03)
    assert_eq!(&resp_bytes[8..24], &[0x44; 16]);

    let parsed = IpcResponse::parse(&resp_bytes).unwrap();
    assert_eq!(parsed.status, StatusCode::NoEnrollment);
    assert_eq!(parsed.req_id, req_id);

    server_handle.shutdown();
}

#[tokio::test]
async fn test_status_code_internal() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    // Send frame with unsupported op 0x99
    let req_id = [0x55; 16];
    let mut raw_frame = IpcRequest::new(req_id, "alice", "sudo").encode();
    raw_frame[5] = 0x99; // invalid op
    stream.write_all(&raw_frame).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();

    assert_eq!(&resp_bytes[0..4], b"PPAM");
    assert_eq!(resp_bytes[4], 0x01); // version
    assert_eq!(resp_bytes[5], 0x04); // status = INTERNAL (0x04)
    assert_eq!(&resp_bytes[8..24], &[0x55; 16]);

    let parsed = IpcResponse::parse(&resp_bytes).unwrap();
    assert_eq!(parsed.status, StatusCode::Internal);
    assert_eq!(parsed.req_id, req_id);

    server_handle.shutdown();
}

#[tokio::test]
async fn test_peer_rejection_closes_without_decision() {
    // Acceptance criterion 4:
    // "Peer check: a connection whose credentials are rejected is closed without a decision,
    // and the test proves it rather than asserting it."
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::RejectAll, // Reject all peers
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x66; 16];
    let req = IpcRequest::new(req_id, "alice", "sudo");
    let _ = stream.write_all(&req.encode()).await;

    // Server must close connection immediately without any decision
    let mut buf = [0u8; 64];
    match stream.read(&mut buf).await {
        Ok(0) => {
            // Connection closed by server, EOF with 0 bytes
        }
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {
            // Server closed/reset connection immediately upon rejecting peer credentials
        }
        other => {
            panic!(
                "Expected connection to be closed/reset with 0 decision bytes, but got: {:?}",
                other
            );
        }
    }

    server_handle.shutdown();
}

#[tokio::test]
async fn test_duplicate_response_consumed_once() {
    // Acceptance criterion 5:
    // "A request is consumed exactly once: a second response for the same req_id cannot produce a second approval."
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let req_id = [0x77; 16];

    // First request
    {
        let mut stream1 = UnixStream::connect(&socket_path).await.unwrap();
        let req = IpcRequest::new(req_id, "alice", "sudo");
        stream1.write_all(&req.encode()).await.unwrap();
        stream1.shutdown().await.unwrap();

        let mut resp1 = Vec::new();
        stream1.read_to_end(&mut resp1).await.unwrap();
        let parsed1 = IpcResponse::parse(&resp1).unwrap();
        assert_eq!(parsed1.status, StatusCode::Approved);
    }

    // Second request with same req_id
    {
        let mut stream2 = UnixStream::connect(&socket_path).await.unwrap();
        let req2 = IpcRequest::new(req_id, "alice", "sudo");
        stream2.write_all(&req2.encode()).await.unwrap();
        stream2.shutdown().await.unwrap();

        let mut resp2 = Vec::new();
        stream2.read_to_end(&mut resp2).await.unwrap();
        let parsed2 = IpcResponse::parse(&resp2).unwrap();
        // Duplicate request cannot produce an approval!
        assert_ne!(parsed2.status, StatusCode::Approved);
        assert_eq!(parsed2.status, StatusCode::Internal);
    }

    server_handle.shutdown();
}

#[tokio::test]
async fn test_expired_request() {
    // Acceptance criterion 6:
    // "Expiry is enforced against a monotonic clock, not wall-clock jumps."
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::delay(
            Duration::from_millis(150),
            BackendDecision::Approved { msg: None },
        ),
        PeerPolicy::CurrentUid,
        Duration::from_millis(50), // 50ms deadline, backend takes 150ms
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x88; 16];
    let req = IpcRequest::new(req_id, "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();

    let parsed = IpcResponse::parse(&resp).unwrap();
    // Must NOT be approved
    assert_ne!(parsed.status, StatusCode::Approved);
    assert_eq!(parsed.status, StatusCode::Unavailable);

    server_handle.shutdown();
}

#[tokio::test]
async fn test_malformed_short_frame() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    // Write only 12 bytes
    let short_bytes = b"PPAM\x01\x01\x00\x00\x12\x34\x56\x78";
    stream.write_all(short_bytes).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();

    if !resp.is_empty() {
        let parsed = IpcResponse::parse(&resp).unwrap();
        // Never approved
        assert_ne!(parsed.status, StatusCode::Approved);
        assert_eq!(parsed.status, StatusCode::Internal);
    }

    server_handle.shutdown();
}

#[tokio::test]
async fn test_oversized_length_field() {
    let (_dir, socket_path, server_handle) = setup_test_server(
        MockBackend::always_approve(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    )
    .await;

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();

    let req_id = [0x99; 16];
    let mut frame = IpcRequest::new(req_id, "alice", "sudo").encode();
    // Corrupt user_len to 500 (> 256)
    frame[24..26].copy_from_slice(&500u16.to_be_bytes());

    stream.write_all(&frame).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();

    if !resp.is_empty() {
        let parsed = IpcResponse::parse(&resp).unwrap();
        assert_ne!(parsed.status, StatusCode::Approved);
        assert_eq!(parsed.status, StatusCode::Internal);
    }

    server_handle.shutdown();
}

#[tokio::test]
async fn test_absent_socket() {
    let nonexistent = std::path::PathBuf::from("/tmp/nonexistent_pocket_pam_socket_12345.sock");
    if nonexistent.exists() {
        let _ = std::fs::remove_file(&nonexistent);
    }

    let res = UnixStream::connect(&nonexistent).await;
    assert!(res.is_err());
    let err = res.err().unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[tokio::test]
async fn startup_refuses_to_replace_regular_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("not-a-socket");
    std::fs::write(&path, b"keep-me").unwrap();

    let manager = Arc::new(RequestManager::new(
        Arc::new(MockEnrollmentStore::new()),
        Duration::from_secs(1),
        RateLimitConfig::default(),
    ));
    let (_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server = DaemonServer::new(
        ServerConfig::new(path.clone(), PeerPolicy::CurrentUid, Duration::from_secs(1)),
        manager,
        Arc::new(MockBackend::always_deny()),
        shutdown_rx,
    );

    let result = server.run().await;
    assert!(
        result.is_err(),
        "startup must fail closed instead of replacing a regular file: {result:?}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), b"keep-me");
}

#[tokio::test]
async fn shutdown_keeps_a_replaced_path() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("auth.sock");
    let manager = Arc::new(RequestManager::new(
        Arc::new(MockEnrollmentStore::new()),
        Duration::from_secs(1),
        RateLimitConfig::default(),
    ));
    let (handle, join) = DaemonServer::spawn(
        ServerConfig::new(path.clone(), PeerPolicy::CurrentUid, Duration::from_secs(1)),
        manager,
        Arc::new(MockBackend::always_deny()),
    )
    .await
    .unwrap();

    assert!(path.exists(), "server did not bind");
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replacement").unwrap();
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), join).await;
    assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
}

#[tokio::test]
async fn test_bind_collision_refuses_to_overwrite_live_socket() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("live.sock");

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment.clone(),
        Duration::from_secs(5),
        RateLimitConfig::default(),
    ));

    // Start instance 1
    let config1 = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    let (handle1, join1) = DaemonServer::spawn(
        config1,
        request_manager.clone(),
        Arc::new(MockBackend::always_approve()),
    )
    .await
    .expect("instance 1 must bind successfully");

    // Attempt to start instance 2 on the SAME active socket path
    let config2 = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    let spawn2_res = DaemonServer::spawn(
        config2,
        request_manager.clone(),
        Arc::new(MockBackend::always_deny()),
    )
    .await;

    assert!(
        spawn2_res.is_err(),
        "instance 2 must fail to spawn on an active live socket"
    );
    let err = spawn2_res.err().unwrap();
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::AddrInUse,
        "error must be AddrInUse: {}",
        err
    );

    // Verify instance 1 was NOT disrupted by the collision attempt
    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    let req = IpcRequest::new([0xab; 16], "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let parsed = IpcResponse::parse(&resp).unwrap();
    assert_eq!(parsed.status, StatusCode::Approved);

    handle1.shutdown();
    let _ = join1.await;
}

#[tokio::test]
async fn test_stale_socket_rebound_successfully() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("stale.sock");

    // Create a socket, then close it, leaving a stale socket file
    {
        let _listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
        // listener goes out of scope here; file remains on disk
    }
    assert!(socket_path.exists());

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment,
        Duration::from_secs(5),
        RateLimitConfig::default(),
    ));

    // Daemon should recognize it as stale (ECONNREFUSED) and successfully bind
    let config = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    let (handle, join) = DaemonServer::spawn(
        config,
        request_manager,
        Arc::new(MockBackend::always_approve()),
    )
    .await
    .expect("stale socket must be cleaned up and rebound");

    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    let req = IpcRequest::new([0xcd; 16], "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let parsed = IpcResponse::parse(&resp).unwrap();
    assert_eq!(parsed.status, StatusCode::Approved);

    handle.shutdown();
    let _ = join.await;
}

#[tokio::test]
async fn test_shutdown_keeps_replaced_socket() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("auth.sock");

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment,
        Duration::from_secs(5),
        RateLimitConfig::default(),
    ));

    let config = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    let (handle, join) = DaemonServer::spawn(
        config,
        request_manager,
        Arc::new(MockBackend::always_deny()),
    )
    .await
    .unwrap();

    // Remove socket and bind a different socket at the same path
    std::fs::remove_file(&socket_path).unwrap();
    let _new_listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(2), join).await;

    // The replacement socket must NOT have been unlinked because inodes did not match
    assert!(socket_path.exists(), "replacement socket must be preserved");
}

#[tokio::test]
async fn test_malformed_enrollment_file_fails_closed() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("auth.sock");
    let enroll_dir = dir.path().join("enrollment");
    std::fs::create_dir_all(&enroll_dir).unwrap();

    // 1. Empty file
    std::fs::write(enroll_dir.join("empty.pub"), b"").unwrap();
    // 2. Truncated hex
    std::fs::write(enroll_dir.join("truncated.pub"), "021122").unwrap();
    // 3. Non-hex characters
    std::fs::write(
        enroll_dir.join("badhex.pub"),
        format!("02{}zz", "1a".repeat(31)),
    )
    .unwrap();

    let enrollment_store = Arc::new(DirectoryEnrollmentStore::new(&enroll_dir));
    let request_manager = Arc::new(RequestManager::new(
        enrollment_store,
        Duration::from_secs(5),
        RateLimitConfig::default(),
    ));

    let config = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    let (handle, join) = DaemonServer::spawn(
        config,
        request_manager,
        Arc::new(MockBackend::always_approve()),
    )
    .await
    .unwrap();

    for user in ["empty", "truncated", "badhex"] {
        let mut stream = UnixStream::connect(&socket_path).await.unwrap();
        let req = IpcRequest::new([0xee; 16], user, "sudo");
        stream.write_all(&req.encode()).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        let parsed = IpcResponse::parse(&resp).unwrap();
        assert_eq!(
            parsed.status,
            StatusCode::Internal,
            "user '{}' with malformed enrollment must yield INTERNAL",
            user
        );
    }

    handle.shutdown();
    let _ = join.await;
}

#[tokio::test]
async fn test_request_timeout_terminalization() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("auth.sock");

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment,
        Duration::from_millis(50),
        RateLimitConfig {
            max_active_pending: 1, // Only 1 active pending allowed!
            max_requests_per_window: 10,
            window: Duration::from_secs(60),
        },
    ));

    let config = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_millis(50),
    );
    let (handle, join) = DaemonServer::spawn(
        config,
        request_manager.clone(),
        Arc::new(MockBackend::always_timeout()),
    )
    .await
    .unwrap();

    let req_id = [0x51; 16];
    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    let req = IpcRequest::new(req_id, "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let parsed = IpcResponse::parse(&resp).unwrap();
    assert_eq!(parsed.status, StatusCode::Unavailable);

    // Verify request is terminalized to Expired in RequestManager
    assert_eq!(
        request_manager.get_state(&req_id).unwrap(),
        RequestState::Expired
    );

    // Resolving expired request must fail
    assert!(request_manager
        .resolve_and_consume(&req_id, auth_core::Decision::Approve)
        .is_err());

    handle.shutdown();
    let _ = join.await;
}

#[tokio::test]
async fn test_request_unavailable_terminalization() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("auth.sock");

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment,
        Duration::from_secs(5),
        RateLimitConfig::default(),
    ));

    let config = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    let (handle, join) = DaemonServer::spawn(
        config,
        request_manager.clone(),
        Arc::new(MockBackend::always_unavailable()),
    )
    .await
    .unwrap();

    let req_id = [0x52; 16];
    let mut stream = UnixStream::connect(&socket_path).await.unwrap();
    let req = IpcRequest::new(req_id, "alice", "sudo");
    stream.write_all(&req.encode()).await.unwrap();
    stream.shutdown().await.unwrap();

    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.unwrap();
    let parsed = IpcResponse::parse(&resp).unwrap();
    assert_eq!(parsed.status, StatusCode::Unavailable);

    // Verify request was terminalized to Failed
    assert_eq!(
        request_manager.get_state(&req_id).unwrap(),
        RequestState::Failed
    );

    handle.shutdown();
    let _ = join.await;
}

#[tokio::test]
async fn test_connection_concurrency_bounding() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("bound.sock");

    let enrollment = Arc::new(MockEnrollmentStore::new().with_key("alice", vec![1, 2, 3, 4]));
    let request_manager = Arc::new(RequestManager::new(
        enrollment,
        Duration::from_secs(5),
        RateLimitConfig::default(),
    ));

    // Limit concurrency to 2 connections
    let mut config = ServerConfig::new(
        socket_path.clone(),
        PeerPolicy::CurrentUid,
        Duration::from_secs(5),
    );
    config.max_concurrent_connections = 2;

    let (handle, join) = DaemonServer::spawn(
        config,
        request_manager,
        Arc::new(MockBackend::always_approve()),
    )
    .await
    .unwrap();

    // Open connection 1 (holds permit in handle_connection)
    let _stream1 = UnixStream::connect(&socket_path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Open connection 2 (holds permit in handle_connection)
    let _stream2 = UnixStream::connect(&socket_path).await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Connection 3 should exceed permit capacity (2) and be dropped immediately
    let mut stream3 = UnixStream::connect(&socket_path).await.unwrap();
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_millis(200), stream3.read(&mut buf))
        .await
        .expect("read should finish promptly on dropped connection")
        .unwrap_or(0);
    assert_eq!(
        n, 0,
        "excess connection should be dropped immediately (EOF)"
    );

    handle.shutdown();
    let _ = join.await;
}

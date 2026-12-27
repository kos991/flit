//! Binary long-frame UDS main path for `ProjectionEventV2`.
//!
//! This is the Phase 2 transport: instead of the legacy loopback HTTP
//! `POST /projection/v2` JSON round-trip, OxiDNS writes [`super::wire`] frames
//! to a Unix socket.  Every decoded event goes through the *same*
//! [`ProjectionBridge::apply_event`] -> [`super::ProjectionEventEngine`] ->
//! [`super::ArenaL1Sink`] pipeline as HTTP, so the two transports can never
//! split the projection registry.
//!
//! Protocol surface:
//!
//! * frames are decoded one at a time with exact header/payload reads, so a
//!   truncated frame closes the connection instead of desynchronising it;
//! * an empty read at a frame boundary is a clean half-close;
//! * `FRAME_FLAG_ACK` asks for a one-line JSON ack (summary counters);
//! * the default is fire-and-forget so a slow consumer never back-pressures
//!   OxiDNS, and a malformed frame still gets an explicit error line.

// The transport is exported for `main.rs`/M2 wiring; tests exercise it today.
#![allow(dead_code)]

use std::io::ErrorKind;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

use super::ProjectionBridge;
use super::event::EventOutcome;
use super::wire::{FRAME_FLAG_ACK, FRAME_HEADER_LEN, FrameHeader};

/// Bind the projection UDS, replacing a stale socket, then serve forever.
///
/// Parent directories are created when missing.  An existing path is only
/// removed when it is a socket that nobody is listening on; a live listener or
/// a non-socket file is refused so a typo can never unlink user data.
pub async fn serve_uds(
    path: PathBuf,
    bridge: Arc<ProjectionBridge>,
) -> anyhow::Result<()> {
    prepare_socket_path(&path)?;
    let listener = UnixListener::bind(&path)
        .with_context(|| format!("bind projection UDS {}", path.display()))?;
    // Keep the socket owner-writable but group-readable for the flit service.
    let _ = std::fs::set_permissions(
        &path,
        std::os::unix::fs::PermissionsExt::from_mode(0o660),
    );
    let _guard = SocketGuard { path };
    serve_uds_listener(listener, bridge).await
}

/// Serve an already-bound [`UnixListener`]; used by tests and by embedders that
/// want to control socket ownership/lifetime themselves.
pub async fn serve_uds_listener(
    listener: UnixListener,
    bridge: Arc<ProjectionBridge>,
) -> anyhow::Result<()> {
    let mut last_warn: Option<std::time::Instant> = None;
    loop {
        match listener.accept().await {
            Ok((stream, _addr)) => {
                let bridge = Arc::clone(&bridge);
                tokio::spawn(async move {
                    handle_uds_conn(stream, bridge).await;
                });
            }
            Err(err) => match crate::classify_accept_error(&err) {
                crate::AcceptErrorAction::RetryImmediate => continue,
                crate::AcceptErrorAction::Backoff(delay) => {
                    let now = std::time::Instant::now();
                    if last_warn.is_none_or(|t| now.saturating_duration_since(t) >= std::time::Duration::from_secs(5)) {
                        eprintln!(
                            "flit-core projection UDS transient accept err (backoff {}ms): {err}",
                            delay.as_millis()
                        );
                        last_warn = Some(now);
                    }
                    tokio::time::sleep(delay).await;
                }
                crate::AcceptErrorAction::Fatal => {
                    return Err(err).context("accept projection UDS connection");
                }
            },
        }
    }
}

async fn handle_uds_conn(mut stream: UnixStream, bridge: Arc<ProjectionBridge>) {
    loop {
        let mut header_bytes = [0u8; FRAME_HEADER_LEN];
        match read_exact_or_eof(&mut stream, &mut header_bytes).await {
            Ok(0) => break, // clean half-close at a frame boundary
            Ok(got) if got < FRAME_HEADER_LEN => {
                bridge.record_uds_frame(false);
                let _ = write_error(
                    &mut stream,
                    &format!("truncated frame header: {got} of {FRAME_HEADER_LEN} bytes"),
                )
                .await;
                break;
            }
            Ok(_) => {}
            Err(_) => {
                bridge.record_uds_frame(false);
                break;
            }
        }

        let header = match FrameHeader::parse(&header_bytes) {
            Ok(header) => header,
            Err(err) => {
                bridge.record_uds_frame(false);
                let _ = write_error(&mut stream, &err.to_string()).await;
                break;
            }
        };

        let mut payload = vec![0u8; header.payload_len as usize];
        match read_exact_or_eof(&mut stream, &mut payload).await {
            Ok(got) if got < payload.len() => {
                bridge.record_uds_frame(false);
                let _ = write_error(
                    &mut stream,
                    &format!("truncated frame payload: {got} of {} bytes", payload.len()),
                )
                .await;
                break;
            }
            Ok(_) => {}
            Err(_) => {
                bridge.record_uds_frame(false);
                break;
            }
        }

        let events = match header.parse_events(&payload) {
            Ok(events) => events,
            Err(err) => {
                bridge.record_uds_frame(false);
                let _ = write_error(&mut stream, &err.to_string()).await;
                break;
            }
        };
        bridge.record_uds_frame(true);

        let mut applied = 0u64;
        let mut invalidated = 0u64;
        let mut stale = 0u64;
        let mut ignored = 0u64;
        for event in &events {
            let started = Instant::now();
            let outcome = bridge.apply_event(event);
            let elapsed = started.elapsed();
            let is_applied = matches!(&outcome, EventOutcome::Applied(_));
            if is_applied {
                applied += 1;
            } else if matches!(&outcome, EventOutcome::Invalidated(_)) {
                invalidated += 1;
            } else if matches!(&outcome, EventOutcome::Stale { .. }) {
                stale += 1;
            } else {
                ignored += 1;
            }
            bridge.record_uds_apply(elapsed, is_applied);
        }

        if header.wants_ack() {
            let ack = serde_json::json!({
                "ok": true,
                "events": events.len(),
                "applied": applied,
                "invalidated": invalidated,
                "stale": stale,
                "ignored": ignored,
            });
            if write_json_line(&mut stream, &ack).await.is_err() {
                break;
            }
        }
    }
    let _ = stream.shutdown().await;
}

/// Read until `buf` is full or the peer closes; returns the number of bytes read.
async fn read_exact_or_eof(
    stream: &mut UnixStream,
    buf: &mut [u8],
) -> std::io::Result<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let read = stream.read(&mut buf[filled..]).await?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

async fn write_error(stream: &mut UnixStream, message: &str) {
    let response = serde_json::json!({ "ok": false, "error": message });
    let _ = write_json_line(stream, &response).await;
}

async fn write_json_line(
    stream: &mut UnixStream,
    value: &serde_json::Value,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(value).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    encoded.push(b'\n');
    stream.write_all(&encoded).await?;
    stream.flush().await
}

fn prepare_socket_path(path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create projection UDS dir {}", parent.display()))?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                anyhow::bail!(
                    "refusing to replace non-socket projection UDS path {}",
                    path.display()
                );
            }
            match std::os::unix::net::UnixStream::connect(path) {
                Ok(_) => anyhow::bail!(
                    "projection UDS {} is already served by another process",
                    path.display()
                ),
                Err(err)
                    if matches!(
                        err.kind(),
                        ErrorKind::ConnectionRefused
                            | ErrorKind::NotFound
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    std::fs::remove_file(path).with_context(|| {
                        format!("remove stale projection UDS {}", path.display())
                    })?;
                }
                Err(err) => {
                    return Err(err)
                        .with_context(|| format!("probe projection UDS {}", path.display()));
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => {
            return Err(err).with_context(|| format!("stat projection UDS {}", path.display()));
        }
    }
    Ok(())
}

/// Removes the socket path when the serving future is dropped.
struct SocketGuard {
    path: PathBuf,
}

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    use serde_json::Value;
    use tokio::net::{TcpListener, TcpStream};

    use crate::contracts::{DnssecState, ProjectionEventV2, ProjectionOp};
    use crate::projection::test_support::TestBridge;
    use crate::projection::wire::{encode_events, encode_events_frame};

    fn ip(last: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(203, 0, 113, last))
    }

    fn sample_event(
        producer: &str,
        sequence: u64,
        qname: &str,
        ttl: u32,
    ) -> ProjectionEventV2 {
        ProjectionEventV2 {
            version: 2,
            producer_id: producer.to_string(),
            epoch: 1,
            sequence,
            operation: ProjectionOp::Upsert,
            qname: qname.to_string(),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 1,
            rrset: vec![ip(sequence as u8 + 1)],
            rcode: "NOERROR".to_string(),
            remaining_ttl: ttl,
            dnssec_state: DnssecState::Secure,
            upstream_id: Some("dot-cn".to_string()),
        }
    }

    async fn http_request(
        addr: SocketAddr,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: flit-test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        if !body.is_empty() {
            stream.write_all(body).await.unwrap();
        }
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8_lossy(&response).into_owned()
    }

    fn response_json(response: &str) -> Value {
        let (_, body) = response
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("malformed HTTP response: {response}"));
        serde_json::from_str(body).unwrap_or_else(|err| panic!("bad JSON {body}: {err}"))
    }

    async fn wait_for_connect(socket: &Path) -> bool {
        for _ in 0..100 {
            if UnixStream::connect(socket).await.is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// The acceptance property: the same event stream through HTTP `:9526`
    /// `/projection/v2` and through binary UDS frames must leave the engine
    /// state, cursor, records and Arena L1 result byte-for-byte equivalent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn http_and_uds_event_streams_produce_identical_state() {
        let http = TestBridge::new();
        let uds = TestBridge::new();
        let expires = crate::projection::monotonic_now_ns() + 60_000_000_000;
        for bridge in [&http, &uds] {
            assert!(bridge.view.upsert_dns_l1("seed.example", Ipv4Addr::new(203, 0, 113, 90), 60, expires));
            assert!(bridge.view.upsert_dns_l1(
                "invalidated.example",
                Ipv4Addr::new(203, 0, 113, 91),
                60,
                expires
            ));
        }

        let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http_listener.local_addr().unwrap();
        let http_task = tokio::spawn(crate::projection::serve_listener(
            http_listener,
            Arc::clone(&http.bridge),
        ));

        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("projection.sock");
        let uds_listener = UnixListener::bind(&socket).unwrap();
        let uds_task = tokio::spawn(serve_uds_listener(
            uds_listener,
            Arc::clone(&uds.bridge),
        ));
        assert!(wait_for_connect(&socket).await);

        let mut events = vec![
            sample_event("oxidns-main", 0, "kept.example", 60),
            sample_event("oxidns-main", 1, "multi.example", 60),
            sample_event("oxidns-main", 2, "invalidated.example", 0),
            sample_event("oxidns-main", 3, "nx.example", 60),
            sample_event("oxidns-main", 4, "bogus.example", 60),
            sample_event("oxidns-main", 5, "gen.example", 60),
            sample_event("oxidns-main", 6, "flushed.example", 60),
            sample_event("oxidns-main", 7, "after-flush.example", 60),
        ];
        events[1].rrset = vec![ip(20), ip(21)];
        events[3].rcode = "NXDOMAIN".to_string();
        events[3].rrset.clear();
        events[4].dnssec_state = DnssecState::Bogus;
        events[5].policy_generation = 2;
        events[6].operation = ProjectionOp::Flush;
        events[6].qname = String::new();
        events[6].rrset.clear();
        events[6].policy_generation = 2;
        events[7].policy_generation = 2;

        for event in &events {
            let body = serde_json::to_vec(event).unwrap();
            let response =
                http_request(http_addr, "POST", "/projection/v2", &body).await;
            assert!(
                response.starts_with("HTTP/1.1 200 OK"),
                "HTTP projection failed: {response}"
            );
        }

        let mut stream = UnixStream::connect(&socket).await.unwrap();
        let (first, second) = events.split_at(4);
        stream.write_all(&encode_events(first).unwrap()).await.unwrap();
        stream.write_all(&encode_events(second).unwrap()).await.unwrap();
        stream.shutdown().await.unwrap();
        let mut drained = Vec::new();
        stream.read_to_end(&mut drained).await.unwrap();

        let http_engine = http.bridge.event_engine();
        let uds_engine = uds.bridge.event_engine();
        assert_eq!(http_engine.stats(), uds_engine.stats());
        assert_eq!(http_engine.policy_generation(), uds_engine.policy_generation());
        assert_eq!(http_engine.cursor("oxidns-main"), uds_engine.cursor("oxidns-main"));
        assert_eq!(http_engine.domains(), uds_engine.domains());
        assert_eq!(http_engine.domains().len(), 1);
        assert_eq!(http_engine.domains()[0].qname, "after-flush.example");

        let now = crate::projection::monotonic_now_ns();
        for domain in [
            "seed.example",
            "invalidated.example",
            "kept.example",
            "multi.example",
            "gen.example",
            "after-flush.example",
        ] {
            let http_l1 = http.view.live_dns_l1(domain, now);
            let uds_l1 = uds.view.live_dns_l1(domain, now);
            assert_eq!(http_l1.is_some(), uds_l1.is_some(), "L1 presence for {domain}");
            assert_eq!(
                http_l1.map(|entry| entry.ip4_be),
                uds_l1.map(|entry| entry.ip4_be),
                "L1 address for {domain}"
            );
        }
        assert!(http.view.live_dns_l1("seed.example", now).is_none());
        assert!(http.view.live_dns_l1("invalidated.example", now).is_none());
        assert!(http.view.live_dns_l1("after-flush.example", now).is_some());

        let uds_stats = uds.bridge.latency_stats();
        assert_eq!(uds_stats.uds_frames_ok, 2);
        assert_eq!(uds_stats.uds_frames_err, 0);
        assert!(uds_stats.avg_apply_us().is_some());
        assert!(uds_stats.uds_events_applied >= 1);

        http_task.abort();
        uds_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn uds_serves_multiple_concurrent_clients() {
        let test = TestBridge::new();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("projection.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(serve_uds_listener(listener, Arc::clone(&test.bridge)));

        let mut clients = Vec::new();
        for client in 0..4u64 {
            let socket = socket.clone();
            clients.push(tokio::spawn(async move {
                let mut stream = UnixStream::connect(&socket).await.unwrap();
                let events: Vec<_> = (0..8)
                    .map(|sequence| {
                        sample_event(
                            &format!("producer-{client}"),
                            sequence,
                            &format!("c{client}.{sequence}.example"),
                            60,
                        )
                    })
                    .collect();
                let (first, second) = events.split_at(4);
                stream.write_all(&encode_events(first).unwrap()).await.unwrap();
                stream.write_all(&encode_events(second).unwrap()).await.unwrap();
                stream.shutdown().await.unwrap();
                let mut drained = Vec::new();
                stream.read_to_end(&mut drained).await.unwrap();
            }));
        }
        for client in clients {
            client.await.unwrap();
        }

        let engine = test.bridge.event_engine();
        let stats = engine.stats();
        assert_eq!(stats.accepted, 32);
        assert_eq!(stats.applied, 32);
        assert_eq!(engine.domains().len(), 32);
        for client in 0..4 {
            assert_eq!(
                engine.last_sequence(&format!("producer-{client}")),
                Some(7)
            );
        }
        let uds = test.bridge.latency_stats();
        assert_eq!(uds.uds_frames_ok, 8);
        assert_eq!(uds.uds_frames_err, 0);
        assert_eq!(uds.uds_events_applied, 32);
        assert!(uds.avg_apply_us().unwrap() > 0.0);

        task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn uds_ack_and_error_lines_are_reported() {
        let test = TestBridge::new();
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("projection.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let task = tokio::spawn(serve_uds_listener(listener, Arc::clone(&test.bridge)));
        assert!(wait_for_connect(&socket).await);

        let mut stream = UnixStream::connect(&socket).await.unwrap();
        let events = vec![sample_event("ack-producer", 0, "ack.example", 60)];
        stream
            .write_all(&encode_events_frame(&events, FRAME_FLAG_ACK).unwrap())
            .await
            .unwrap();
        let ack = read_json_line(&mut stream).await;
        assert_eq!(ack["ok"], true);
        assert_eq!(ack["events"], 1);
        assert_eq!(ack["applied"], 1);

        // Corrupt frame: explicit error line, then close.
        stream.write_all(&[0u8; FRAME_HEADER_LEN + 4]).await.unwrap();
        let error = read_json_line(&mut stream).await;
        assert_eq!(error["ok"], false);
        assert!(
            error["error"].as_str().unwrap().contains("magic"),
            "unexpected error: {error}"
        );
        assert_eq!(test.bridge.latency_stats().uds_frames_err, 1);

        stream.shutdown().await.ok();
        task.abort();
    }

    async fn read_json_line(stream: &mut UnixStream) -> Value {
        let mut line = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let read = stream.read(&mut byte).await.unwrap();
            if read == 0 || byte[0] == b'\n' {
                break;
            }
            line.push(byte[0]);
        }
        serde_json::from_slice(&line)
            .unwrap_or_else(|err| panic!("bad JSON line {line:?}: {err}"))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_uds_replaces_stale_socket_and_refuses_live_listener() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("projection.sock");
        {
            // Leave a stale socket file behind without a listener.
            let _stale = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        }
        assert!(socket.exists());

        let test = TestBridge::new();
        let path = socket.clone();
        let bridge = Arc::clone(&test.bridge);
        let task = tokio::spawn(async move { serve_uds(path, bridge).await });
        assert!(wait_for_connect(&socket).await);

        // A second binder must not steal or unlink the live socket.
        let err = serve_uds(socket.clone(), Arc::clone(&test.bridge))
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("already served"),
            "unexpected error: {err:#}"
        );

        task.abort();
        let _ = std::fs::remove_file(&socket);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn serve_uds_refuses_non_socket_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-socket");
        std::fs::write(&path, b"do not delete me").unwrap();
        let test = TestBridge::new();
        let err = serve_uds(path.clone(), test.bridge).await.unwrap_err();
        assert!(
            format!("{err:#}").contains("non-socket"),
            "unexpected error: {err:#}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"do not delete me");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_stats_exposes_real_projection_latency() {
        let test = TestBridge::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(crate::projection::serve_listener(
            listener,
            Arc::clone(&test.bridge),
        ));

        // No samples yet: honest null, never 0.0.
        let stats = response_json(&http_request(addr, "GET", "/stats", b"").await);
        assert!(stats["avg_latency_ms"].is_null(), "boot stats: {stats}");
        assert!(stats["uds"]["avg_apply_us"].is_null());

        let event = sample_event("latency-producer", 0, "latency.example", 60);
        let response = http_request(
            addr,
            "POST",
            "/projection/v2",
            &serde_json::to_vec(&event).unwrap(),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");

        let stats = response_json(&http_request(addr, "GET", "/stats", b"").await);
        let avg = stats["avg_latency_ms"]
            .as_f64()
            .unwrap_or_else(|| panic!("avg_latency_ms must be numeric: {stats}"));
        assert!(avg.is_finite() && avg > 0.0, "avg_latency_ms={avg}");

        task.abort();
    }
}

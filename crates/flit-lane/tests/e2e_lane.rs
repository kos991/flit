use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

use flit_lane::{
    FlitLaneNodeConfig, KeygenOptions, LanePoolOptions, NodeLanePool, ServerConfig,
    generate_server_bundle, serve_with_shutdown,
};

async fn spawn_test_server(
    fallback_addr: Option<SocketAddr>,
) -> (
    SocketAddr,
    FlitLaneNodeConfig,
    ServerConfig,
    watch::Sender<bool>,
    tokio::task::JoinHandle<anyhow::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let listen_addr = listener.local_addr().unwrap();
    let bundle = generate_server_bundle(&KeygenOptions {
        host: "127.0.0.1".to_string(),
        port: listen_addr.port(),
        sni: "lane.wwa.im".to_string(),
        node_name: "test_lane".to_string(),
        lanes: 5,
    })
    .expect("generate server bundle");

    let mut srv_cfg = bundle.server_config;
    srv_cfg.listen_addr = listen_addr;
    srv_cfg.fallback_addr = fallback_addr;

    let node_cfg = FlitLaneNodeConfig::parse_share_link(&bundle.share_link)
        .expect("parse generated share link");

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_cfg_clone = srv_cfg.clone();
    let handle = tokio::spawn(async move {
        serve_with_shutdown(listener, srv_cfg_clone, shutdown_rx).await
    });
    (listen_addr, node_cfg, srv_cfg, shutdown_tx, handle)
}

#[tokio::test]
async fn keygen_and_cert_pinning_accepts_pinned_cert_and_rejects_wrong_pin() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    // Echo target
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
        }
    });

    // 1. Valid pin succeeds
    let pool = NodeLanePool::new(node_cfg.clone(), LanePoolOptions::default());
    let rtt = pool.probe_ping(Duration::from_secs(3)).await.expect("valid pin ping");
    assert!(rtt < Duration::from_secs(2));
    let mut stream = pool
        .dial_tcp(target_addr, None, Duration::from_secs(3))
        .await
        .expect("dial tcp with valid pin");
    stream.write_all(b"hello-flit-lane").await.unwrap();
    let mut reply = [0u8; 15];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-flit-lane");

    // 2. Tampered pin MUST fail TLS handshake
    let mut bad_pin_cfg = node_cfg.clone();
    bad_pin_cfg.pin_sha256 = Some([0xAA; 32]);
    let bad_pool = NodeLanePool::new(bad_pin_cfg, LanePoolOptions::default());
    assert!(
        bad_pool.probe_ping(Duration::from_secs(2)).await.is_err(),
        "wrong cert pin must fail TLS verification"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn unauthenticated_http_probe_and_replayed_handshake_transparently_fallback_to_decoy_server() {
    // Decoy HTTP server simulating local Nginx
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = decoy_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut req = vec![0u8; 1024];
                let n = s.read(&mut req).await.unwrap_or(0);
                let body = format!("DECOY_OK_LEN={n}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let (srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(Some(decoy_addr)).await;

    // Build a raw TLS client trusting the pinned server cert to simulate GFW active prober & replay attacker
    let tls_connector = node_cfg.build_tls_connector().unwrap();
    let sni = rustls_pki_types::ServerName::try_from("lane.wwa.im".to_string()).unwrap();

    // 1. Active HTTP GET probe -> receives exact decoy HTTP response
    {
        let tcp = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls = tls_connector.connect(sni.clone(), tcp).await.unwrap();
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(b"http/1.1".as_slice()),
            "server must negotiate http/1.1 ALPN so HTTP/2-capable curl/browsers speak HTTP/1.1 to decoy fallback"
        );
        let probe = b"GET /index.html HTTP/1.1\r\nHost: lane.wwa.im\r\n\r\n";
        tls.write_all(probe).await.unwrap();
        let mut resp = String::new();
        tls.read_to_string(&mut resp).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "unexpected fallback: {resp}");
        assert!(
            resp.contains(&format!("DECOY_OK_LEN={}", probe.len())),
            "decoy did not receive exact initial probe bytes: {resp}"
        );
    }

    // 2. Capture a genuine client auth record, verify first use succeeds, and second replay falls back to decoy!
    let auth_record = flit_lane::wire::build_client_auth_record(&node_cfg.token, 0);
    {
        let tcp1 = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls1 = tls_connector.connect(sni.clone(), tcp1).await.unwrap();
        tls1.write_all(&auth_record.wire).await.unwrap();
        flit_lane::wire::read_and_verify_server_ack(&mut tls1, &node_cfg.token, &auth_record.nonce)
            .await
            .expect("first handshake must succeed");
    }
    {
        let tcp2 = TcpStream::connect(srv_addr).await.unwrap();
        let mut tls2 = tls_connector.connect(sni, tcp2).await.unwrap();
        tls2.write_all(&auth_record.wire).await.unwrap();
        let mut replay_resp = Vec::new();
        tls2.read_to_end(&mut replay_resp).await.unwrap();
        let text = String::from_utf8_lossy(&replay_resp);
        assert!(
            text.starts_with("HTTP/1.1 200 OK") && text.contains("DECOY_OK_LEN="),
            "replayed handshake must be routed to decoy fallback, got: {text}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn half_close_fin_allows_server_to_finish_streaming_large_response() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    // Target server waits for client EOF (half-close) BEFORE streaming 1.5 MiB payload!
    let payload: Arc<Vec<u8>> = Arc::new((0..(1536 * 1024)).map(|i| (i * 37 % 251) as u8).collect());
    let exp_hash = Sha256::digest(payload.as_slice());

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let payload_srv = Arc::clone(&payload);
    tokio::spawn(async move {
        let (mut sock, _) = target_listener.accept().await.unwrap();
        let mut req = Vec::new();
        sock.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"START_VIDEO");
        sock.write_all(&payload_srv).await.unwrap();
        sock.shutdown().await.unwrap();
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let mut stream = pool
        .dial_tcp(target_addr, None, Duration::from_secs(3))
        .await
        .unwrap();
    stream.write_all(b"START_VIDEO").await.unwrap();
    // Half-close write side while keeping read side open!
    stream.shutdown().await.unwrap();

    let mut received = Vec::new();
    stream.read_to_end(&mut received).await.unwrap();
    assert_eq!(received.len(), payload.len());
    assert_eq!(Sha256::digest(&received), exp_hash);

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn per_stream_window_flow_control_prevents_stalled_reader_from_blocking_sibling_stream_on_same_lane() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    // Force single lane (lanes = 1) so Stream A and Stream B MUST share the exact same outer TCP socket!
    node_cfg.lanes = 1;

    // Target server blasts 3 MiB on every accepted connection
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let blob: Arc<Vec<u8>> = Arc::new((0..(3 * 1024 * 1024)).map(|i| (i * 13 % 253) as u8).collect());
    let exp_hash = Sha256::digest(blob.as_slice());
    let blob_srv = Arc::clone(&blob);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            let b = Arc::clone(&blob_srv);
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                let _ = sock.read_exact(&mut hdr).await;
                let _ = sock.write_all(&b).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());

    // Stream A starts download, then NEVER reads!
    let mut stream_a = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    stream_a.write_all(b"SA").await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Stream B opens on the SAME single lane and reads all 3 MiB while Stream A sits completely stalled!
    let mut stream_b = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    stream_b.write_all(b"SB").await.unwrap();
    let mut got_b = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream_b.read_to_end(&mut got_b))
        .await
        .expect("Stream B must not deadlock behind stalled Stream A")
        .unwrap();
    assert_eq!(got_b.len(), blob.len());
    assert_eq!(Sha256::digest(&got_b), exp_hash);

    drop(stream_a);
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn five_lane_scheduler_isolates_express_udp_and_steers_new_tcp_away_from_active_bulk_lane() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    assert_eq!(node_cfg.lanes, 5);

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    let pool = NodeLanePool::new(
        node_cfg,
        LanePoolOptions {
            warm_floor_lanes: 5,
            ..Default::default()
        },
    );
    pool.warm_all(Duration::from_secs(5)).await.expect("warm 5 lanes");
    let st = pool.stats();
    assert_eq!(st.floor, 5);
    assert_eq!(st.live, 5);

    // Open Stream 1 and push > 320 KiB so its lane becomes marked `bulk` (> 256 KiB)
    let mut bulk_stream = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let bulk_lane = bulk_stream.lane_id();
    assert!((1..5).contains(&bulk_lane), "TCP stream must use data lane 1..4, got {bulk_lane}");

    let chunk = vec![0x5Au8; 320 * 1024];
    let mut echo_back = vec![0u8; chunk.len()];
    {
        let (mut rd, mut wr) = tokio::io::split(&mut bulk_stream);
        tokio::try_join!(wr.write_all(&chunk), rd.read_exact(&mut echo_back)).unwrap();
    }

    // Now keep bulk_stream alive and open 6 new interactive TCP streams: NONE should pick bulk_lane, and NONE should pick Express lane 0!
    for _ in 0..6 {
        let s = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
        assert_ne!(s.lane_id(), 0, "TCP must stay off Express Lane 0");
        assert_ne!(
            s.lane_id(),
            bulk_lane,
            "new interactive stream must avoid active bulk lane {bulk_lane}"
        );
    }

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn make_before_break_rotation_drains_inflight_stream_without_loss() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.lanes = 2; // Lane 0 Express + Lane 1 single Data lane

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32768];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    // Configure tiny roll_bytes = 128 KiB so Lane 1 rotates mid-stream!
    let opts = LanePoolOptions {
        roll_bytes_min: 128 * 1024,
        roll_bytes_max: 128 * 1024,
        roll_age_min: Duration::from_secs(600),
        roll_age_max: Duration::from_secs(900),
        ..Default::default()
    };
    let pool = NodeLanePool::new(node_cfg, opts);

    let mut stream_old = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let payload = vec![0x77u8; 200 * 1024];
    let mut got_first = vec![0u8; payload.len()];
    {
        let (mut rd, mut wr) = tokio::io::split(&mut stream_old);
        tokio::try_join!(wr.write_all(&payload), rd.read_exact(&mut got_first)).unwrap();
    }
    assert_eq!(got_first, payload);

    // Wait briefly for background Make-Before-Break replacement dial to swap into Lane 1
    let mut rotated = false;
    for _ in 0..30 {
        if pool.stats().rotations >= 1 {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(rotated, "expected Make-Before-Break rotation to trigger");

    // Open a new stream on the newly rotated Lane 1 while stream_old is STILL alive on the draining connection!
    let mut stream_new = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    assert_ne!(
        stream_old.conn_generation(),
        stream_new.conn_generation(),
        "new stream must land on freshly rotated connection"
    );

    // Both old draining stream and new stream continue transferring losslessly!
    let msg_old = b"still-alive-on-draining-conn";
    stream_old.write_all(msg_old).await.unwrap();
    let mut buf_old = [0u8; 28];
    stream_old.read_exact(&mut buf_old).await.unwrap();
    assert_eq!(&buf_old, msg_old);

    let msg_new = b"hello-from-fresh-rotated-conn";
    stream_new.write_all(msg_new).await.unwrap();
    let mut buf_new = [0u8; 29];
    stream_new.read_exact(&mut buf_new).await.unwrap();
    assert_eq!(&buf_new, msg_new);

    drop(stream_old);
    drop(stream_new);
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn udp_session_relays_bidirectional_datagrams_over_express_lane() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let mut out = b"UDP_ACK:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = udp_echo.send_to(&out, peer).await;
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    pool.warm_all(Duration::from_secs(5)).await.unwrap();

    let udp_sess = pool
        .dial_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_target.port()),
            None,
            Duration::from_secs(3),
        )
        .await
        .expect("dial udp session");
    assert_eq!(udp_sess.lane_id(), 0, "UDP session must bind to Express Lane 0");

    udp_sess.send_packet(b"dns-query-payload").await.unwrap();
    let mut rbuf = [0u8; 512];
    let (n, from) = tokio::time::timeout(Duration::from_secs(3), udp_sess.recv_packet(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n], b"UDP_ACK:dns-query-payload");
    assert_eq!(from.port(), udp_target.port());

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn target_tcp_reset_propagates_rst_to_client_immediately_while_client_upload_idle() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (sock, _) = target_listener.accept().await.unwrap();
        // Force immediate TCP RST on close (SO_LINGER = 0) without reading/writing
        let sr = socket2::SockRef::from(&sock);
        let _ = sr.set_linger(Some(Duration::ZERO));
        drop(sock);
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    // Client opens stream and ONLY waits on read (never sends FIN on upload!)
    let mut stream = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let mut buf = [0u8; 32];
    let res = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("target TCP RST must propagate immediately without waiting for client upload");
    assert!(
        matches!(res, Err(_) | Ok(0)),
        "expected EOF or Reset on target abort, got {res:?}"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[test]
fn cli_keygen_writes_valid_server_config_and_share_link() {
    let dir = tempfile::tempdir().unwrap();
    let exe = env!("CARGO_BIN_EXE_flit-lane-server");
    let out = std::process::Command::new(exe)
        .args([
            "keygen",
            "--host",
            "bwg.wwa.im",
            "--port",
            "8443",
            "--sni",
            "bwg.wwa.im",
            "--name",
            "bwg_lane",
            "--lanes",
            "5",
            "--fallback",
            "127.0.0.1:8080",
            "--out-dir",
        ])
        .arg(dir.path())
        .output()
        .expect("run flit-lane-server keygen");
    assert!(out.status.success(), "stderr={}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let link_line = stdout
        .lines()
        .find_map(|l| l.strip_prefix("SHARE_LINK="))
        .expect("SHARE_LINK= output");
    let parsed_node = FlitLaneNodeConfig::parse_share_link(link_line).expect("parse CLI share link");
    assert_eq!(parsed_node.name, "bwg_lane");
    assert_eq!(parsed_node.host, "bwg.wwa.im");
    assert_eq!(parsed_node.port, 8443);
    assert_eq!(parsed_node.lanes, 5);
    assert!(parsed_node.pin_sha256.is_some());

    let loaded_srv = ServerConfig::load_file(&dir.path().join("server.json")).unwrap();
    assert_eq!(loaded_srv.fallback_addr, Some("127.0.0.1:8080".parse().unwrap()));
    loaded_srv.build_tls_acceptor().expect("build TLS acceptor from disk PEMs");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.path().join("server.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "server.json containing PSK must be 0o600");
    }
}

#[tokio::test]
async fn ephemeral_tcp_probe_keeps_pool_cold_and_hint_replenish_warms_lanes_with_ping_rtt() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = target_listener.accept().await {
            let mut b = [0u8; 64];
            let _ = sock.read(&mut b).await;
            let _ = sock.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    assert_eq!(pool.stats().live, 0);

    let (mut probe_stream, eph_conn) = pool
        .dial_ephemeral_tcp(target_addr, None, Duration::from_secs(3))
        .await
        .expect("ephemeral probe dial");
    probe_stream
        .write_all(b"HEAD /generate_204 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        .await
        .unwrap();
    let mut rbuf = [0u8; 64];
    let n = probe_stream.read(&mut rbuf).await.unwrap();
    assert!(std::str::from_utf8(&rbuf[..n]).unwrap().contains("204"));
    drop(probe_stream);
    eph_conn.mark_closed();

    assert_eq!(
        pool.stats().live,
        0,
        "ephemeral probe must not leave persistent warm carriers on cold backup nodes"
    );

    pool.hint_replenish();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while pool.stats().live < 2 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let st = pool.stats();
    assert_eq!(st.floor, 5);
    assert_eq!(st.live, 2, "default idle floor must stay at 2 low-footprint lanes");
    assert!(st.ewma_rtt_ms.is_some());

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn mark_closed_terminates_writer_task_and_frees_connection_arc() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = target_listener.accept().await;
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let (stream, eph_conn) = pool
        .dial_ephemeral_tcp(target_addr, None, Duration::from_secs(3))
        .await
        .unwrap();
    let weak = Arc::downgrade(&eph_conn);
    drop(stream);
    eph_conn.mark_closed();
    drop(eph_conn);

    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    while weak.upgrade().is_some() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        weak.upgrade().is_none(),
        "LaneConnection Arc leaked after mark_closed() (writer task reference cycle)"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn concurrent_pings_on_same_lane_never_collide_or_close_lane() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let _ = pool.probe_ping(Duration::from_secs(3)).await.unwrap();

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..32 {
        let p = pool.clone();
        set.spawn(async move { p.probe_ping(Duration::from_secs(2)).await });
    }
    while let Some(res) = set.join_next().await {
        let rtt = res.unwrap().expect("concurrent ping must not collide or time out");
        assert!(rtt < Duration::from_secs(2));
    }
    assert!(pool.stats().live >= 1, "lane must stay healthy after 32 concurrent pings");

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn udp_large_packet_queued_bytes_never_underflows() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.lanes = 1;

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let sess = pool
        .dial_udp(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_target.port()),
            None,
            Duration::from_secs(3),
        )
        .await
        .unwrap();

    let large = vec![0xABu8; 2048];
    for _ in 0..64 {
        sess.send_packet(&large).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = target_listener.accept().await {
            let _ = s.write_all(b"OK").await;
        }
    });
    let mut tcp_s = pool.dial_tcp(target_addr, None, Duration::from_secs(2)).await.unwrap();
    let mut b = [0u8; 2];
    tcp_s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"OK");

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn mbb_transient_dial_failure_resets_roll_trigger_and_release_warm_fences_inflight_rotation() {
    let (srv_addr, mut node_cfg, srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.lanes = 1;

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16384];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let opts = LanePoolOptions {
        roll_bytes_min: 4096,
        roll_bytes_max: 4096,
        roll_age_min: Duration::from_secs(600),
        roll_age_max: Duration::from_secs(600),
        ..Default::default()
    };
    let pool = NodeLanePool::new(node_cfg, opts);
    let mut s1 = pool.dial_tcp(echo_addr, None, Duration::from_secs(3)).await.unwrap();

    // Stop server listener and bind a temporary rejector on srv_addr so the first MBB replacement
    // dial fails deterministically in <10ms while the already-established lane connection stays open!
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
    let reject_listener = TcpListener::bind(srv_addr).await.unwrap();
    let reject_task = tokio::spawn(async move {
        if let Ok((sock, _)) = reject_listener.accept().await {
            drop(sock);
        }
    });

    let chunk = vec![0x33u8; 8192];
    s1.write_all(&chunk).await.unwrap();
    let mut echoed = vec![0u8; 8192];
    s1.read_exact(&mut echoed).await.unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(2), reject_task).await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(pool.stats().rotations, 0);

    // Re-bind flit-lane-server on the exact same port; next write on s1 must re-trigger MBB rotation!
    let listener2 = TcpListener::bind(srv_addr).await.unwrap();
    let (shutdown_tx2, shutdown_rx2) = watch::channel(false);
    let srv_task2 = tokio::spawn(async move {
        let _ = serve_with_shutdown(listener2, srv_cfg, shutdown_rx2).await;
    });

    s1.write_all(&chunk).await.unwrap();
    s1.read_exact(&mut echoed).await.unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while pool.stats().rotations == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        pool.stats().rotations >= 1,
        "MBB rotation must recover and succeed after transient dial failure"
    );

    drop(s1);
    pool.release_warm().await;
    assert_eq!(pool.stats().live, 0);

    let _ = shutdown_tx2.send(true);
    let _ = srv_task2.await;
}

#[tokio::test]
async fn window_supports_high_bdp_16mib_inflight_and_still_caps_stalled_stream() {
    assert!(
        flit_lane::wire::INITIAL_STREAM_WINDOW >= 16 * 1024 * 1024,
        "150ms x 500Mbps single-stream BDP requires >= 16MiB stream window, got {}",
        flit_lane::wire::INITIAL_STREAM_WINDOW
    );
    assert!(
        flit_lane::wire::WINDOW_REPLENISH_THRESHOLD >= 4 * 1024 * 1024,
        "expected >= 4MiB replenish threshold, got {}",
        flit_lane::wire::WINDOW_REPLENISH_THRESHOLD
    );

    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.lanes = 1;

    // Target server blasts 20 MiB (> 16 MiB window) on Stream A, and 2 MiB on Stream B
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let blob_2m: Arc<Vec<u8>> =
        Arc::new((0..(2 * 1024 * 1024)).map(|i| (i * 19 % 251) as u8).collect());
    let exp_hash = Sha256::digest(blob_2m.as_slice());
    let blob_srv = Arc::clone(&blob_2m);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            let b2 = Arc::clone(&blob_srv);
            tokio::spawn(async move {
                let mut tag = [0u8; 2];
                if sock.read_exact(&mut tag).await.is_err() {
                    return;
                }
                if &tag == b"SA" {
                    let chunk = vec![0x42u8; 256 * 1024];
                    for _ in 0..80 {
                        // 20 MiB total (> 16 MiB window)
                        if sock.write_all(&chunk).await.is_err() {
                            break;
                        }
                    }
                } else {
                    let _ = sock.write_all(&b2).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let mut stream_a = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    stream_a.write_all(b"SA").await.unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut stream_b = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    stream_b.write_all(b"SB").await.unwrap();
    let mut got_b = Vec::new();
    tokio::time::timeout(Duration::from_secs(8), stream_b.read_to_end(&mut got_b))
        .await
        .expect("Stream B must not stall behind Stream A exceeding 16MiB window")
        .unwrap();
    assert_eq!(got_b.len(), blob_2m.len());
    assert_eq!(Sha256::digest(&got_b), exp_hash);

    drop(stream_a);
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn elastic_overflow_lanes_isolate_new_tcp_when_all_warm_data_lanes_are_occupied_and_reap_when_idle() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    assert_eq!(node_cfg.lanes, 5);

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let pool = NodeLanePool::new(
        node_cfg,
        LanePoolOptions {
            warm_floor_lanes: 5,
            ..Default::default()
        },
    );
    pool.warm_all(Duration::from_secs(5)).await.unwrap();
    assert_eq!(pool.stats().live, 5);

    // Hold 4 active TCP streams open simultaneously across all 4 warm data lanes (1..=4)
    let mut held = Vec::new();
    let mut warm_ids = std::collections::HashSet::new();
    for _ in 0..4 {
        let s = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
        assert!((1..5).contains(&s.lane_id()), "expected warm data lane 1..4, got {}", s.lane_id());
        warm_ids.insert(s.lane_id());
        held.push(s);
    }
    assert_eq!(warm_ids.len(), 4, "4 concurrent streams must spread across all 4 warm data lanes");

    // 5th & 6th concurrent TCP streams must burst onto dedicated elastic overflow lanes (>= 5)
    // rather than sharing an occupied TCP socket and risking TCP-over-TCP HoL stall under packet loss!
    let mut s5 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let mut s6 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    assert!(
        s5.lane_id() >= 5,
        "5th concurrent TCP stream must isolate onto elastic overflow lane >= 5, got {}",
        s5.lane_id()
    );
    assert!(
        s6.lane_id() >= 5 && s6.lane_id() != s5.lane_id(),
        "6th concurrent TCP stream must isolate onto distinct elastic overflow lane, got s5={} s6={}",
        s5.lane_id(),
        s6.lane_id()
    );

    s5.write_all(b"overflow-ping-5").await.unwrap();
    let mut r5 = [0u8; 15];
    s5.read_exact(&mut r5).await.unwrap();
    assert_eq!(&r5, b"overflow-ping-5");

    s6.write_all(b"overflow-ping-6").await.unwrap();
    let mut r6 = [0u8; 15];
    s6.read_exact(&mut r6).await.unwrap();
    assert_eq!(&r6, b"overflow-ping-6");

    assert_eq!(pool.stats().floor, 5);
    assert_eq!(pool.stats().live, 7);

    // Once s5 finishes and becomes idle while warm lanes 1..4 are still held, a subsequent short
    // request reuses the idle overflow lane at 0-RTT instead of dialing a 3rd overflow socket!
    let reused_id = s5.lane_id();
    drop(s5);
    let s7 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    assert_eq!(
        s7.lane_id(),
        reused_id,
        "idle overflow lane must be reused at 0-RTT before dialing more overflow sockets"
    );

    drop(s6);
    drop(s7);
    drop(held);
    pool.release_warm().await;
    assert_eq!(pool.stats().live, 0);

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn concurrent_udp_sessions_spread_across_multiple_lanes_after_express_lane_occupied() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    assert_eq!(node_cfg.lanes, 5);
    // Explicitly test the UDP-over-TCP fallback multi-lane sharding path.
    node_cfg.udp_quic_enabled = false;

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    pool.warm_all(Duration::from_secs(5)).await.unwrap();

    let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_target.port());
    let mut sessions = Vec::new();
    let mut lane_ids = std::collections::HashSet::new();
    for i in 0..4 {
        let sess = pool.dial_udp(dst, None, Duration::from_secs(3)).await.unwrap();
        if i == 0 {
            assert_eq!(sess.lane_id(), 0, "first UDP session must use Express Lane 0");
        }
        lane_ids.insert(sess.lane_id());
        sessions.push(sess);
    }
    assert_eq!(
        lane_ids.len(),
        4,
        "4 concurrent UDP sessions must shard across 4 distinct lanes for 600M burst throughput, got {lane_ids:?}"
    );

    let payload = vec![0x5Cu8; 1200];
    for sess in &sessions {
        sess.send_packet(&payload).await.unwrap();
    }
    let mut rbuf = [0u8; 1500];
    for sess in &sessions {
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rbuf[..n], payload.as_slice());
    }

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}




#[tokio::test]
async fn aborted_midstream_download_retires_dirty_lane_immediately_so_followup_request_gets_clean_generation() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.lanes = 2; // Slot 0 Express + Slot 1 single Data lane

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut cmd = [0u8; 5];
                if sock.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if &cmd == b"FLOOD" {
                    let block = vec![0x7Eu8; 256 * 1024];
                    for _ in 0..64 {
                        if sock.write_all(&block).await.is_err() {
                            break;
                        }
                    }
                } else if &cmd == b"PING!" {
                    let _ = sock.write_all(b"CLEAN_PONG!").await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    pool.warm_all(Duration::from_secs(5)).await.unwrap();

    // 1. Start a bulk download (>= 64 KiB received) and abort mid-stream before server EOF!
    let mut s1 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let dirty_gen = s1.conn_generation();
    assert_eq!(s1.lane_id(), 1);
    s1.write_all(b"FLOOD").await.unwrap();
    let mut head = vec![0u8; 128 * 1024];
    s1.read_exact(&mut head).await.unwrap();
    drop(s1);

    // 2. Immediate follow-up request MUST NOT reuse the dirty clogged TCP connection!
    let mut s2 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    assert_ne!(
        s2.conn_generation(),
        dirty_gen,
        "mid-stream aborted download must retire dirty lane immediately instead of exposing residual server tcp_wmem tail"
    );
    s2.write_all(b"PING!").await.unwrap();
    let mut pong = [0u8; 11];
    s2.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"CLEAN_PONG!");

    drop(s2);
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}


#[tokio::test]
async fn default_flit_share_link_without_lanes_query_uses_8_lanes() {
    let tok = "11".repeat(32);
    let link = format!("flit://{tok}@flit.wwa.im:443#flit_wwa");
    let cfg = FlitLaneNodeConfig::parse_share_link(&link).expect("parse default flit:// link");
    assert_eq!(
        cfg.lanes, 8,
        "default flit:// lanes should be 8 (1 Express + 7 Data lanes)"
    );
    assert_eq!(cfg.sni, "flit.wwa.im");
    assert!(cfg.pin_sha256.is_none());
    assert!(!cfg.skip_cert_verify);
}

#[tokio::test]
async fn idle_udp_and_cold_slot_never_block_foreground_tcp_when_warm_lane_exists() {
    let (srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.lanes = 3; // Slot 0 Express + Slot 1 Data + Slot 2 Data

    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_target = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = target_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut cmd = [0u8; 5];
                if sock.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if &cmd == b"FLOOD" {
                    let block = vec![0x61u8; 256 * 1024];
                    for _ in 0..32 {
                        if sock.write_all(&block).await.is_err() {
                            break;
                        }
                    }
                } else if &cmd == b"FAST!" {
                    let _ = sock.write_all(b"0RTT_OK!").await;
                    let _ = sock.shutdown().await;
                } else if &cmd == b"CTRL!" {
                    let _ = sock.write_all(b"ACK").await;
                    // Keep control socket open (simulating iperf3 control stream)
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(
        node_cfg,
        LanePoolOptions {
            warm_floor_lanes: 3,
            ..Default::default()
        },
    );
    pool.warm_all(Duration::from_secs(5)).await.unwrap();
    let udp_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), udp_target.port());
    let mut _held_udp = Vec::new();
    for _ in 0..3 {
        _held_udp.push(pool.dial_udp(udp_dst, None, Duration::from_secs(3)).await.unwrap());
    }

    // 2. Abort a mid-stream download on one data lane so there is ALSO a cold/retired standing slot!
    let mut dirty = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    dirty.write_all(b"FLOOD").await.unwrap();
    let mut head = vec![0u8; 128 * 1024];
    dirty.read_exact(&mut head).await.unwrap();

    // 3. Replace server accept loop with a stalling blackhole TCP listener BEFORE retiring `dirty`
    //    so any attempt to block foreground TCP on a cold slot/overflow handshake will stall!
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
    let blackhole = TcpListener::bind(srv_addr).await.unwrap();
    let _bh_hold = tokio::spawn(async move {
        let mut parked = Vec::new();
        while let Ok((sock, _)) = blackhole.accept().await {
            parked.push(sock);
        }
    });

    // Now drop `dirty`: its data lane retires immediately, leaving 1 cold data slot + 1 healthy warm data lane
    // (which still holds an idle UDP session!).
    drop(dirty);

    // 4. Case A: Foreground short TCP request MUST reuse the warm data lane in 0-RTT (<200ms),
    //    NOT block waiting on the stalled cold slot / overflow TLS handshake!
    let (mut s_fast, from_pool_a) = tokio::time::timeout(
        Duration::from_millis(250),
        pool.dial_tcp_with_source(target_addr, None, Duration::from_secs(3)),
    )
    .await
    .expect("foreground TCP stalled on cold handshake instead of 0-RTT warm lane reuse!")
    .unwrap();
    assert!(from_pool_a, "expected 0-RTT warm pool hit");
    s_fast.write_all(b"FAST!").await.unwrap();
    let mut out = [0u8; 8];
    s_fast.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"0RTT_OK!");
    drop(s_fast);

    // 5. Case B: Keep a non-bulk control TCP stream (e.g. iperf3 control socket) open on the remaining
    //    warm data lane; a second foreground TCP stream MUST STILL reuse the non-bulk warm lane in 0-RTT
    //    instead of blocking synchronously on `dial_overflow_lane`!
    let mut s_ctrl = tokio::time::timeout(
        Duration::from_millis(250),
        pool.dial_tcp(target_addr, None, Duration::from_secs(3)),
    )
    .await
    .expect("control stream stalled")
    .unwrap();
    s_ctrl.write_all(b"CTRL!").await.unwrap();
    let mut ack = [0u8; 3];
    s_ctrl.read_exact(&mut ack).await.unwrap();
    assert_eq!(&ack, b"ACK");

    let (mut s_fast2, from_pool_b) = tokio::time::timeout(
        Duration::from_millis(250),
        pool.dial_tcp_with_source(target_addr, None, Duration::from_secs(3)),
    )
    .await
    .expect("second stream stalled in dial_overflow_lane instead of 0-RTT mux onto non-bulk warm lane!")
    .unwrap();
    assert!(from_pool_b, "expected 0-RTT warm pool hit on non-bulk warm lane");
    s_fast2.write_all(b"FAST!").await.unwrap();
    s_fast2.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"0RTT_OK!");
}


#[tokio::test]
async fn closed_upload_with_residual_outbound_backlog_is_skipped_for_clean_idle_lane() {
    assert_eq!(flit_lane::sockopt::lane_notsent_lowat_bytes(true), 16 * 1024);
    assert_eq!(flit_lane::sockopt::lane_notsent_lowat_bytes(false), 128 * 1024);

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = lis.local_addr().unwrap();
        let acc = tokio::spawn(async move { lis.accept().await.unwrap().0 });
        let cli = TcpStream::connect(addr).await.unwrap();
        let _srv_hold = acc.await.unwrap();
        flit_lane::sockopt::tune_lane_tcp(&cli, false, false);
        let mut val: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                cli.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&mut val as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(val, 128 * 1024);
        // Verify default Express Lane tuning does NOT stamp public DSCP EF (184) unless opted in
        flit_lane::sockopt::tune_lane_tcp(&cli, true, false);
        let mut tos: libc::c_int = -1;
        let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc_tos = unsafe {
            libc::getsockopt(
                cli.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_TOS,
                (&mut tos as *mut libc::c_int).cast(),
                &mut tlen,
            )
        };
        assert_eq!(rc_tos, 0);
        assert_eq!(tos, 0, "default express lane must not set public DSCP EF");
    }

    // Put a controllable TCP relay in front of flit-lane-server so we can freeze ONLY Data Lane 1's
    // client->server TCP direction after TLS+auth, reproducing a saturated WAN upload queue!
    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    let proxy_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_lis.local_addr().unwrap();
    node_cfg.host = "127.0.0.1".to_string();
    node_cfg.port = proxy_addr.port();
    node_cfg.lanes = 3; // Slot 0 Express + Slot 1 Data + Slot 2 Data

    let freeze_lane_idx = Arc::new(std::sync::atomic::AtomicIsize::new(-1));
    let conn_seq = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let freeze_c = Arc::clone(&freeze_lane_idx);
    let seq_c = Arc::clone(&conn_seq);
    tokio::spawn(async move {
        while let Ok((c, _)) = proxy_lis.accept().await {
            let _ = socket2::SockRef::from(&c).set_recv_buffer_size(16 * 1024);
            let idx = seq_c.fetch_add(1, std::sync::atomic::Ordering::AcqRel) as isize;
            let freeze_flag = Arc::clone(&freeze_c);
            tokio::spawn(async move {
                let Ok(s) = TcpStream::connect(real_srv_addr).await else { return };
                let _ = c.set_nodelay(true);
                let _ = s.set_nodelay(true);
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let c2s = async move {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        if freeze_flag.load(std::sync::atomic::Ordering::Acquire) == idx {
                            tokio::time::sleep(Duration::from_secs(30)).await;
                            break;
                        }
                        match cr.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sw.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                };
                let s2c = async move {
                    let _ = tokio::io::copy(&mut sr, &mut cw).await;
                };
                tokio::join!(c2s, s2c);
            });
        }
    });

    let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_lis.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_lis.accept().await {
            tokio::spawn(async move {
                let mut cmd = [0u8; 4];
                if sock.read_exact(&mut cmd).await.is_ok() && &cmd == b"PING" {
                    let _ = sock.write_all(b"PONG").await;
                    let _ = sock.shutdown().await;
                } else {
                    let mut sink = [0u8; 16384];
                    while let Ok(n) = sock.read(&mut sink).await {
                        if n == 0 {
                            break;
                        }
                    }
                }
            });
        }
    });

    // Warm all standing lanes first so proxy connection indices 0, 1, 2 map deterministically to
    // slots 0, 1, 2 (`warm_all` dials 0..3; freeze whichever proxy connection backs `clogged_lane`).
    let pool = NodeLanePool::new(
        node_cfg,
        LanePoolOptions {
            warm_floor_lanes: 3,
            ..Default::default()
        },
    );
    for _ in 0..2 {
        let mut s = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
        s.write_all(b"PING").await.unwrap();
        let mut r = [0u8; 4];
        s.read_exact(&mut r).await.unwrap();
    }

    let mut s_up = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let clogged_lane = s_up.lane_id();
    // First dial_tcp connected slot 1 (proxy idx 0), second connected slot 2 (proxy idx 1)
    let proxy_idx_to_freeze = if clogged_lane == 1 { 0 } else { 1 };
    freeze_lane_idx.store(proxy_idx_to_freeze, std::sync::atomic::Ordering::Release);
    let big = vec![0x55u8; 32 * 1024];
    for _ in 0..512 {
        let res = tokio::time::timeout(Duration::from_millis(25), s_up.write_all(&big)).await;
        if res.is_err() {
            break;
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(15), s_up.shutdown()).await;
    drop(s_up);

    // Advance RR back to `clogged_lane`: across 4 consecutive short PING requests, EVERY single one
    // must skip `clogged_lane` (whose outbound backlog is still > 16 KiB) and complete on the clean
    // sibling data lane in < 150ms!
    for _ in 0..4 {
        let mut s_fast = tokio::time::timeout(
            Duration::from_millis(150),
            pool.dial_tcp(target_addr, None, Duration::from_secs(2)),
        )
        .await
        .expect("dial_tcp stalled")
        .unwrap();
        assert_ne!(
            s_fast.lane_id(),
            clogged_lane,
            "must skip active_tcp_streams==0 lane that still has residual upload backlog!"
        );
        s_fast.write_all(b"PING").await.unwrap();
        let mut pong = [0u8; 4];
        tokio::time::timeout(Duration::from_millis(150), s_fast.read_exact(&mut pong))
            .await
            .expect("short request stalled behind residual upload bufferbloat!")
            .unwrap();
        assert_eq!(&pong, b"PONG");
    }

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}


#[tokio::test]
async fn post_quantum_x25519_mlkem768_negotiates_by_default_and_classical_decoy_still_works() {
    let (srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(None).await;

    // 1. Default flit-lane TLS connector MUST negotiate X25519MLKEM768 (0x11ec) with flit-lane-server
    let connector = node_cfg.build_tls_connector().unwrap();
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let sni = rustls_pki_types::ServerName::try_from("lane.wwa.im".to_string()).unwrap();
    let mut tls = connector.connect(sni, tcp).await.unwrap();
    let kx = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .expect("TLS 1.3 must report negotiated kx group");
    assert_eq!(
        kx.name(),
        rustls::NamedGroup::X25519MLKEM768,
        "flit-lane must negotiate post-quantum X25519MLKEM768 (0x11ec) by default"
    );
    let _ = tls.shutdown().await;

    // 2. Classical X25519-only prober/browser hitting decoy MUST still handshake and receive 200 OK!
    let mut classical_cfg = node_cfg.clone();
    let classical_conn = flit_lane::pqc::build_classical_only_test_connector(&classical_cfg).unwrap();
    classical_cfg.lanes = 1;
    let tcp2 = TcpStream::connect(srv_addr).await.unwrap();
    let sni2 = rustls_pki_types::ServerName::try_from("lane.wwa.im".to_string()).unwrap();
    let mut tls2 = classical_conn.connect(sni2, tcp2).await.unwrap();
    assert_eq!(
        tls2.get_ref().1.negotiated_key_exchange_group().unwrap().name(),
        rustls::NamedGroup::X25519
    );
    tls2.write_all(b"GET / HTTP/1.1\r\nHost: lane.wwa.im\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    tls2.read_to_end(&mut resp).await.unwrap();
    let text = String::from_utf8_lossy(&resp);
    assert!(text.contains("200 OK"), "expected decoy 200 OK, got {text}");

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn low_entropy_h2_auth_and_early_handshake_shaping_preserve_stream_sha256() {
    let tok = [0x42u8; 32];
    for _ in 0..32 {
        let c_rec = flit_lane::wire::build_client_auth_record(&tok, 1);
        assert!(
            (160..=320).contains(&c_rec.wire.len()) && c_rec.wire.len() % 16 == 0,
            "client auth wire len {} must be 16B-aligned in [160..=320]",
            c_rec.wire.len()
        );
        let s_ack = flit_lane::wire::build_server_ack_record(&tok, &c_rec.nonce);
        assert!(
            (96..=224).contains(&s_ack.len()) && s_ack.len() % 16 == 0,
            "server ack wire len {} must be 16B-aligned in [96..=224]",
            s_ack.len()
        );
    }

    // Verify early-handshake sub-8KiB chunks (KIND_DATA_PAD) + transition to unpadded bulk (>8KiB)
    // preserve exact byte-for-byte SHA-256 in both directions!
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_lis.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo_lis.accept().await {
            let (mut r, mut w) = s.split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let mut stream = pool.dial_tcp(echo_addr, None, Duration::from_secs(3)).await.unwrap();

    // Send 4 small inner-TLS-like handshake records (517B, 74B, 311B, 129B), then 256 KiB bulk
    let mut expected = Vec::new();
    for sz in [517usize, 74, 311, 129, 256 * 1024] {
        let chunk: Vec<u8> = (0..sz).map(|i| ((i * 31 + sz) & 0xff) as u8).collect();
        expected.extend_from_slice(&chunk);
        stream.write_all(&chunk).await.unwrap();
        stream.flush().await.unwrap();
    }
    stream.shutdown().await.unwrap();

    let mut actual = Vec::new();
    stream.read_to_end(&mut actual).await.unwrap();
    assert_eq!(actual.len(), expected.len());
    assert_eq!(Sha256::digest(&actual), Sha256::digest(&expected));

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn bidirectional_first_32kib_priority_lets_interactive_stream_jump_ahead_of_bulk_on_shared_lane() {
    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    // Outer 2 MiB/s WAN rate-limiter proxy so 4 MiB of server bulk data takes ~2,000ms on the wire,
    // forcing frames to queue inside `flit-lane-server`'s outbound channel!
    let wan_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wan_addr = wan_lis.local_addr().unwrap();
    node_cfg.host = "127.0.0.1".to_string();
    node_cfg.port = wan_addr.port();
    node_cfg.lanes = 1; // Single shared lane

    tokio::spawn(async move {
        while let Ok((c, _)) = wan_lis.accept().await {
            let _ = socket2::SockRef::from(&c).set_send_buffer_size(32 * 1024);
            tokio::spawn(async move {
                let Ok(s) = TcpStream::connect(real_srv_addr).await else { return };
                let _ = socket2::SockRef::from(&s).set_recv_buffer_size(32 * 1024);
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let up = async move {
                    let _ = tokio::io::copy(&mut cr, &mut sw).await;
                };
                let down = async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut since_sleep = 0usize;
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 || cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        since_sleep += n;
                        if since_sleep >= 256 * 1024 {
                            since_sleep = 0;
                            tokio::time::sleep(Duration::from_millis(16)).await;
                        }
                    }
                };
                tokio::join!(up, down);
            });
        }
    });

    let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_lis.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_lis.accept().await {
            tokio::spawn(async move {
                let mut cmd = [0u8; 4];
                if sock.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if &cmd == b"BULK" {
                    let block = vec![0xAAu8; 64 * 1024];
                    for _ in 0..240 {
                        if sock.write_all(&block).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                } else if &cmd == b"FAST" {
                    let _ = sock.write_all(b"FIRST_32K_PRIO_OK!").await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let mut s_bulk = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    s_bulk.write_all(b"BULK").await.unwrap();
    let mut first_chunk = vec![0u8; 32 * 1024];
    s_bulk.read_exact(&mut first_chunk).await.unwrap();

    let bulk_rx_bytes = Arc::new(std::sync::atomic::AtomicUsize::new(32 * 1024));
    let bulk_rx_c = Arc::clone(&bulk_rx_bytes);
    let drain_task = tokio::spawn(async move {
        let mut sink = vec![0u8; 32 * 1024];
        while let Ok(n) = s_bulk.read(&mut sink).await {
            if n == 0 {
                break;
            }
            bulk_rx_c.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
    });

    let mut s_fast = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    s_fast.write_all(b"FAST").await.unwrap();
    let mut reply = [0u8; 18];
    tokio::time::timeout(Duration::from_millis(2000), s_fast.read_exact(&mut reply))
        .await
        .expect("interactive first-32KiB response timed out behind 15MiB bulk stream!")
        .unwrap();
    assert_eq!(&reply, b"FIRST_32K_PRIO_OK!");
    let bulk_seen_at_fast = bulk_rx_bytes.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        bulk_seen_at_fast < 10 * 1024 * 1024,
        "s_fast must preempt 15MiB bulk queue via prio_data_tx (arrived after {} bytes, expected < 10MiB)",
        bulk_seen_at_fast
    );

    drop(drain_task);
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}


#[tokio::test]
async fn dual_stack_ipv6_listener_accepts_both_ipv4_and_ipv6_with_pqc_aes128_and_bbr_hot_lane_reuse() {
    assert_eq!(flit_lane::sockopt::lane_notsent_lowat_bytes(false), 128 * 1024);
    assert_eq!(flit_lane::sockopt::server_lane_notsent_lowat_bytes(false), 768 * 1024);

    // 1. Keygen default listen_addr MUST be dual-stack `[::]:port`
    let bundle = generate_server_bundle(&KeygenOptions {
        host: "flit.wwa.im".to_string(),
        port: 443,
        sni: "flit.wwa.im".to_string(),
        node_name: "dual_stack".to_string(),
        lanes: 8,
    })
    .unwrap();
    assert!(
        bundle.server_config.listen_addr.is_ipv6(),
        "default server listen_addr must be dual-stack IPv6 [::]:port, got {}",
        bundle.server_config.listen_addr
    );

    // 2. Bind dual-stack `[::]:0` listener (`IPV6_V6ONLY = 0`) and verify BOTH IPv4 (127.0.0.1)
    //    and IPv6 ([::1]) clients connect with X25519MLKEM768 + TLS13_AES_128_GCM_SHA256!
    let bind_addr: SocketAddr = "[::]:0".parse().unwrap();
    let listener = flit_lane::sockopt::bind_dual_stack_tcp_listener(bind_addr).unwrap();
    let port = listener.local_addr().unwrap().port();
    let mut srv_cfg = bundle.server_config.clone();
    srv_cfg.listen_addr = SocketAddr::from(([0u16; 8], port));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let srv_task = tokio::spawn(async move {
        serve_with_shutdown(listener, srv_cfg, shutdown_rx).await
    });

    let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_lis.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_lis.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Verify cipher suite priority = TLS13_AES_128_GCM_SHA256 over both IPv4 and IPv6
    let mut base_node = FlitLaneNodeConfig::parse_share_link(&bundle.share_link).unwrap();
    base_node.port = port;
    for host in ["127.0.0.1", "::1"] {
        let mut cfg = base_node.clone();
        cfg.host = host.to_string();
        let connector = cfg.build_tls_connector().unwrap();
        let connect_addr = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let tcp = TcpStream::connect(&connect_addr).await.unwrap();
        let sni = rustls_pki_types::ServerName::try_from("flit.wwa.im".to_string()).unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        assert_eq!(
            tls.get_ref().1.negotiated_key_exchange_group().unwrap().name(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert_eq!(
            tls.get_ref().1.negotiated_cipher_suite().unwrap().suite(),
            rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            "must prefer Chrome-order TLS13_AES_128_GCM_SHA256 for 30% faster 1-vCPU AEAD"
        );
        let _ = tls.shutdown().await;
    }

    // 3. Verify BBR-hot idle lane reuse over IPv6 carrier (`[::1]`):
    //    Warm 4 lanes (0 Express + 1, 2, 3 Data). Prime one data lane with 128 KiB so its BBR window
    //    is hot (`total_bytes >= 64 KiB`), let it return to clean idle, and confirm 3 sequential
    //    bursts all reuse that primed lane instead of stepping onto cold `0-byte` lanes!
    let mut v6_cfg = base_node;
    v6_cfg.host = "::1".to_string();
    v6_cfg.lanes = 4;
    let pool = NodeLanePool::new(v6_cfg, LanePoolOptions::default());
    pool.warm_all(Duration::from_secs(5)).await.unwrap();

    let mut s_prime = pool.dial_tcp(echo_addr, None, Duration::from_secs(3)).await.unwrap();
    let primed_lane = s_prime.lane_id();
    let blob = vec![0x77u8; 96 * 1024];
    s_prime.write_all(&blob).await.unwrap();
    let mut back = vec![0u8; 96 * 1024];
    s_prime.read_exact(&mut back).await.unwrap();
    s_prime.shutdown().await.unwrap();
    drop(s_prime);
    tokio::time::sleep(Duration::from_millis(25)).await;

    for _ in 0..3 {
        let mut s_seq = pool.dial_tcp(echo_addr, None, Duration::from_secs(3)).await.unwrap();
        assert_eq!(
            s_seq.lane_id(),
            primed_lane,
            "sequential requests must reuse BBR-primed clean idle lane instead of cold cwnd=10 sibling!"
        );
        s_seq.write_all(b"HI").await.unwrap();
        let mut r = [0u8; 2];
        s_seq.read_exact(&mut r).await.unwrap();
        s_seq.shutdown().await.unwrap();
        drop(s_seq);
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn happy_eyeballs_interleaves_families_and_falls_back_when_primary_stalls() {
    use flit_lane::server::{
        HAPPY_EYEBALLS_DELAY, connect_happy_eyeballs, connect_happy_eyeballs_with,
        interleave_happy_eyeballs,
    };

    let v6_1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
    let v6_2: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
    let v4_1: SocketAddr = "198.51.100.1:443".parse().unwrap();
    let v4_2: SocketAddr = "198.51.100.2:443".parse().unwrap();
    let ordered = interleave_happy_eyeballs(vec![v6_1, v6_2, v4_1, v4_2]);
    assert_eq!(ordered, vec![v6_1, v4_1, v6_2, v4_2]);

    let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = echo_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let _ = sock.write_all(&buf[..n]).await;
                }
            });
        }
    });
    let stalled_v6: SocketAddr = "[2001:db8::dead]:443".parse().unwrap();
    let t0 = std::time::Instant::now();
    let mut stream = connect_happy_eyeballs_with(
        &[stalled_v6, echo_addr],
        HAPPY_EYEBALLS_DELAY,
        Duration::from_secs(5),
        |addr| async move {
            if addr.is_ipv6() {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "v6 blackhole"))
            } else {
                TcpStream::connect(addr).await
            }
        },
    )
    .await
    .expect("Happy Eyeballs should fall back to working IPv4 candidate");
    let elapsed = t0.elapsed();
    assert!(
        elapsed >= Duration::from_millis(150) && elapsed < Duration::from_millis(900),
        "expected ~200ms staggered fallback, got {elapsed:?}"
    );
    stream.write_all(b"HE_OK").await.unwrap();
    let mut buf = [0u8; 5];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"HE_OK");

    let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let mut s2 = connect_happy_eyeballs(&[closed_addr, echo_addr], Duration::from_secs(4))
        .await
        .expect("immediate ECONNREFUSED should fall back to working second candidate");
    s2.write_all(b"FAST").await.unwrap();
    let mut b2 = [0u8; 4];
    s2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"FAST");
}

#[tokio::test]
async fn chrome_tls_client_hello_matches_chrome131_ja4_with_grease_and_pqc() {
    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(None).await;

    let tap_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tap_addr = tap_lis.local_addr().unwrap();
    node_cfg.port = tap_addr.port();

    let (ch_tx, ch_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    let ch_tx = Arc::new(std::sync::Mutex::new(Some(ch_tx)));
    let ch_tx_c = Arc::clone(&ch_tx);
    tokio::spawn(async move {
        if let Ok((mut c, _)) = tap_lis.accept().await {
            let Ok(mut s) = TcpStream::connect(real_srv_addr).await else { return };
            let mut rec_hdr = [0u8; 5];
            if c.read_exact(&mut rec_hdr).await.is_err() {
                return;
            }
            let rlen = u16::from_be_bytes([rec_hdr[3], rec_hdr[4]]) as usize;
            let mut ch = vec![0u8; rlen];
            if c.read_exact(&mut ch).await.is_err() {
                return;
            }
            if let Some(tx) = ch_tx_c.lock().unwrap().take() {
                let _ = tx.send(ch.clone());
            }
            let _ = s.write_all(&rec_hdr).await;
            let _ = s.write_all(&ch).await;
            let _ = tokio::io::copy_bidirectional(&mut c, &mut s).await;
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let rtt = pool.probe_ping(Duration::from_secs(4)).await.expect("chrome_tls handshake + ping");
    assert!(rtt < Duration::from_secs(3));

    let ch = ch_rx.await.expect("captured raw ClientHello");
    assert_eq!(ch[0], 0x01, "ClientHello handshake type");
    let sid_len = ch[38] as usize;
    assert_eq!(sid_len, 32, "Chrome TLS 1.3 legacy session_id must be 32B");
    let mut pos = 39 + sid_len;
    let cs_len = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    let ciphers: Vec<u16> = ch[pos..pos + cs_len]
        .chunks_exact(2)
        .map(|b| u16::from_be_bytes([b[0], b[1]]))
        .collect();
    pos += cs_len;
    let comp_len = ch[pos] as usize;
    pos += 1 + comp_len;
    let ext_total = u16::from_be_bytes([ch[pos], ch[pos + 1]]) as usize;
    pos += 2;
    let mut cur = &ch[pos..pos + ext_total];
    let mut exts = Vec::new();
    let mut groups = Vec::new();
    while cur.len() >= 4 {
        let et = u16::from_be_bytes([cur[0], cur[1]]);
        let el = u16::from_be_bytes([cur[2], cur[3]]) as usize;
        let eb = &cur[4..4 + el];
        cur = &cur[4 + el..];
        exts.push(et);
        if et == 0x000a && eb.len() >= 2 {
            let gl = u16::from_be_bytes([eb[0], eb[1]]) as usize;
            groups = eb[2..2 + gl]
                .chunks_exact(2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
                .collect();
        }
    }

    let is_grease = |v: u16| (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
    let non_grease_cs = ciphers.iter().filter(|&&c| !is_grease(c)).count();
    let non_grease_ext = exts.iter().filter(|&&e| !is_grease(e)).count();
    let grease_cnt = ciphers.iter().filter(|&&c| is_grease(c)).count()
        + exts.iter().filter(|&&e| is_grease(e)).count()
        + groups.iter().filter(|&&g| is_grease(g)).count();

    assert_eq!(non_grease_cs, 15, "Chrome 131+ JA4 requires 15 non-GREASE ciphers, got {non_grease_cs}");
    assert_eq!(non_grease_ext, 16, "Chrome 131+ JA4 requires 16 non-GREASE extensions, got {non_grease_ext}");
    assert!(grease_cnt >= 4, "expected >=4 GREASE markers, got {grease_cnt}");
    assert!(is_grease(exts[0]) && is_grease(*exts.last().unwrap()), "leading/trailing exts must be GREASE");
    assert!(groups.contains(&0x11ec), "supported_groups must advertise X25519MLKEM768 (0x11ec)");
    assert!(exts.contains(&0x44cd) && exts.contains(&0x001b) && exts.contains(&0xfe0d));

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn server_accepts_tls12_fallback_and_fast_tracks_short_http_probe() {
    let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_addr = decoy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = decoy_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut req = [0u8; 512];
                let _ = s.read(&mut req).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });

    let (srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(Some(decoy_addr)).await;

    // Build an explicit TLS 1.2-only client trusting the pinned cert
    #[derive(Debug)]
    struct AcceptAny;
    impl rustls::client::danger::ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &[rustls_pki_types::CertificateDer<'_>],
            _: &rustls_pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            msg: &[u8],
            cert: &rustls_pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                msg,
                cert,
                dss,
                &flit_lane::pqc::server_pqc_ring_provider().signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            msg: &[u8],
            cert: &rustls_pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                msg,
                cert,
                dss,
                &flit_lane::pqc::server_pqc_ring_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            flit_lane::pqc::server_pqc_ring_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let tls12_cfg = rustls::ClientConfig::builder_with_provider(
        flit_lane::pqc::server_pqc_ring_provider(),
    )
    .with_protocol_versions(&[&rustls::version::TLS12])
    .unwrap()
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAny))
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls12_cfg));
    let tcp = TcpStream::connect(srv_addr).await.unwrap();
    let sni = rustls_pki_types::ServerName::try_from(node_cfg.sni.clone()).unwrap();
    let mut tls = connector
        .connect(sni, tcp)
        .await
        .expect("server must accept TLS 1.2 probe and fallback to decoy instead of Alert 70");
    assert_eq!(tls.get_ref().1.protocol_version(), Some(rustls::ProtocolVersion::TLSv1_2));

    let t0 = std::time::Instant::now();
    // 37-byte HTTP GET (<59B AUTH_HEADER_LEN) must NOT wait 80ms!
    tls.write_all(b"GET / HTTP/1.1\r\nHost: lane.wwa.im\r\n\r\n").await.unwrap();
    let mut resp = [0u8; 128];
    let n = tls.read(&mut resp).await.unwrap();
    let elapsed = t0.elapsed();
    let text = String::from_utf8_lossy(&resp[..n]);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "unexpected fallback resp: {text}");
    assert!(
        elapsed < Duration::from_millis(60),
        "short HTTP GET stalled waiting for auth bytes ({elapsed:?})"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn burst_lanes_expand_on_demand_and_never_leak_zero_byte_overflow_lanes() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    assert_eq!(node_cfg.lanes, 5);

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_listener.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 16];
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&b[..n]).await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(
        node_cfg,
        LanePoolOptions {
            burst_lane_idle_ttl: Duration::from_millis(120),
            ..Default::default()
        },
    );
    let warmed = pool.warm_all(Duration::from_secs(5)).await.unwrap();
    assert_eq!(warmed, 2, "idle warm floor must default to 2");
    assert_eq!(pool.stats().live, 2);

    // Concurrent TCP streams expand cleanly into cold standing burst slots (2..5)
    let mut s1 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let mut s2 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let mut s3 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    assert_eq!(s1.lane_id(), 1);
    assert!(s2.lane_id() >= 2 && s3.lane_id() >= 2 && s2.lane_id() != s3.lane_id());
    assert_eq!(pool.stats().live, 4);

    // Once burst streams finish and sit past burst_lane_idle_ttl, reap_closed drops back to 2!
    s1.write_all(b"A").await.unwrap();
    s2.write_all(b"B").await.unwrap();
    s3.write_all(b"C").await.unwrap();
    let mut tmp = [0u8; 1];
    s1.read_exact(&mut tmp).await.unwrap();
    s2.read_exact(&mut tmp).await.unwrap();
    s3.read_exact(&mut tmp).await.unwrap();
    drop(s1);
    drop(s2);
    drop(s3);
    tokio::time::sleep(Duration::from_millis(200)).await;
    pool.reap_closed();
    assert_eq!(pool.stats().live, 2, "idle burst lanes must retire back to floor=2");

    // 4 concurrent streams from idle floor=2 on 5-lane pool (data slots 1..4) must expand
    // concurrently and assign all 4 distinct data lanes (`live == 5`).
    let s1 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let (r2, r3, r4) = tokio::join!(
        pool.dial_tcp(target_addr, None, Duration::from_secs(3)),
        pool.dial_tcp(target_addr, None, Duration::from_secs(3)),
        pool.dial_tcp(target_addr, None, Duration::from_secs(3)),
    );
    let mut streams = [s1, r2.unwrap(), r3.unwrap(), r4.unwrap()];
    let mut lane_ids: Vec<usize> = streams.iter().map(|s| s.lane_id()).collect();
    lane_ids.sort_unstable();
    lane_ids.dedup();
    assert_eq!(
        lane_ids,
        vec![1, 2, 3, 4],
        "4 concurrent dials must acquire distinct data slots 1..4 without aborting"
    );
    assert_eq!(pool.stats().live, 5);
    for s in &mut streams {
        s.write_all(b"Z").await.unwrap();
        let mut t = [0u8; 1];
        s.read_exact(&mut t).await.unwrap();
    }
    drop(streams);

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn fair_bulk_queue_prevents_32kib_starvation_on_shared_lane() {
    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(None).await;
    // Outer ~2 MiB/s WAN rate-limiter proxy so Stream A (4 MiB) takes ~2000ms on the wire,
    // exercising the server's bulk queue under backpressure on a single shared lane.
    let wan_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wan_addr = wan_lis.local_addr().unwrap();
    node_cfg.host = "127.0.0.1".to_string();
    node_cfg.port = wan_addr.port();
    node_cfg.lanes = 1;

    tokio::spawn(async move {
        while let Ok((c, _)) = wan_lis.accept().await {
            let _ = socket2::SockRef::from(&c).set_send_buffer_size(32 * 1024);
            tokio::spawn(async move {
                let Ok(s) = TcpStream::connect(real_srv_addr).await else { return };
                let _ = socket2::SockRef::from(&s).set_recv_buffer_size(32 * 1024);
                let (mut cr, mut cw) = c.into_split();
                let (mut sr, mut sw) = s.into_split();
                let up = async move {
                    let _ = tokio::io::copy(&mut cr, &mut sw).await;
                };
                let down = async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    let mut since_sleep = 0usize;
                    while let Ok(n) = sr.read(&mut buf).await {
                        if n == 0 || cw.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                        since_sleep += n;
                        if since_sleep >= 64 * 1024 {
                            since_sleep = 0;
                            tokio::time::sleep(Duration::from_millis(30)).await;
                        }
                    }
                };
                tokio::join!(up, down);
            });
        }
    });

    let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_lis.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_lis.accept().await {
            tokio::spawn(async move {
                let mut cmd = [0u8; 4];
                if sock.read_exact(&mut cmd).await.is_err() {
                    return;
                }
                if &cmd == b"STRM" {
                    // 16 MiB so Stream A stays actively queued inside FairBulkQueue well past
                    // the OS loopback TCP send buffer during the 100ms warm-up!
                    let block = vec![0xA1u8; 64 * 1024];
                    for _ in 0..256 {
                        if sock.write_all(&block).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                } else if &cmd == b"VID!" {
                    let block = vec![0xB2u8; 64 * 1024];
                    for _ in 0..4 {
                        if sock.write_all(&block).await.is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown().await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let mut s_big = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    s_big.write_all(b"STRM").await.unwrap();
    let mut big_buf = vec![0u8; 64 * 1024];
    s_big.read_exact(&mut big_buf).await.unwrap();

    let big_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let big_done_c = Arc::clone(&big_done);
    let big_rx = Arc::new(std::sync::atomic::AtomicUsize::new(64 * 1024));
    let big_rx_c = Arc::clone(&big_rx);
    let big_task = tokio::spawn(async move {
        let mut total = 64 * 1024usize;
        let mut sink = vec![0u8; 32 * 1024];
        while let Ok(n) = s_big.read(&mut sink).await {
            if n == 0 {
                break;
            }
            assert!(sink[..n].iter().all(|&b| b == 0xA1));
            total += n;
            big_rx_c.store(total, std::sync::atomic::Ordering::Release);
        }
        big_done_c.store(true, std::sync::atomic::Ordering::Release);
        total
    });

    // Wait 100ms so Stream A fills its per-stream bulk quota while still actively draining.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let t_b = std::time::Instant::now();
    let mut s_vid = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    s_vid.write_all(b"VID!").await.unwrap();
    let mut vid_data = Vec::new();
    s_vid.read_to_end(&mut vid_data).await.unwrap();
    let vid_elapsed = t_b.elapsed();
    let big_finished_first = big_done.load(std::sync::atomic::Ordering::Acquire);
    let big_at_vid_done = big_rx.load(std::sync::atomic::Ordering::Acquire);

    assert_eq!(vid_data.len(), 256 * 1024);
    assert!(vid_data.iter().all(|&b| b == 0xB2));
    assert!(
        !big_finished_first && big_at_vid_done < 12 * 1024 * 1024,
        "Stream B (256 KiB) starved past 32 KiB behind Stream A (16 MiB): elapsed={vid_elapsed:?} big_finished_first={big_finished_first} big_at_vid_done={big_at_vid_done}"
    );
    assert_eq!(big_task.await.unwrap(), 16 * 1024 * 1024);

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn aligned_bulk_frame_fits_exact_tls13_records_without_7b_tail() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert_eq!(
        flit_lane::wire::ALIGNED_DATA_CHUNK_LEN + flit_lane::wire::FRAME_HEADER_LEN,
        32 * 1024,
        "aligned bulk frame (header + payload) must equal exact 2x16KiB TLS 1.3 records"
    );

    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(None).await;

    // Transparent TCP observer counting 24-byte TLS 1.3 ApplicationData records (7B plaintext + 1B type + 16B tag)
    let obs_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let obs_addr = obs_lis.local_addr().unwrap();
    let c2s_7b_tails = Arc::new(AtomicUsize::new(0));
    let s2c_7b_tails = Arc::new(AtomicUsize::new(0));
    let c2s_cnt = Arc::clone(&c2s_7b_tails);
    let s2c_cnt = Arc::clone(&s2c_7b_tails);
    tokio::spawn(async move {
        while let Ok((c, _)) = obs_lis.accept().await {
            let c2s_c = Arc::clone(&c2s_cnt);
            let s2c_c = Arc::clone(&s2c_cnt);
            tokio::spawn(async move {
                let Ok(s) = TcpStream::connect(real_srv_addr).await else { return };
                let (cr, cw) = c.into_split();
                let (sr, sw) = s.into_split();
                let relay = |mut r: tokio::net::tcp::OwnedReadHalf,
                             mut w: tokio::net::tcp::OwnedWriteHalf,
                             cnt: Arc<AtomicUsize>| async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 32768];
                    while let Ok(n) = r.read(&mut tmp).await {
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        while buf.len() >= 5 {
                            let rtype = buf[0];
                            let rlen = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                            if buf.len() < 5 + rlen {
                                break;
                            }
                            if rtype == 0x17 && rlen == 7 + 1 + 16 {
                                cnt.fetch_add(1, Ordering::Relaxed);
                            }
                            buf.drain(..5 + rlen);
                        }
                        if w.write_all(&tmp[..n]).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::join!(relay(cr, sw, c2s_c), relay(sr, cw, s2c_c));
            });
        }
    });

    let total_len = 16 * flit_lane::wire::ALIGNED_DATA_CHUNK_LEN;
    let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_lis.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = target_lis.accept().await {
            let mut got = vec![0u8; total_len];
            s.read_exact(&mut got).await.unwrap();
            s.write_all(&got).await.unwrap();
            // Keep target open until client finishes reading so no standalone 7B FIN frame arrives
            let _ = s.read(&mut [0u8; 1]).await;
        }
    });

    node_cfg.host = "127.0.0.1".to_string();
    node_cfg.port = obs_addr.port();
    node_cfg.lanes = 2;
    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let mut stream = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();

    let payload = vec![0x7Cu8; total_len];
    stream.write_all(&payload).await.unwrap();
    let mut back = vec![0u8; total_len];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(back, payload);
    assert_eq!(
        c2s_7b_tails.load(Ordering::Relaxed),
        0,
        "client bulk frames must not emit 7-byte tail TLS records"
    );
    assert_eq!(
        s2c_7b_tails.load(Ordering::Relaxed),
        0,
        "server bulk frames must not emit 7-byte tail TLS records"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn cancelled_upload_under_backpressure_never_leaks_queued_bytes() {
    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(None).await;

    let (gate_tx, gate_rx) = watch::channel(false);
    let proxy_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_lis.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((c, _)) = proxy_lis.accept().await {
            let _ = socket2::SockRef::from(&c).set_recv_buffer_size(8 * 1024);
            let Ok(s) = TcpStream::connect(real_srv_addr).await else { return };
            let (mut cr, mut cw) = c.into_split();
            let (mut sr, mut sw) = s.into_split();
            let mut grx = gate_rx.clone();
            let up = async move {
                let mut total = 0usize;
                let mut buf = [0u8; 4096];
                while let Ok(n) = cr.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    total += n;
                    // Let TLS handshake + auth pass, then pause uplink until gate opens
                    if total > 4096 && !*grx.borrow() {
                        let _ = grx.changed().await;
                    }
                    if sw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            };
            let down = async move {
                let _ = tokio::io::copy(&mut sr, &mut cw).await;
            };
            tokio::join!(up, down);
        }
    });

    let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_lis.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = target_lis.accept().await {
            let mut sink = [0u8; 16384];
            while let Ok(n) = s.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    node_cfg.host = "127.0.0.1".to_string();
    node_cfg.port = proxy_addr.port();
    let conn = flit_lane::LaneConnection::connect(
        &node_cfg,
        1,
        1,
        flit_lane::conn::RollPolicy {
            max_bytes: u64::MAX,
            max_age: Duration::from_secs(600),
            on_threshold: None,
            on_dirty_retire: None,
        },
        Duration::from_secs(3),
    )
    .await
    .unwrap();

    // Write until blocked on bulk_data_tx (cap 8) + paused socket, then cancel & drop stream
    {
        let mut s = conn
            .open_tcp_stream(flit_lane::wire::TargetAddr::Socket(target_addr))
            .await
            .unwrap();
        let chunk = vec![0x55u8; 32 * 1024];
        let _ = tokio::time::timeout(Duration::from_millis(250), async {
            for _ in 0..128 {
                if s.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        })
        .await;
    }

    // Release proxy gate so all actually-enqueued items drain completely
    // (allow up to 5s on Linux CI for TCP zero-window persist timer recovery under parallel test load).
    let _ = gate_tx.send(true);
    for _ in 0..250 {
        if conn.queued_bytes() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(conn.is_healthy(), "lane connection must stay healthy after cancelled upload");
    assert_eq!(
        conn.queued_bytes(),
        0,
        "cancelling blocked upload must never leak conn.queued_bytes"
    );

    conn.mark_closed();
    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn network_change_evicts_warm_lanes_and_allows_immediate_reconnect() {
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_lis.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = target_lis.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 16];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    assert!(pool.warm_all(Duration::from_secs(3)).await.unwrap() >= 2);
    let s1 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    let gen1 = s1.conn_generation();
    drop(s1);

    pool.on_network_change().await;
    assert_eq!(pool.stats().live, 0, "on_network_change must evict all stale lanes immediately");

    let mut s2 = pool.dial_tcp(target_addr, None, Duration::from_secs(3)).await.unwrap();
    assert!(s2.conn_generation() > gen1, "post-network-change dial must use fresh generation");
    s2.write_all(b"NETOK").await.unwrap();
    let mut r = [0u8; 5];
    s2.read_exact(&mut r).await.unwrap();
    assert_eq!(&r, b"NETOK");

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn native_udp_session_send_packet_to_reaches_multiple_targets() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.udp_quic_enabled = false;

    let spawn_echo = || async {
        let u = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = u.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 2048];
            while let Ok((n, peer)) = u.recv_from(&mut b).await {
                let _ = u.send_to(&b[..n], peer).await;
            }
        });
        addr
    };
    let echo1 = spawn_echo().await;
    let echo2 = spawn_echo().await;

    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let sess = pool.dial_udp(echo1, None, Duration::from_secs(3)).await.unwrap();

    sess.send_packet(b"to-one").await.unwrap();
    let mut rbuf = [0u8; 128];
    let (n1, p1) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n1], b"to-one");
    assert_eq!(p1, echo1);

    sess.send_packet_to(flit_lane::wire::TargetAddr::Socket(echo2), b"to-two")
        .await
        .unwrap();
    let (n2, p2) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..n2], b"to-two");
    assert_eq!(p2, echo2);

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn chrome_tls_handles_hello_retry_request_for_p256_server() {
    let cert = rcgen::generate_simple_self_signed(vec!["hrr.wwa.im".to_string()]).unwrap();
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()),
    );
    let pin: [u8; 32] = Sha256::digest(cert_der.as_ref()).into();

    // Server supports ONLY SECP256R1 -> forces RFC 8446 HelloRetryRequest against Chrome ClientHello!
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = vec![rustls::crypto::ring::kx_group::SECP256R1];
    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(srv_cfg));

    let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = lis.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (tcp, _) = lis.accept().await.unwrap();
        let mut tls = acceptor.accept(tcp).await.expect("HRR TLS server accept");
        let mut buf = [0u8; 12];
        tls.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"HRR-EARLY-OK");
        tls.write_all(b"P256-ACK").await.unwrap();
        tls.flush().await.unwrap();
    });

    let node_cfg = FlitLaneNodeConfig {
        id: uuid::Uuid::new_v4(),
        name: "hrr_p256".to_string(),
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        sni: "hrr.wwa.im".to_string(),
        token: [0x11; 32],
        lanes: 2,
        pin_sha256: Some(pin),
        skip_cert_verify: false,
        udp_quic_enabled: false,
        tcp_quic_enabled: false,
        udp_hop_ports: None,
        udp_hop_interval_secs: 60,
        dscp_ef: false,
    };

    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut tls = flit_lane::chrome_tls::connect_chrome_tls_with_early_app_data(
        tcp,
        &node_cfg,
        b"HRR-EARLY-OK",
    )
    .await
    .expect("Chrome TLS 1.3 must survive HelloRetryRequest to SECP256R1");

    let mut reply = [0u8; 8];
    tls.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"P256-ACK");
    srv.await.unwrap();
}

#[tokio::test]
async fn chrome_tls_coalesces_client_finished_and_auth_preserving_modal_record_len() {
    let (real_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) =
        spawn_test_server(None).await;

    let captured_flight2 = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let cap_clone = Arc::clone(&captured_flight2);

    let obs_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let obs_addr = obs_lis.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((c, _)) = obs_lis.accept().await {
            let Ok(s) = TcpStream::connect(real_srv_addr).await else { return };
            let (mut cr, mut cw) = c.into_split();
            let (mut sr, mut sw) = s.into_split();
            let saw_srv_hello = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let saw_c = Arc::clone(&saw_srv_hello);
            let up = async move {
                let mut tmp = [0u8; 8192];
                let mut captured = false;
                while let Ok(n) = cr.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    if !captured && saw_c.load(std::sync::atomic::Ordering::Acquire) {
                        *cap_clone.lock().unwrap() = tmp[..n].to_vec();
                        captured = true;
                    }
                    if sw.write_all(&tmp[..n]).await.is_err() {
                        break;
                    }
                }
            };
            let down = async move {
                let mut tmp = [0u8; 8192];
                while let Ok(n) = sr.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    saw_srv_hello.store(true, std::sync::atomic::Ordering::Release);
                    if cw.write_all(&tmp[..n]).await.is_err() {
                        break;
                    }
                }
            };
            tokio::join!(up, down);
        }
    });

    node_cfg.host = "127.0.0.1".to_string();
    node_cfg.port = obs_addr.port();
    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let _rtt = pool.probe_ping(Duration::from_secs(3)).await.unwrap();

    let flight2 = captured_flight2.lock().unwrap().clone();
    // Parse TLS records in client's single coalesced flight #2:
    // Record 0: ChangeCipherSpec (0x14, len 1)
    // Record 1: Encrypted Client Finished (0x17)
    // Record 2: Encrypted ClientAuth (0x17, plaintext 160..=320 step 16)
    let mut records = Vec::new();
    let mut off = 0usize;
    while off + 5 <= flight2.len() {
        let rtype = flight2[off];
        let rlen = u16::from_be_bytes([flight2[off + 3], flight2[off + 4]]) as usize;
        if off + 5 + rlen > flight2.len() {
            break;
        }
        records.push((rtype, rlen));
        off += 5 + rlen;
    }
    assert!(
        records.len() >= 3,
        "Client Finished + ClientAuth must be coalesced into flight #2, got records={records:?}"
    );
    assert_eq!(records[0], (0x14, 1), "record 0 must be CCS");
    assert_eq!(records[1].0, 0x17, "record 1 must be encrypted Client Finished");
    assert_eq!(records[2].0, 0x17, "record 2 must be encrypted ClientAuth");
    let auth_plain_len = records[2].1 - 17; // minus 1B inner type + 16B AEAD tag
    assert!(
        (160..=320).contains(&auth_plain_len) && auth_plain_len % 16 == 0,
        "ClientAuth modal plaintext len must stay 160..=320 (step 16), got {auth_plain_len}"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[test]
fn flit_lane_node_config_reads_quic_and_hop_params_from_share_link() {
    let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let link = format!(
        "flit://{tok}@flit.wwa.im:443?sni=flit.wwa.im&lanes=6&quic=0&hop=20000-29999&hop_interval=45#n"
    );
    let cfg = FlitLaneNodeConfig::parse_share_link(&link).expect("parse flit link");
    assert_eq!(cfg.lanes, 6);
    assert!(!cfg.udp_quic_enabled, "quic=0 in URI must disable QUIC UDP");
    assert_eq!(cfg.udp_hop_ports, Some((20000, 29999)));
    assert_eq!(cfg.udp_hop_interval_secs, 45);
}

#[tokio::test]
async fn server_cert_hot_reloads_on_file_update_and_keeps_old_cert_on_corrupt_file() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");

    let b1 = generate_server_bundle(&KeygenOptions {
        host: "127.0.0.1".to_string(),
        port: 443,
        sni: "reload.wwa.im".to_string(),
        node_name: "r1".to_string(),
        lanes: 2,
    })
    .unwrap();
    std::fs::write(&cert_path, &b1.server_config.cert_pem).unwrap();
    std::fs::write(&key_path, &b1.server_config.key_pem).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_cfg = ServerConfig {
        listen_addr: addr,
        cert_pem: String::new(),
        key_pem: String::new(),
        cert_file: Some(cert_path.to_string_lossy().into_owned()),
        key_file: Some(key_path.to_string_lossy().into_owned()),
        tokens_hex: vec![b1.token_hex.clone()],
        fallback_addr: None,
        max_skew_secs: 120,
        enable_quic_udp: false,
        quic_udp_addr: None,
        enable_dscp_ef: false,
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = watch::channel(0u64);
    let srv_task = tokio::spawn(async move {
        flit_lane::server::serve_with_shutdown_and_reload(listener, srv_cfg, shutdown_rx, reload_rx)
            .await
    });

    let mut cfg1 = FlitLaneNodeConfig::parse_share_link(&b1.share_link).unwrap();
    cfg1.port = addr.port();
    let pool1 = NodeLanePool::new(cfg1.clone(), LanePoolOptions::default());
    pool1
        .probe_ping(Duration::from_secs(3))
        .await
        .expect("pin1 must connect initially");
    pool1.release_warm().await;

    // Corrupt cert_file -> reload must fail safely and keep serving cert1!
    std::fs::write(&cert_path, "NOT A VALID PEM").unwrap();
    reload_tx.send_modify(|n| *n += 1);
    tokio::time::sleep(Duration::from_millis(80)).await;

    let pool1_after_corrupt = NodeLanePool::new(cfg1.clone(), LanePoolOptions::default());
    pool1_after_corrupt
        .probe_ping(Duration::from_secs(3))
        .await
        .expect("old cert1 must remain active when reload sees corrupt PEM");
    pool1_after_corrupt.release_warm().await;

    // Write valid new cert2 + key2 -> reload switches live server to cert2 with zero downtime!
    let b2 = generate_server_bundle(&KeygenOptions {
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        sni: "reload.wwa.im".to_string(),
        node_name: "r2".to_string(),
        lanes: 2,
    })
    .unwrap();
    std::fs::write(&cert_path, &b2.server_config.cert_pem).unwrap();
    std::fs::write(&key_path, &b2.server_config.key_pem).unwrap();
    reload_tx.send_modify(|n| *n += 1);
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Old pin1 must now fail TLS pinning, while new pin2 succeeds using same token!
    let pool_old = NodeLanePool::new(cfg1.clone(), LanePoolOptions::default());
    assert!(
        pool_old.probe_ping(Duration::from_secs(2)).await.is_err(),
        "stale pin1 must be rejected after hot reload to cert2"
    );
    let mut cfg2 = cfg1;
    cfg2.pin_sha256 = Some(flit_lane::decode_hex_32(&b2.cert_pin_sha256_hex).unwrap());
    let pool2 = NodeLanePool::new(cfg2, LanePoolOptions::default());
    pool2
        .probe_ping(Duration::from_secs(3))
        .await
        .expect("new pin2 must succeed immediately after hot reload");
    pool2.release_warm().await;

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn server_udp_relay_handles_domain_and_mixed_ipv4_ipv6_full_cone_targets() {
    let (_srv_addr, mut node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    node_cfg.udp_quic_enabled = false;

    let u4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let echo4 = u4.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 1024];
        while let Ok((n, peer)) = u4.recv_from(&mut b).await {
            let _ = u4.send_to(&b[..n], peer).await;
        }
    });

    let Ok(u6) = UdpSocket::bind("[::1]:0").await else {
        // Skip only if host loopback has no IPv6
        let _ = shutdown_tx.send(true);
        let _ = srv_task.await;
        return;
    };
    let echo6 = u6.local_addr().unwrap();
    tokio::spawn(async move {
        let mut b = [0u8; 1024];
        while let Ok((n, peer)) = u6.recv_from(&mut b).await {
            let _ = u6.send_to(&b[..n], peer).await;
        }
    });

    // Open session with a Domain initial_target (previously bound IPv4-only 0.0.0.0:0!)
    let pool = NodeLanePool::new(node_cfg, LanePoolOptions::default());
    let sess = pool
        .dial_udp(echo4, Some("localhost"), Duration::from_secs(3))
        .await
        .unwrap();

    // Send to IPv6 target on the domain-opened session -> must succeed and return IPv6 peer!
    sess.send_packet_to(flit_lane::wire::TargetAddr::Socket(echo6), b"dual-v6")
        .await
        .unwrap();
    let mut rbuf = [0u8; 256];
    let (n6, p6) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
        .await
        .expect("dual-stack v6 echo timed out")
        .unwrap();
    assert_eq!(&rbuf[..n6], b"dual-v6");
    assert_eq!(p6, echo6);

    // Send to IPv4 target on the exact same session -> must return canonical IPv4 peer!
    sess.send_packet_to(flit_lane::wire::TargetAddr::Socket(echo4), b"dual-v4")
        .await
        .unwrap();
    let (n4, p4) = tokio::time::timeout(Duration::from_secs(3), sess.recv_packet(&mut rbuf))
        .await
        .expect("dual-stack v4 echo timed out")
        .unwrap();
    assert_eq!(&rbuf[..n4], b"dual-v4");
    assert_eq!(p4, echo4);

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn server_enforces_max_concurrent_streams_and_does_not_deadlock_on_window_exhausted_upload_abort() {
    assert_eq!(flit_lane::server::MAX_CONCURRENT_STREAMS_PER_LANE, 512);
    let (_srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;

    // 1. Window-exhaustion deadlock regression:
    //    Target floods 18 MiB (saturating server's 16 MiB send_window) then closes its socket (RST/FIN)
    //    while client holds read idle and triggers upload write error. Server MUST send RST promptly!
    let flood_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flood_addr = flood_lis.local_addr().unwrap();
    let (abort_target_tx, abort_target_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = flood_lis.accept().await {
            let block = vec![0xCCu8; 64 * 1024];
            let mut written = 0usize;
            while written < 18 * 1024 * 1024 {
                match tokio::time::timeout(Duration::from_millis(80), s.write_all(&block)).await {
                    Ok(Ok(())) => written += block.len(),
                    _ => break,
                }
            }
            let _ = abort_target_rx.await;
            // Drop socket abruptly with SO_LINGER=0 to force upload write error (ECONNRESET)
            let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
            drop(s);
        }
    });

    let pool = NodeLanePool::new(node_cfg.clone(), LanePoolOptions::default());
    let mut stalled = pool.dial_tcp(flood_addr, None, Duration::from_secs(3)).await.unwrap();
    // Wait until server has exhausted the 16 MiB send_window and is blocked inside send_window.acquire()
    tokio::time::sleep(Duration::from_millis(350)).await;
    // Reset target socket, then write bytes from client so server upload task hits write error!
    let _ = abort_target_tx.send(());
    tokio::time::sleep(Duration::from_millis(50)).await;
    for _ in 0..8 {
        let _ = stalled.write_all(&[0x42u8; 16384]).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Drain inbound buffer -> must see ConnectionReset (RST from server) quickly, NOT hang forever!
    let mut drain = vec![0u8; 64 * 1024];
    let got_rst = tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            match stalled.read(&mut drain).await {
                Ok(0) => break true,
                Ok(_) => continue,
                Err(_) => break true,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        got_rst,
        "server TCP relay deadlocked when upload failed while download blocked on exhausted send_window"
    );
    drop(stalled);

    // 2. Max concurrent streams per lane guard (513th stream must get immediate RST)
    let hold_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hold_addr = hold_lis.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = hold_lis.accept().await {
            held.push(s);
        }
    });
    let conn = flit_lane::LaneConnection::connect(
        &node_cfg,
        1,
        1,
        flit_lane::conn::RollPolicy {
            max_bytes: u64::MAX,
            max_age: Duration::from_secs(600),
            on_threshold: None,
            on_dirty_retire: None,
        },
        Duration::from_secs(3),
    )
    .await
    .unwrap();
    let mut opened = Vec::with_capacity(512);
    for _ in 0..512 {
        opened.push(
            conn.open_tcp_stream(flit_lane::wire::TargetAddr::Socket(hold_addr))
                .await
                .unwrap(),
        );
    }
    let mut overflow = conn
        .open_tcp_stream(flit_lane::wire::TargetAddr::Socket(hold_addr))
        .await
        .unwrap();
    let mut b = [0u8; 8];
    let res = tokio::time::timeout(Duration::from_secs(3), overflow.read(&mut b))
        .await
        .expect("513th stream must receive prompt RST");
    assert!(res.is_err(), "513th stream exceeding MAX_CONCURRENT_STREAMS_PER_LANE must be RST");
    drop(opened);
    conn.mark_closed();

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

#[tokio::test]
async fn mbb_drain_preserves_active_long_lived_stream_and_distinguishes_rst_codes() {
    let (srv_addr, node_cfg, _srv_cfg, shutdown_tx, srv_task) = spawn_test_server(None).await;
    let _ = srv_addr;
    let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo_lis.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo_lis.accept().await {
            tokio::spawn(async move {
                let mut tmp = [0u8; 4096];
                while let Ok(n) = s.read(&mut tmp).await {
                    if n == 0 || s.write_all(&tmp[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let opts = LanePoolOptions {
        roll_bytes_min: 1024 * 1024,
        roll_bytes_max: 2 * 1024 * 1024,
        roll_age_min: Duration::from_millis(60),
        roll_age_max: Duration::from_millis(80),
        warm_floor_lanes: 1,
        burst_lane_idle_ttl: Duration::from_secs(30),
        drain_idle_timeout: Duration::from_millis(250),
        drain_max_lifetime: Duration::from_secs(3),
    };
    let pool = NodeLanePool::new(node_cfg.clone(), opts.clone());
    pool.warm_all(Duration::from_secs(3)).await.unwrap();

    // 1. Open a long-lived stream, trigger MBB rotation (age > 80ms), then keep heartbeating every 80ms
    //    for > 500ms (2x drain_idle_timeout). Active traffic must keep the draining lane alive!
    let mut active_stream = pool
        .dial_tcp(echo_addr, None, Duration::from_secs(3))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    // Trigger MBB roll via a byte write on the old lane
    active_stream.write_all(b"roll-go!").await.unwrap();
    let mut buf = [0u8; 8];
    active_stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"roll-go!");

    // Wait for MBB rotation to register
    let roll_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while pool.stats().rotations == 0 && tokio::time::Instant::now() < roll_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(pool.stats().rotations >= 1, "expected MBB rotation to fire");

    // Keep sending heartbeats every 80ms across 480ms (> drain_idle_timeout=250ms)
    for i in 0..6u8 {
        tokio::time::sleep(Duration::from_millis(80)).await;
        let msg = [b'h', b'b', b'-', b'0' + i];
        active_stream
            .write_all(&msg)
            .await
            .expect("active long-lived stream must survive past drain_idle_timeout");
        let mut r = [0u8; 4];
        active_stream
            .read_exact(&mut r)
            .await
            .expect("echo reply on active long-lived stream must survive MBB drain");
        assert_eq!(r, msg);
    }

    // 2. Now let the same drained stream go completely idle past drain_idle_timeout (250ms)
    //    -> must be cleanly evicted with RST_CODE_MBB_DRAIN_TIMEOUT (254), NOT generic 255!
    tokio::time::sleep(Duration::from_millis(550)).await;
    let mut r = [0u8; 4];
    let err = active_stream
        .read(&mut r)
        .await
        .expect_err("truly idle drained stream must be evicted after drain_idle_timeout");
    let expected_mbb = format!("code={}", flit_lane::conn::RST_CODE_MBB_DRAIN_TIMEOUT);
    assert!(
        err.to_string().contains(&expected_mbb),
        "expected MBB drain timeout code ({expected_mbb}), got: {err}"
    );

    // 3. Local network-change eviction must emit RST_CODE_LOCAL_EVICT (251), distinct from 255/254.
    let mut net_stream = pool
        .dial_tcp(echo_addr, None, Duration::from_secs(3))
        .await
        .unwrap();
    net_stream.write_all(b"ping").await.unwrap();
    let mut p = [0u8; 4];
    net_stream.read_exact(&mut p).await.unwrap();
    pool.on_network_change().await;
    let err2 = net_stream
        .read(&mut p)
        .await
        .expect_err("network change must evict active stream");
    let expected_evict = format!("code={}", flit_lane::conn::RST_CODE_LOCAL_EVICT);
    assert!(
        err2.to_string().contains(&expected_evict),
        "expected local eviction code ({expected_evict}), got: {err2}"
    );

    let _ = shutdown_tx.send(true);
    let _ = srv_task.await;
}

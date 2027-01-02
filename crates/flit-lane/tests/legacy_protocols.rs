use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use flit_lane::{LanePoolOptions, LanePoolRegistry};
use honk_config::parser::parse_dae_config as parse_config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

async fn spawn_echo_target() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn pure_rust_reality_vector_and_vless_reality_handshake_roundtrip_and_reject_mask_cert() {
    use base64::Engine as _;
    use flit_lane::legacy::reality::{reality_session_id, spawn_mock_reality_vless_server};

    // 1. Exact Xray-core `reality.go` reference vector check
    let eph_priv = [0x42u8; 32];
    let server_pub: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode("ubLKoDOT4sSoWuztLwduKc9szHmp4lvmKbMk4-1O518")
        .unwrap()
        .try_into()
        .unwrap();
    let mut client_random = [0u8; 32];
    for (i, b) in client_random.iter_mut().enumerate() {
        *b = i as u8;
    }
    let short_id: [u8; 8] = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
    let mut msg = vec![0x01, 0x00, 0x00, 0x4d, 0x03, 0x03];
    msg.extend_from_slice(&client_random);
    msg.push(0x20);
    msg.extend_from_slice(&[0u8; 32]);
    msg.extend(0xa0u8..0xb0);

    let (sid, auth_key) = reality_session_id(
        &eph_priv,
        &server_pub,
        &client_random,
        &short_id,
        1_754_300_000,
        &msg,
    )
    .expect("reality_session_id");
    assert_eq!(
        flit_lane::encode_hex(&auth_key),
        "5becfd7970ef3964e9a57b8b5c5d45b6cb97644e88458e3c8d61f53e3ae4015e"
    );
    assert_eq!(
        flit_lane::encode_hex(&sid),
        "7cfcdadbd3a5640bceef2afc7951caf671f7a737b2ba3f30eadb2d32148c542d"
    );

    // 2. End-to-end pure-Rust VLESS + REALITY via LanePoolRegistry
    let echo_addr = spawn_echo_target().await;
    let uuid_str = "11111111-2222-3333-4444-555555555555";
    let (reality_addr, pbk_b64, _srv) =
        spawn_mock_reality_vless_server(uuid_str, "a1b2c3d4", false).await;

    let dae = format!(
        r#"
        node {{
            bwg_vless: 'vless://{uuid_str}@127.0.0.1:{port}?encryption=none&security=reality&sni=bwg.wwa.im&fp=chrome&pbk={pbk_b64}&sid=a1b2c3d4&type=tcp&mux=xray&concurrency=8#bwg_vless'
        }}
        routing {{ fallback: Proxy }}
        "#,
        port = reality_addr.port()
    );
    let loaded = parse_config(&dae).expect("parse vless reality dae");
    let (reg, warnings) = LanePoolRegistry::from_honk_nodes(&loaded.nodes, LanePoolOptions::default());
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    let node_id = loaded.nodes[0].id;
    assert!(reg.contains(&node_id));

    let mut s = reg
        .dial_tcp(node_id, echo_addr, Some("echo.example.com"), Duration::from_secs(5))
        .await
        .expect("dial VLESS+REALITY");
    let payload = b"pure-rust-vless-reality-payload-test";
    s.write_all(payload).await.unwrap();
    let mut got = vec![0u8; payload.len()];
    s.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, payload);

    // 3. Fail-closed check: if server presents an unauthenticated mask certificate, REALITY MUST reject!
    let (mask_addr, mask_pbk, _mask_srv) =
        spawn_mock_reality_vless_server(uuid_str, "a1b2c3d4", true).await;
    let bad_dae = format!(
        r#"
        node {{
            bad_reality: 'vless://{uuid_str}@127.0.0.1:{port}?encryption=none&security=reality&sni=bwg.wwa.im&pbk={mask_pbk}&sid=a1b2c3d4&type=tcp#bad'
        }}
        routing {{ fallback: Proxy }}
        "#,
        port = mask_addr.port()
    );
    let bad_loaded = parse_config(&bad_dae).unwrap();
    let (bad_reg, _) = LanePoolRegistry::from_honk_nodes(&bad_loaded.nodes, LanePoolOptions::default());
    let err = bad_reg
        .dial_tcp(bad_loaded.nodes[0].id, echo_addr, None, Duration::from_secs(4))
        .await;
    assert!(err.is_err(), "unauthenticated mask certificate must be rejected fail-closed");
}

#[tokio::test]
async fn pure_rust_vmess_aead_over_ws_tls_roundtrips_via_registry() {
    use base64::Engine as _;
    use flit_lane::legacy::vmess::spawn_mock_vmess_ws_tls_server;

    let echo_addr = spawn_echo_target().await;
    let uuid_str = "22222222-3333-4444-5555-666666666666";
    let (srv_addr, _srv) = spawn_mock_vmess_ws_tls_server(uuid_str, "/ws-dmit").await;

    let vmess_json = serde_json::json!({
        "v": "2",
        "ps": "dmit",
        "add": "127.0.0.1",
        "port": srv_addr.port().to_string(),
        "id": uuid_str,
        "aid": "0",
        "scy": "auto",
        "net": "ws",
        "type": "none",
        "host": "dmit.wwa.im",
        "path": "/ws-dmit",
        "tls": "tls",
        "sni": "dmit.wwa.im",
        "allowInsecure": 1
    });
    let vmess_uri = format!(
        "vmess://{}",
        base64::engine::general_purpose::STANDARD.encode(vmess_json.to_string())
    );
    let dae = format!(
        "node {{ dmit: '{vmess_uri}' }}\nrouting {{ fallback: Proxy }}\n"
    );
    let mut loaded = parse_config(&dae).expect("parse vmess ws tls dae");
    // v2rayN base64-JSON vmess:// intentionally keeps strict WebPKI verification by default;
    // opt into self-signed cert acceptance for the local loopback mock TLS server.
    loaded.nodes[0].tls_mut().unwrap().skip_cert_verify = true;
    let (reg, warnings) = LanePoolRegistry::from_honk_nodes(&loaded.nodes, LanePoolOptions::default());
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

    let mut stream = reg
        .dial_tcp(
            loaded.nodes[0].id,
            echo_addr,
            Some("127.0.0.1"),
            Duration::from_secs(5),
        )
        .await
        .expect("dial VMess+WS+TLS");
    let big = vec![0x5Au8; 40 * 1024];
    stream.write_all(&big).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = vec![0u8; big.len()];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(back, big);
}

#[tokio::test]
async fn pure_rust_hysteria2_with_salamander_obfs_relays_tcp_and_udp_via_registry() {
    use flit_lane::legacy::hy2::spawn_mock_hy2_server;

    let echo_tcp = spawn_echo_target().await;
    let udp_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    let u_clone = Arc::clone(&udp_echo);
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = u_clone.recv_from(&mut buf).await {
            let _ = u_clone.send_to(&buf[..n], peer).await;
        }
    });

    let (hy2_addr, _hy2_srv) =
        spawn_mock_hy2_server("hy2-test-pass", Some("salamander-psk-123")).await;

    let dae = format!(
        r#"
        node {{
            hy2_node: 'hy2://hy2-test-pass@127.0.0.1:{port}?sni=hy2.wwa.im&insecure=1&obfs=salamander&obfs-password=salamander-psk-123#hy2_node'
        }}
        routing {{ fallback: Proxy }}
        "#,
        port = hy2_addr.port()
    );
    let loaded = parse_config(&dae).expect("parse hy2 dae");
    let (reg, warnings) = LanePoolRegistry::from_honk_nodes(&loaded.nodes, LanePoolOptions::default());
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");
    let id = loaded.nodes[0].id;

    // 1. Hysteria2 TCP 0x401 stream
    let mut tcp = reg
        .dial_tcp(id, echo_tcp, None, Duration::from_secs(5))
        .await
        .expect("dial Hysteria2 TCP");
    tcp.write_all(b"hy2-quic-tcp-ok").await.unwrap();
    let mut tbuf = [0u8; 15];
    tcp.read_exact(&mut tbuf).await.unwrap();
    assert_eq!(&tbuf, b"hy2-quic-tcp-ok");

    // 2. Hysteria2 QUIC UDP datagram session (including >1200B fragmented datagram!)
    let udp = reg
        .dial_udp(id, udp_echo_addr, None, Duration::from_secs(5))
        .await
        .expect("dial Hysteria2 UDP");
    let big_dgram = vec![0xA7u8; 2600];
    udp.send_packet(&big_dgram).await.unwrap();
    let mut rbuf = vec![0u8; 4096];
    let (n, got_peer) = tokio::time::timeout(Duration::from_secs(4), udp.recv_packet(&mut rbuf))
        .await
        .expect("hy2 udp timeout")
        .expect("hy2 udp recv");
    assert_eq!(got_peer, udp_echo_addr);
    assert_eq!(&rbuf[..n], big_dgram.as_slice());
}

#[tokio::test]
async fn pure_rust_trojan_shadowsocks_and_socks5_work_via_registry() {
    use flit_lane::legacy::trojan_ss::{
        spawn_mock_shadowsocks_server, spawn_mock_socks5_server, spawn_mock_trojan_tls_server,
    };

    let echo_addr = spawn_echo_target().await;
    let (tr_addr, _tr) = spawn_mock_trojan_tls_server("trojan-secret").await;
    let (ss_addr, _ss) = spawn_mock_shadowsocks_server("aes-256-gcm", "ss-pass-2026").await;
    let (s5_addr, _s5) = spawn_mock_socks5_server(Some(("u1", "p1"))).await;

    use base64::Engine as _;
    let ss_userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode("aes-256-gcm:ss-pass-2026");

    let dae = format!(
        r#"
        node {{
            tr_node: 'trojan://trojan-secret@127.0.0.1:{tr_port}?sni=tr.wwa.im&allowInsecure=1#tr'
            ss_node: 'ss://{ss_userinfo}@127.0.0.1:{ss_port}#ss'
            s5_node: 'socks5://u1:p1@127.0.0.1:{s5_port}#s5'
        }}
        routing {{ fallback: Proxy }}
        "#,
        tr_port = tr_addr.port(),
        ss_port = ss_addr.port(),
        s5_port = s5_addr.port(),
    );
    let loaded = parse_config(&dae).expect("parse multi legacy dae");
    let (reg, warnings) = LanePoolRegistry::from_honk_nodes(&loaded.nodes, LanePoolOptions::default());
    assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

    for node in &loaded.nodes {
        let mut s = reg
            .dial_tcp(node.id, echo_addr, None, Duration::from_secs(5))
            .await
            .unwrap_or_else(|e| panic!("dial {} failed: {e:#}", node.name));
        let msg = format!("hello-{}", node.name);
        s.write_all(msg.as_bytes()).await.unwrap();
        let mut out = vec![0u8; msg.len()];
        s.read_exact(&mut out).await.unwrap();
        assert_eq!(out, msg.as_bytes());
    }
}

#[tokio::test]
async fn lenient_tls_stream_turns_unexpected_eof_into_clean_eof() {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct UnexpectedEofReader;

    impl AsyncRead for UnexpectedEofReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed connection without sending TLS close_notify",
            )))
        }
    }

    let mut wrapped = flit_lane::legacy::LenientTlsStream(UnexpectedEofReader);
    let mut buf = [0u8; 64];
    let n = wrapped.read(&mut buf).await.expect("UnexpectedEof must become clean EOF");
    assert_eq!(n, 0);
}

#[tokio::test]
async fn vless_vision_sets_rx_direct_bypass_on_cmd_0x02_and_handles_short_second_frame() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use flit_lane::legacy::vless::VlessClientStream;

    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let bypass = Arc::new(AtomicBool::new(false));
    let uuid = [0x11u8; 16];
    let mut stream = VlessClientStream::new(Box::new(client_io), vec![], uuid, true, Some(Arc::clone(&bypass)));

    // 1. VLESS resp header [0, 0] + first Vision frame with UUID + cmd=0x00 (CONTINUE) + 4B payload
    let mut frame1 = vec![0x00u8, 0x00u8];
    frame1.extend_from_slice(&uuid);
    frame1.extend_from_slice(&[0x00, 0x00, 0x04, 0x00, 0x02]);
    frame1.extend_from_slice(b"AB12");
    frame1.extend_from_slice(&[0x00, 0x00]);
    server_io.write_all(&frame1).await.unwrap();

    let mut out1 = [0u8; 4];
    stream.read_exact(&mut out1).await.unwrap();
    assert_eq!(&out1, b"AB12");
    assert!(!bypass.load(Ordering::Acquire), "CONTINUE must not enable rx_direct");

    // 2. Second Vision frame is ONLY 8 bytes total (<16B!) with cmd=0x02 (DIRECT) + 3B payload
    let frame2 = [0x02u8, 0x00, 0x03, 0x00, 0x00, b'X', b'Y', b'Z'];
    server_io.write_all(&frame2).await.unwrap();
    // Raw direct bytes immediately following cmd=0x02
    server_io.write_all(b"RAW_DIRECT").await.unwrap();
    server_io.shutdown().await.unwrap();

    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.unwrap();
    assert!(bypass.load(Ordering::Acquire), "cmd=0x02 must enable rx_direct bypass flag");
    assert_eq!(rest, b"XYZRAW_DIRECT");
}

#[tokio::test]
async fn vless_response_header_with_addons_strips_addons_cleanly_without_leaking() {
    use flit_lane::legacy::vless::VlessClientStream;

    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let mut stream = VlessClientStream::new(Box::new(client_io), vec![], [0x22u8; 16], false, None);

    // Send VLESS response header with 5-byte addons split across two TCP reads
    server_io.write_all(&[0x00, 0x05, 0xAA, 0xBB]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    server_io
        .write_all(&[0xCC, 0xDD, 0xEE, b'O', b'K', b'!'])
        .await
        .unwrap();
    server_io.shutdown().await.unwrap();

    let mut plain = Vec::new();
    stream.read_to_end(&mut plain).await.unwrap();
    assert_eq!(
        plain, b"OK!",
        "VLESS response header addons must be stripped completely, not leaked into payload"
    );
}

#[tokio::test]
async fn shadowsocks_rejects_ss2022_cipher_explicitly() {
    use base64::Engine as _;
    let echo_addr = spawn_echo_target().await;
    let userinfo = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode("2022-blake3-aes-256-gcm:YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=");
    let dae = format!(
        "node {{ ss22: 'ss://{userinfo}@127.0.0.1:443#ss22' }}\nrouting {{ fallback: Proxy }}\n"
    );
    let loaded = parse_config(&dae).expect("parse ss2022 dae");
    let (reg, _) = LanePoolRegistry::from_honk_nodes(&loaded.nodes, LanePoolOptions::default());
    let err = reg
        .dial_tcp(loaded.nodes[0].id, echo_addr, None, Duration::from_secs(2))
        .await
        .err()
        .expect("2022-blake3-aes-256-gcm must fail explicitly instead of silently using legacy AEAD");
    assert!(
        err.to_string().to_lowercase().contains("unsupported"),
        "expected unsupported cipher error, got: {err:#}"
    );
}

#[tokio::test]
async fn socks5_and_anytls_respect_handshake_timeout() {
    // Silent tarpit server that accepts TCP and never replies
    let tarpit = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tarpit_addr = tarpit.local_addr().unwrap();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = tarpit.accept().await {
            held.push(s);
        }
    });

    let dae = format!(
        r#"
        node {{
            s5_hang: 'socks5://u:p@127.0.0.1:{p}#s5_hang'
            anytls_hang: 'anytls://pw@127.0.0.1:{p}?sni=tarpit.local&insecure=1#anytls_hang'
        }}
        routing {{ fallback: Proxy }}
        "#,
        p = tarpit_addr.port()
    );
    let loaded = parse_config(&dae).expect("parse tarpit dae");
    let (reg, _) = LanePoolRegistry::from_honk_nodes(&loaded.nodes, LanePoolOptions::default());
    let dst: SocketAddr = "1.1.1.1:80".parse().unwrap();

    for node in &loaded.nodes {
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            reg.dial_tcp(node.id, dst, None, Duration::from_millis(200)),
        )
        .await;
        assert!(
            matches!(res, Ok(Err(_))),
            "node '{}' must respect dial timeout instead of hanging in handshake",
            node.name
        );
    }
}

#[test]
fn hy2_udp_reassembler_evicts_stale_fragments_without_dropping_fresh_packets() {
    use bytes::Bytes;
    use flit_lane::legacy::hy2::Hy2FragmentReassembler;
    use std::time::Instant;

    let mut reasm = Hy2FragmentReassembler::default();
    let peer: SocketAddr = "8.8.8.8:53".parse().unwrap();
    let old_ts = Instant::now() - Duration::from_secs(5);
    let now = Instant::now();

    // Insert 260 stale incomplete fragments (older than 2s TTL)
    for pid in 0u16..260 {
        assert!(reasm
            .push_at(1, pid, 0, 2, peer, Bytes::from_static(b"stale"), old_ts)
            .is_none());
    }
    // Insert part 0 of a fresh packet at `now` -> stale entries must be evicted, NOT the fresh entry!
    assert!(reasm
        .push_at(2, 99, 0, 2, peer, Bytes::from_static(b"HELLO-"), now)
        .is_none());
    // Part 1 of fresh packet arrives -> must reassemble cleanly!
    let done = reasm
        .push_at(2, 99, 1, 2, peer, Bytes::from_static(b"WORLD"), now)
        .expect("fresh fragment must survive stale TTL eviction and reassemble");
    assert_eq!(done.as_ref(), b"HELLO-WORLD");
}

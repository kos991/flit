use super::*;
use crate::descriptor::descriptor;
use crate::proxy::vless::cool;
use crate::runtime::OutboundRuntimeRegistry;
use crate::session::{ManagedSession, SessionState};
use honk_config::node::{
    Node, OutboundConfig, Udp443Policy, VlessMultiplex, VmessConfig,
};
use honk_config::types::NodeProtocol;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;

const STATUS_NEW: u8 = 0x01;
const STATUS_KEEP: u8 = 0x02;
const STATUS_END: u8 = 0x03;
const OPTION_DATA: u8 = 0x01;

fn mux_node(addr: SocketAddr) -> Node {
    let mut node = Node {
        name: "vmess-mux-test".into(),
        host: addr.ip().to_string(),
        address: addr.to_string(),
        port: addr.port(),
        outbound: OutboundConfig::Vmess(VmessConfig {
            uuid: Some(UUID.into()),
            multiplex: VlessMultiplex::xray(8, 0, Udp443Policy::Allow),
            ..Default::default()
        }),
        ..Default::default()
    };
    node.id = node.derive_id();
    node
}

fn encode_mux_keep_frame(id: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 4 + 2 + payload.len());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(STATUS_KEEP);
    out.push(OPTION_DATA);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn encode_mux_end_frame(id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(6);
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.push(STATUS_END);
    out.push(0x00);
    out
}

fn seal_vmess_resp_header(req_header: &[u8]) -> Vec<u8> {
    let resp_key: [u8; 16] = Sha256::digest(&req_header[17..33])[..16]
        .try_into()
        .unwrap();
    let resp_iv: [u8; 16] = Sha256::digest(&req_header[1..17])[..16]
        .try_into()
        .unwrap();
    let plain = [req_header[33], 0x00, 0x00, 0x00];
    let mut wire = Vec::new();
    wire.extend_from_slice(&VmessHandler::seal_aad(
        &kdf16(&resp_key, KDF_SALT_RESP_LEN_KEY, &[]),
        &kdf12(&resp_iv, KDF_SALT_RESP_LEN_IV, &[]),
        &(plain.len() as u16).to_be_bytes(),
        &[],
    ));
    wire.extend_from_slice(&VmessHandler::seal_aad(
        &kdf16(&resp_key, KDF_SALT_RESP_KEY, &[]),
        &kdf12(&resp_iv, KDF_SALT_RESP_IV, &[]),
        &plain,
        &[],
    ));
    wire
}

struct MuxFrameBuffer {
    buf: Vec<u8>,
}

impl MuxFrameBuffer {
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    async fn read_frame(
        &mut self,
        wire: &mut (impl AsyncRead + Unpin),
        upload: &mut BodyChunks,
    ) -> (u16, u8, u8, Vec<u8>) {
        loop {
            if let Some(frame) = self.try_parse() {
                return frame;
            }
            let chunk = read_upload_chunk(wire, upload).await;
            self.buf.extend_from_slice(&chunk);
        }
    }

    fn try_parse(&mut self) -> Option<(u16, u8, u8, Vec<u8>)> {
        if self.buf.len() < 2 {
            return None;
        }
        let meta_len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() < 2 + meta_len {
            return None;
        }
        let id = u16::from_be_bytes([self.buf[2], self.buf[3]]);
        let status = self.buf[4];
        let opt = self.buf[5];
        let mut cursor = 2 + meta_len;
        let payload = if opt & OPTION_DATA != 0 {
            if self.buf.len() < cursor + 2 {
                return None;
            }
            let plen = u16::from_be_bytes([self.buf[cursor], self.buf[cursor + 1]]) as usize;
            cursor += 2;
            if self.buf.len() < cursor + plen {
                return None;
            }
            let data = self.buf[cursor..cursor + plen].to_vec();
            cursor += plen;
            data
        } else {
            Vec::new()
        };
        self.buf.drain(..cursor);
        Some((id, status, opt, payload))
    }
}

#[test]
fn cmd_mux_header_plain_omits_target_and_sets_command_0x03() {
    let session = fixed_session();
    let padding = [0xaa, 0xbb, 0xcc];
    let plain = VmessHandler::build_header_plain_cmd(
        &session,
        padding.len() as u8,
        &padding,
        CMD_MUX,
        None,
    )
    .unwrap();
    // 1(ver) + 16(iv) + 16(key) + 1(resp_v) + 1(opt) + 1(p|sec) + 1(resv) + 1(cmd) + 3(pad) + 4(fnv)
    assert_eq!(plain.len(), 38 + 3 + 4);
    assert_eq!(plain[0], VMESS_VERSION);
    assert_eq!(plain[37], CMD_MUX);
    assert_eq!(&plain[38..41], &padding);
    let expected_fnv = fnv1a32(&plain[..41]).to_be_bytes();
    assert_eq!(&plain[41..45], &expected_fnv);
}

#[tokio::test]
async fn nonce_drain_transitions_cool_session_to_draining_before_exhaustion() {
    let (client_io, _server_io) = tokio::io::duplex(1024);
    let session = cool::connect(Box::new(client_io), 8);
    let (drain_tx, drain_rx) = NonceDrain::channel();
    session.drain_on(drain_rx);
    assert_eq!(session.state(), SessionState::Active);

    let mut body = BodyChunks::new_with_drain(&[0x11; 16], &[0x22; 16], Some(drain_tx)).unwrap();
    for _ in 0..NONCE_DRAIN_THRESHOLD {
        body.take_nonce().unwrap();
    }
    tokio::task::yield_now().await;
    assert_eq!(session.state(), SessionState::Active);

    // Reaching NONCE_DRAIN_THRESHOLD fires the drain signal cleanly while >17k chunks remain.
    body.take_nonce().unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while session.state() == SessionState::Active {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_ne!(session.state(), SessionState::Active);
    session.close();
}

#[tokio::test]
async fn vmess_cool_multiplexes_multiple_tcp_streams_over_single_carrier() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = mux_node(addr);

    let desc = descriptor(NodeProtocol::VMess);
    assert!((desc.supports_udp)(&node));
    assert!(!(desc.pool_bare_tcp)(&node));
    assert!(desc.supports_warm(&node, WarmRequirement::Session));
    assert!(desc.supports_warm(&node, WarmRequirement::Udp));

    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let server = tokio::spawn(async move {
        let (mut wire, _) = listener.accept().await.unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);

        let header = read_request_header(&mut wire).await;
        assert_eq!(header[37], CMD_MUX, "server must receive VMess CMD_MUX=0x03");

        let mut upload = upload_chunks(&header);
        let resp_key: [u8; 16] = Sha256::digest(&header[17..33])[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(&header[1..17])[..16].try_into().unwrap();
        let mut download = BodyChunks::new(&resp_key, &resp_iv).unwrap();

        let mut frames = MuxFrameBuffer::new();
        let mut sent_resp_header = false;
        let mut handled_streams = 0usize;

        while handled_streams < 2 {
            let (id, status, _opt, payload) = frames.read_frame(&mut wire, &mut upload).await;
            if status == STATUS_NEW || (status == STATUS_KEEP && !payload.is_empty()) {
                let data = if !payload.is_empty() {
                    payload
                } else {
                    let (_, _, _, data) = frames.read_frame(&mut wire, &mut upload).await;
                    data
                };
                if !sent_resp_header {
                    wire.write_all(&seal_vmess_resp_header(&header)).await.unwrap();
                    sent_resp_header = true;
                }
                let mut reply = b"echo:".to_vec();
                reply.extend_from_slice(&data);
                let mut mux_bytes = encode_mux_keep_frame(id, &reply);
                mux_bytes.extend_from_slice(&encode_mux_end_frame(id));
                let sealed = download.seal_chunk(&mux_bytes).unwrap();
                wire.write_all(&sealed).await.unwrap();
                wire.flush().await.unwrap();
                handled_streams += 1;
            }
        }
    });

    let registry = Arc::new(OutboundRuntimeRegistry::build(&[node.clone()]).unwrap());
    let runtime = registry.get(&node.id).unwrap();
    let handler = VmessHandler::new();

    // Warm the Mux.Cool carrier first, then open two independent TCP streams on it.
    handler
        .warm(Arc::clone(&runtime), Duration::from_secs(2), WarmRequirement::Session)
        .await
        .unwrap();

    let target: SocketAddr = "93.184.216.34:80".parse().unwrap();
    for msg in [b"stream-one".as_slice(), b"stream-two".as_slice()] {
        let mut stream = handler
            .dial_runtime(
                Arc::clone(&runtime),
                target,
                Some("example.com"),
                Duration::from_secs(2),
            )
            .await
            .unwrap();
        stream.stream.write_all(msg).await.unwrap();
        stream.stream.flush().await.unwrap();
        let mut reply = vec![0u8; 5 + msg.len()];
        stream.stream.read_exact(&mut reply).await.unwrap();
        let mut expected = b"echo:".to_vec();
        expected.extend_from_slice(msg);
        assert_eq!(reply, expected);
    }

    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        1,
        "both VMess TCP streams must reuse one single Mux.Cool carrier"
    );
    registry.shutdown().await;
}

#[test]
fn loss_tolerant_profile_respects_vmess_multiplex_config() {
    use crate::util::ProxyTcpProfile;
    use honk_config::node::{StreamTransportOptions, VlessUdpMux, VmessUdpPath};

    let dmit_like = VmessConfig {
        multiplex: VlessMultiplex::xray(8, 0, Udp443Policy::Allow),
        ..Default::default()
    };
    let bwg_like = VmessConfig::default();
    let bwg_ws_like = VmessConfig {
        transport: StreamTransportOptions {
            transport: "ws".into(),
            ..Default::default()
        },
        multiplex: VlessMultiplex::Off,
        ..Default::default()
    };
    let reject_443 = VmessConfig {
        multiplex: VlessMultiplex::Xray {
            tcp: std::num::NonZeroU16::new(8),
            udp: VlessUdpMux::SharedTcp,
            udp443: Udp443Policy::Reject,
        },
        ..Default::default()
    };
    let xhttp_like = VmessConfig {
        transport: StreamTransportOptions {
            transport: "xhttp".into(),
            ..Default::default()
        },
        ..Default::default()
    };

    assert_eq!(ProxyTcpProfile::Configured.vmess_tcp_mux_concurrency(&dmit_like), Some(8));
    assert_eq!(ProxyTcpProfile::Configured.vmess_tcp_mux_concurrency(&bwg_like), None);
    assert_eq!(ProxyTcpProfile::Configured.vmess_udp_path(&bwg_like, 443), None);
    assert_eq!(ProxyTcpProfile::Configured.vmess_udp_mux_concurrency(4), 4);
    assert_eq!(ProxyTcpProfile::Configured.vmess_cool_max_session_age(), Duration::from_secs(1800));
    assert_eq!(ProxyTcpProfile::Configured.vmess_cool_idle_timeout(), Duration::from_secs(180));

    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&dmit_like), Some(1));
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&bwg_like), None);
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&bwg_ws_like), None);
    assert_eq!(
        ProxyTcpProfile::LossTolerant.vmess_udp_path(&dmit_like, 443),
        Some(VmessUdpPath::CoolShared)
    );
    assert_eq!(
        ProxyTcpProfile::LossTolerant.vmess_udp_path(&bwg_like, 443),
        None
    );
    assert_eq!(
        ProxyTcpProfile::LossTolerant.vmess_udp_path(&bwg_ws_like, 443),
        None
    );
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_udp_path(&reject_443, 443), None);
    assert_eq!(
        ProxyTcpProfile::LossTolerant.vmess_udp_path(&reject_443, 80),
        Some(VmessUdpPath::CoolShared)
    );
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_tcp_mux_concurrency(&xhttp_like), None);
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_udp_path(&xhttp_like, 443), None);
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_udp_mux_concurrency(4), 1);
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_cool_max_session_age(), Duration::from_secs(240));
    assert_eq!(ProxyTcpProfile::LossTolerant.vmess_cool_idle_timeout(), Duration::from_secs(40));
}

#[tokio::test]
async fn dead_idle_vmess_cool_carrier_recovers_transparently() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut node = mux_node(addr);
    if let OutboundConfig::Vmess(vmess) = &mut node.outbound {
        vmess.multiplex = VlessMultiplex::xray(1, 0, Udp443Policy::Allow);
    }
    node.id = node.derive_id();

    let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_srv = Arc::clone(&accepted);
    let server = tokio::spawn(async move {
        // Connection 1: hold briefly until deposited warm, then drop to simulate server idle close.
        let (wire1, _) = listener.accept().await.unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);
        let _ = drop_rx.await;
        drop(wire1);

        // Connection 2: full replacement carrier that echoes one logical stream.
        let (mut wire2, _) = listener.accept().await.unwrap();
        accepted_srv.fetch_add(1, Ordering::SeqCst);
        let header = read_request_header(&mut wire2).await;
        assert_eq!(header[37], CMD_MUX);
        let mut upload = upload_chunks(&header);
        let resp_key: [u8; 16] = Sha256::digest(&header[17..33])[..16].try_into().unwrap();
        let resp_iv: [u8; 16] = Sha256::digest(&header[1..17])[..16].try_into().unwrap();
        let mut download = BodyChunks::new(&resp_key, &resp_iv).unwrap();
        let mut frames = MuxFrameBuffer::new();
        let (id, status, _opt, payload) = frames.read_frame(&mut wire2, &mut upload).await;
        let data = if status == STATUS_NEW && !payload.is_empty() {
            payload
        } else {
            frames.read_frame(&mut wire2, &mut upload).await.3
        };
        wire2.write_all(&seal_vmess_resp_header(&header)).await.unwrap();
        let mut reply = b"echo:".to_vec();
        reply.extend_from_slice(&data);
        let mut mux_bytes = encode_mux_keep_frame(id, &reply);
        mux_bytes.extend_from_slice(&encode_mux_end_frame(id));
        wire2.write_all(&download.seal_chunk(&mux_bytes).unwrap()).await.unwrap();
        wire2.flush().await.unwrap();
    });

    let registry = Arc::new(OutboundRuntimeRegistry::build(&[node.clone()]).unwrap());
    let runtime = registry.get(&node.id).unwrap();
    let pool = runtime.vmess_shared_cool_pool().unwrap();
    let stale = VmessHandler::dial_cool_session(Arc::clone(&runtime), 1, Duration::from_secs(2))
        .await
        .unwrap();
    assert!(pool.deposit_warm(stale));
    let _ = drop_tx.send(());
    // Let the background reader/writer tasks observe the idle EOF or catch it mid-open.
    tokio::time::sleep(Duration::from_millis(20)).await;

    let mut stream = VmessHandler::new()
        .dial_runtime(
            Arc::clone(&runtime),
            "93.184.216.34:80".parse().unwrap(),
            Some("example.com"),
            Duration::from_secs(2),
        )
        .await
        .unwrap();
    stream.stream.write_all(b"recover-ok").await.unwrap();
    stream.stream.flush().await.unwrap();
    let mut reply = vec![0u8; b"echo:recover-ok".len()];
    tokio::time::timeout(Duration::from_secs(3), stream.stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"echo:recover-ok");

    tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.load(Ordering::SeqCst), 2);
    registry.shutdown().await;
}

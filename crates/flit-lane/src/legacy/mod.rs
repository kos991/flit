//! Pure-Rust native legacy protocol compatibility layer (`VLESS + REALITY/TLS/WS/TCP`,
//! `VMess AEAD + WS/TLS/TCP`, `Hysteria2` over QUIC + Salamander, `Trojan`, `Shadowsocks AEAD`,
//! `Socks5`, and `AnyTLS`), completely eliminating `honk-outbound`, `boring-sys`, and `Mux.Cool`.

pub mod hy2;
pub mod reality;
pub mod trojan_ss;
pub mod vless;
pub mod vmess;
pub mod ws;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use honk_config::node::{Node, TlsOptions};
use honk_config::types::NodeProtocol;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::lookup_host;
use tokio_rustls::TlsConnector;

use crate::config::decode_hex_32;
use crate::pqc::pqc_ring_provider;
use crate::server::{connect_happy_eyeballs, interleave_happy_eyeballs};
use crate::wire::TargetAddr;

pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

pub trait LegacyUdpBackend: Send + Sync {
    fn send_packet<'a>(
        &'a self,
        payload: &'a [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send + 'a>>;

    fn recv_packet<'a>(
        &'a self,
        buf: &'a mut [u8],
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<(usize, SocketAddr)>> + Send + 'a>>;
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug)]
struct LegacyCertVerifier {
    pin_sha256: Option<[u8; 32]>,
    allow_insecure: bool,
}

impl ServerCertVerifier for LegacyCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if let Some(expected) = self.pin_sha256 {
            let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if ct_eq(&actual, &expected) {
                return Ok(ServerCertVerified::assertion());
            }
            return Err(TlsError::General("TLS pin_sha256 mismatch".into()));
        }
        if self.allow_insecure {
            return Ok(ServerCertVerified::assertion());
        }
        Err(TlsError::General("certificate rejected".into()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &pqc_ring_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &pqc_ring_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        pqc_ring_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_rustls_client_config(tls: &TlsOptions, tls13_only: bool) -> Result<Arc<ClientConfig>> {
    let provider = pqc_ring_provider();
    let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("configure legacy rustls protocol versions")?;

    let pin = match tls.pin_sha256.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(hex) => Some(decode_hex_32(hex)?),
        None => None,
    };

    let mut cfg = if pin.is_some() || tls.skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(LegacyCertVerifier {
                pin_sha256: pin,
                allow_insecure: tls.skip_cert_verify,
            }))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };

    if !tls.alpn.is_empty() {
        cfg.alpn_protocols = tls.alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

pub async fn resolve_host_happy_eyeballs(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let clean = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs: Vec<SocketAddr> = lookup_host((clean, port))
        .await
        .with_context(|| format!("DNS lookup failed for {clean}:{port}"))?
        .collect();
    if addrs.is_empty() {
        bail!("DNS resolved zero addresses for {clean}:{port}");
    }
    Ok(interleave_happy_eyeballs(addrs))
}

/// Wraps a TLS stream so post-handshake EOF without TLS `close_notify`
/// (`io::ErrorKind::UnexpectedEof`) is treated as a clean TCP EOF (`Ok(0)`)
/// instead of a fatal relay error.
pub struct LenientTlsStream<S>(pub S);

impl<S: AsyncRead + Unpin> AsyncRead for LenientTlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match Pin::new(&mut self.get_mut().0).poll_read(cx, buf) {
            std::task::Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for LenientTlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// Connects the underlying stream transport for a legacy node (`TCP` -> optional `REALITY` / `TLS` -> optional `WebSocket`).
pub async fn connect_node_transport(
    node: &Node,
    timeout: Duration,
) -> Result<Box<dyn AsyncStream>> {
    connect_node_transport_with_rtt(node, timeout)
        .await
        .map(|(s, _)| s)
}

/// Same as `connect_node_transport`, also returning the 1-RTT TCP connect latency.
pub(crate) async fn connect_node_transport_with_rtt(
    node: &Node,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration)> {
    let (stream, rtt, _) = connect_node_transport_with_bypass(node, timeout).await?;
    Ok((stream, rtt))
}

/// Same as `connect_node_transport_with_rtt`, also returning an optional `rx_direct`
/// bypass flag when backed by a raw `RealityTlsStream` (for VLESS `xtls-rprx-vision`).
pub(crate) async fn connect_node_transport_with_bypass(
    node: &Node,
    timeout: Duration,
) -> Result<(Box<dyn AsyncStream>, Duration, Option<Arc<std::sync::atomic::AtomicBool>>)> {
    let candidates = resolve_host_happy_eyeballs(&node.host, node.port).await?;
    let tcp_t0 = Instant::now();
    let tcp = connect_happy_eyeballs(&candidates, timeout).await?;
    let tcp_rtt = tcp_t0.elapsed();
    let _ = tcp.set_nodelay(true);

    let stream_opts = match &node.outbound {
        honk_config::node::OutboundConfig::Vless(c) => Some(&c.transport),
        honk_config::node::OutboundConfig::Vmess(c) => Some(&c.transport),
        honk_config::node::OutboundConfig::Trojan(c) => Some(&c.transport),
        _ => None,
    };
    let is_ws = stream_opts.is_some_and(|t| t.transport.eq_ignore_ascii_case("ws"));
    let mut rx_direct_bypass: Option<Arc<std::sync::atomic::AtomicBool>> = None;

    let base_stream: Box<dyn AsyncStream> =
        if let Some(reality_cfg) = reality::parse_node_reality_config(node)? {
            let rtls = tokio::time::timeout(timeout, reality::reality_connect(tcp, &reality_cfg))
                .await
                .map_err(|_| anyhow!("REALITY handshake timed out"))??;
            if !is_ws {
                rx_direct_bypass = Some(rtls.rx_direct_flag());
            }
            Box::new(rtls)
        } else if let Some(tls_opts) = node.tls().filter(|t| t.enabled) {
            let mut eff_tls = tls_opts.clone();
            // WebSocket upgrade runs over HTTP/1.1; prevent h2 ALPN from breaking HTTP/1.1 Upgrade!
            if is_ws && eff_tls.alpn.is_empty() {
                eff_tls.alpn = vec!["http/1.1".to_string()];
            } else if is_ws {
                eff_tls.alpn.retain(|a| !a.eq_ignore_ascii_case("h2"));
                if eff_tls.alpn.is_empty() {
                    eff_tls.alpn = vec!["http/1.1".to_string()];
                }
            }
            let rcfg = build_rustls_client_config(&eff_tls, false)?;
            let connector = TlsConnector::from(rcfg);
            let sni_host = eff_tls
                .sni
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&node.host)
                .trim_matches(['[', ']']);
            let sni = ServerName::try_from(sni_host.to_string())
                .with_context(|| format!("invalid TLS SNI '{sni_host}'"))?;
            let tls_stream = tokio::time::timeout(timeout, connector.connect(sni, tcp))
                .await
                .map_err(|_| anyhow!("TLS handshake timed out"))??;
            Box::new(LenientTlsStream(tls_stream))
        } else {
            Box::new(tcp)
        };

    if is_ws {
        let sopts = stream_opts.unwrap();
        let ws_host = sopts
            .ws_host
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| node.tls().and_then(|t| t.sni.as_deref()).filter(|s| !s.trim().is_empty()))
            .unwrap_or(&node.host);
        let ws_path = sopts.ws_path.as_deref().unwrap_or("/");
        let ws_stream = tokio::time::timeout(
            timeout,
            ws::client_handshake(base_stream, ws_host, ws_path, &sopts.ws_headers),
        )
        .await
        .map_err(|_| anyhow!("WebSocket 101 handshake timed out"))??;
        Ok((Box::new(ws_stream), tcp_rtt, None))
    } else if stream_opts.is_some_and(|t| {
        !t.transport.is_empty() && !t.transport.eq_ignore_ascii_case("tcp")
    }) {
        bail!(
            "node '{}': unsupported stream transport '{}' (supported: tcp, ws)",
            node.name,
            stream_opts.unwrap().transport
        );
    } else {
        Ok((base_stream, tcp_rtt, rx_direct_bypass))
    }
}

pub struct LegacyNodeDialer {
    node: Node,
    hy2_pool: Option<hy2::Hy2ClientPool>,
    ewma_rtt_ms: AtomicU32,
    active_streams: Arc<AtomicUsize>,
}

struct ActiveStreamTracker {
    inner: Box<dyn AsyncStream>,
    counter: Arc<AtomicUsize>,
}

impl Drop for ActiveStreamTracker {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

impl AsyncRead for ActiveStreamTracker {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ActiveStreamTracker {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl LegacyNodeDialer {
    pub fn from_honk_node(node: &Node) -> Result<Self> {
        match node.protocol() {
            NodeProtocol::VLess
            | NodeProtocol::VMess
            | NodeProtocol::Hysteria2
            | NodeProtocol::Trojan
            | NodeProtocol::SS
            | NodeProtocol::Socks5
            | NodeProtocol::AnyTLS => {}
            other => bail!("protocol {:?} not supported by pure-Rust legacy dialer", other),
        }
        let hy2_pool = if node.protocol() == NodeProtocol::Hysteria2 {
            Some(hy2::Hy2ClientPool::new(node.clone()))
        } else {
            None
        };
        Ok(Self {
            node: node.clone(),
            hy2_pool,
            ewma_rtt_ms: AtomicU32::new(0),
            active_streams: Arc::new(AtomicUsize::new(0)),
        })
    }

    pub fn protocol(&self) -> NodeProtocol {
        self.node.protocol()
    }

    fn record_rtt(&self, dur: Duration) {
        let sample = (dur.as_millis() as u32).max(1);
        let prev = self.ewma_rtt_ms.load(Ordering::Relaxed);
        let next = if prev == 0 {
            sample
        } else {
            (prev * 3 + sample) / 4
        };
        self.ewma_rtt_ms.store(next, Ordering::Relaxed);
    }

    pub fn stats(&self) -> crate::pool::LanePoolStats {
        let busy = self.active_streams.load(Ordering::Relaxed);
        let rtt = self.ewma_rtt_ms.load(Ordering::Relaxed);
        crate::pool::LanePoolStats {
            floor: 1,
            live: usize::from(busy > 0 || rtt > 0),
            idle: usize::from(busy == 0 && rtt > 0),
            busy,
            rotations: 0,
            ewma_rtt_ms: (rtt > 0).then_some(rtt),
            quic_udp_alive: false,
            quic_udp_rtt_ms: None,
            quic_udp_hop_port: None,
            quic_udp_sessions: 0,
            quic_udp_fallbacks: 0,
            quic_tcp_streams: 0,
            quic_tcp_fallbacks: 0,
        }
    }

    pub async fn probe_ping(&self, timeout: Duration) -> Result<Duration> {
        let t0 = Instant::now();
        if let Some(ref hy2) = self.hy2_pool {
            // For QUIC Hysteria2, perform real QUIC + HTTP/3 233 auth check and record Quinn's real RTT.
            let (_, rtt) = hy2
                .dial_tcp_with_rtt(TargetAddr::Domain("www.gstatic.com".to_string(), 80), timeout)
                .await?;
            self.record_rtt(rtt);
            return Ok(rtt);
        } else {
            let candidates = resolve_host_happy_eyeballs(&self.node.host, self.node.port).await?;
            let _tcp = connect_happy_eyeballs(&candidates, timeout).await?;
        }
        let rtt = t0.elapsed();
        self.record_rtt(rtt);
        Ok(rtt)
    }

    pub async fn dial_tcp(
        &self,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<Box<dyn AsyncStream>> {
        let target = TargetAddr::from_addr_and_domain(target_addr, target_domain);
        let (raw_stream, rtt_sample) = match self.node.protocol() {
            NodeProtocol::VLess => vless::dial_vless_tcp(&self.node, target, timeout).await?,
            NodeProtocol::VMess => vmess::dial_vmess_tcp(&self.node, target, timeout).await?,
            NodeProtocol::Hysteria2 => {
                self.hy2_pool
                    .as_ref()
                    .unwrap()
                    .dial_tcp_with_rtt(target, timeout)
                    .await?
            }
            NodeProtocol::Trojan => trojan_ss::dial_trojan_tcp(&self.node, target, timeout).await?,
            NodeProtocol::SS => {
                trojan_ss::dial_shadowsocks_tcp(&self.node, target, timeout).await?
            }
            NodeProtocol::Socks5 => trojan_ss::dial_socks5_tcp(&self.node, target, timeout).await?,
            NodeProtocol::AnyTLS => trojan_ss::dial_anytls_tcp(&self.node, target, timeout).await?,
            other => bail!("unsupported legacy TCP protocol {:?}", other),
        };
        self.record_rtt(rtt_sample);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(ActiveStreamTracker {
            inner: raw_stream,
            counter: Arc::clone(&self.active_streams),
        }))
    }

    pub async fn dial_udp(
        &self,
        target_addr: SocketAddr,
        target_domain: Option<&str>,
        timeout: Duration,
    ) -> Result<Box<dyn LegacyUdpBackend>> {
        let target = TargetAddr::from_addr_and_domain(target_addr, target_domain);
        match self.node.protocol() {
            NodeProtocol::VLess => vless::dial_vless_udp(&self.node, target, timeout).await,
            NodeProtocol::VMess => vmess::dial_vmess_udp(&self.node, target, timeout).await,
            NodeProtocol::Hysteria2 => {
                self.hy2_pool
                    .as_ref()
                    .unwrap()
                    .dial_udp(target, timeout)
                    .await
            }
            NodeProtocol::Trojan => trojan_ss::dial_trojan_udp(&self.node, target, timeout).await,
            NodeProtocol::SS => trojan_ss::dial_shadowsocks_udp(&self.node, target).await,
            other => bail!("UDP not supported on legacy protocol {:?}", other),
        }
    }
}

//! Core pure-Rust Android TUN VPN engine backed by `ipstack` and `flit-lane`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, anyhow, bail};
use flit_lane::legacy::LegacyNodeDialer;
use flit_lane::{
    FlitLaneNodeConfig, LanePoolOptions, LanePoolStats, LaneStream, LaneUdpSession, NodeLanePool,
};
use honk_config::node::Node;
use honk_config::types::NodeProtocol;
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;

use crate::dns::{
    extract_http_host, extract_tls_sni, is_cn_or_local_domain, is_major_cn_ip, is_private_or_lan_ip,
    is_stun_packet, parse_dns_a_answers, parse_dns_qname,
};

const CN_DNS_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)), 53);
const PROXY_DNS_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
const MAX_DOMAIN_CACHE: usize = 4096;
const MAX_CONN_LOG: usize = 200;
const SPEED_HISTORY_LEN: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingMode {
    Rule,
    Global,
    Direct,
}

impl RoutingMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "global" => Self::Global,
            "direct" => Self::Direct,
            _ => Self::Rule,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AndroidStartConfig {
    pub node_link: String,
    pub node_name: String,
    pub routing_mode: String,
    pub quic_udp_enabled: bool,
    pub udp_hop_ports: String,
    pub stun_anti_leak: bool,
    pub bypass_lan: bool,
    pub mtu: u16,
}

impl Default for AndroidStartConfig {
    fn default() -> Self {
        Self {
            node_link: String::new(),
            node_name: String::new(),
            routing_mode: "rule".to_string(),
            quic_udp_enabled: true,
            udp_hop_ports: String::new(),
            stun_anti_leak: true,
            bypass_lan: true,
            mtu: 1500,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SpeedSample {
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionLogEntry {
    pub id: u64,
    pub ts_ms: u64,
    pub target: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub protocol: String,
    pub action: String,
    pub node: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlitLaneSnapshot {
    pub floor: usize,
    pub live: usize,
    pub idle: usize,
    pub busy: usize,
    pub ewma_rtt_ms: Option<u32>,
    pub quic_udp_alive: bool,
    pub quic_udp_rtt_ms: Option<u32>,
    pub quic_udp_hop_port: Option<u16>,
    pub quic_udp_sessions: u64,
    pub quic_udp_fallbacks: u64,
    pub quic_tcp_streams: u64,
    pub quic_tcp_fallbacks: u64,
}

impl From<LanePoolStats> for FlitLaneSnapshot {
    fn from(s: LanePoolStats) -> Self {
        Self {
            floor: s.floor,
            live: s.live,
            idle: s.idle,
            busy: s.busy,
            ewma_rtt_ms: s.ewma_rtt_ms,
            quic_udp_alive: s.quic_udp_alive,
            quic_udp_rtt_ms: s.quic_udp_rtt_ms,
            quic_udp_hop_port: s.quic_udp_hop_port,
            quic_udp_sessions: s.quic_udp_sessions,
            quic_udp_fallbacks: s.quic_udp_fallbacks,
            quic_tcp_streams: s.quic_tcp_streams,
            quic_tcp_fallbacks: s.quic_tcp_fallbacks,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatsSnapshot {
    pub running: bool,
    pub uptime_secs: u64,
    pub routing_mode: String,
    pub active_node_name: String,
    pub active_node_protocol: String,
    pub up_bps: u64,
    pub down_bps: u64,
    pub total_tx_bytes: u64,
    pub total_rx_bytes: u64,
    pub active_connections: usize,
    pub total_connections: u64,
    pub flit_lane: Option<FlitLaneSnapshot>,
    pub speed_history: Vec<SpeedSample>,
}

enum OutboundBackend {
    Flit(NodeLanePool),
    Legacy(Arc<LegacyNodeDialer>),
}

#[derive(Clone)]
struct ActiveOutbound {
    name: String,
    protocol: String,
    backend: Arc<OutboundBackend>,
}

impl ActiveOutbound {
    fn from_config(cfg: &AndroidStartConfig) -> Result<Self> {
        let link = cfg.node_link.trim();
        let node = Node::from_share_link(link)
            .map_err(|e| anyhow!("invalid node share link: {e}"))?;
        let name = if !cfg.node_name.trim().is_empty() {
            cfg.node_name.trim().to_string()
        } else if !node.name.trim().is_empty() {
            node.name.clone()
        } else {
            format!("{}:{}", node.host(), node.port)
        };
        let protocol = match node.protocol() {
            NodeProtocol::Flit => "flit-lane",
            NodeProtocol::VLess => "vless",
            NodeProtocol::VMess => "vmess",
            NodeProtocol::Hysteria2 => "hysteria2",
            NodeProtocol::Trojan => "trojan",
            NodeProtocol::SS => "shadowsocks",
            NodeProtocol::Socks5 => "socks5",
            NodeProtocol::AnyTLS => "anytls",
            other => bail!("unsupported protocol {other:?}"),
        }
        .to_string();

        let backend = if node.protocol() == NodeProtocol::Flit {
            let mut lcfg = FlitLaneNodeConfig::from_honk_node(&node)?;
            if node.flit().and_then(|f| f.udp_quic).is_none() {
                lcfg.udp_quic_enabled = cfg.quic_udp_enabled;
            }
            if lcfg.udp_hop_ports.is_none() {
                lcfg.udp_hop_ports = parse_hop_range(&cfg.udp_hop_ports);
            }
            let opts = LanePoolOptions {
                warm_floor_lanes: 2,
                burst_lane_idle_ttl: Duration::from_secs(60),
                ..LanePoolOptions::default()
            };
            OutboundBackend::Flit(NodeLanePool::new(lcfg, opts))
        } else {
            let dialer = LegacyNodeDialer::from_honk_node(&node)?;
            OutboundBackend::Legacy(Arc::new(dialer))
        };

        Ok(Self {
            name,
            protocol,
            backend: Arc::new(backend),
        })
    }

    async fn dial_tcp(
        &self,
        dst: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneStream> {
        match self.backend.as_ref() {
            OutboundBackend::Flit(pool) => pool.dial_tcp(dst, domain, timeout).await,
            OutboundBackend::Legacy(leg) => {
                let s = leg.dial_tcp(dst, domain, timeout).await?;
                Ok(LaneStream::from_legacy(s))
            }
        }
    }

    async fn dial_udp(
        &self,
        dst: SocketAddr,
        domain: Option<&str>,
        timeout: Duration,
    ) -> Result<LaneUdpSession> {
        match self.backend.as_ref() {
            OutboundBackend::Flit(pool) => pool.dial_udp(dst, domain, timeout).await,
            OutboundBackend::Legacy(leg) => {
                let u = leg.dial_udp(dst, domain, timeout).await?;
                Ok(LaneUdpSession::from_legacy(u))
            }
        }
    }

    async fn probe_ping(&self, timeout: Duration) -> Result<Duration> {
        match self.backend.as_ref() {
            OutboundBackend::Flit(pool) => pool.probe_ping(timeout).await,
            OutboundBackend::Legacy(leg) => leg.probe_ping(timeout).await,
        }
    }

    fn stats(&self) -> LanePoolStats {
        match self.backend.as_ref() {
            OutboundBackend::Flit(pool) => pool.stats(),
            OutboundBackend::Legacy(leg) => leg.stats(),
        }
    }

    async fn shutdown(&self) {
        if let OutboundBackend::Flit(pool) = self.backend.as_ref() {
            pool.release_warm().await;
        }
    }

    async fn on_network_change(&self) {
        if let OutboundBackend::Flit(pool) = self.backend.as_ref() {
            pool.on_network_change().await;
        }
    }
}

fn parse_hop_range(raw: &str) -> Option<(u16, u16)> {
    let (a, b) = raw.trim().split_once('-')?;
    let lo: u16 = a.trim().parse().ok()?;
    let hi: u16 = b.trim().parse().ok()?;
    (lo > 0 && lo < hi).then_some((lo, hi))
}

#[derive(Default)]
struct DomainCache {
    map: HashMap<IpAddr, String>,
    order: VecDeque<IpAddr>,
}

impl DomainCache {
    fn insert(&mut self, ip: IpAddr, domain: String) {
        if !self.map.contains_key(&ip) {
            if self.order.len() >= MAX_DOMAIN_CACHE
                && let Some(old) = self.order.pop_front()
            {
                self.map.remove(&old);
            }
            self.order.push_back(ip);
        }
        self.map.insert(ip, domain);
    }

    fn get(&self, ip: IpAddr) -> Option<String> {
        self.map.get(&ip).cloned()
    }
}

struct EngineShared {
    running: AtomicBool,
    started_at: Instant,
    mode: RwLock<RoutingMode>,
    stun_anti_leak: AtomicBool,
    bypass_lan: AtomicBool,
    outbound: RwLock<ActiveOutbound>,
    domains: Mutex<DomainCache>,
    total_tx: AtomicU64,
    total_rx: AtomicU64,
    up_bps: AtomicU64,
    down_bps: AtomicU64,
    active_conns: AtomicUsize,
    total_conns: AtomicU64,
    next_log_id: AtomicU64,
    conn_logs: Mutex<VecDeque<ConnectionLogEntry>>,
    speed_history: Mutex<VecDeque<SpeedSample>>,
}

impl EngineShared {
    fn record_log(
        &self,
        target: String,
        dst: SocketAddr,
        protocol: &str,
        action: &str,
        node: &str,
        tx_bytes: u64,
        rx_bytes: u64,
    ) {
        let id = self.next_log_id.fetch_add(1, Ordering::Relaxed) + 1;
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let entry = ConnectionLogEntry {
            id,
            ts_ms,
            target,
            dst_ip: dst.ip().to_string(),
            dst_port: dst.port(),
            protocol: protocol.to_string(),
            action: action.to_string(),
            node: node.to_string(),
            tx_bytes,
            rx_bytes,
        };
        let mut logs = self.conn_logs.lock().unwrap();
        if logs.len() >= MAX_CONN_LOG {
            logs.pop_front();
        }
        logs.push_back(entry);
    }

    fn should_proxy(&self, dst: SocketAddr, domain: Option<&str>, is_stun: bool) -> bool {
        if self.bypass_lan.load(Ordering::Relaxed) && is_private_or_lan_ip(dst.ip()) {
            return false;
        }
        let mode = *self.mode.read().unwrap();
        match mode {
            RoutingMode::Direct => false,
            RoutingMode::Global => true,
            RoutingMode::Rule => {
                if is_stun && self.stun_anti_leak.load(Ordering::Relaxed) {
                    return true;
                }
                if let Some(d) = domain {
                    return !is_cn_or_local_domain(d);
                }
                !is_major_cn_ip(dst.ip())
            }
        }
    }
}

pub struct AndroidVpnEngine {
    shared: Arc<EngineShared>,
    shutdown_tx: watch::Sender<bool>,
}

impl AndroidVpnEngine {
    pub fn start<D>(device: D, cfg: AndroidStartConfig) -> Result<Self>
    where
        D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let active = ActiveOutbound::from_config(&cfg)?;
        let mode = RoutingMode::parse(&cfg.routing_mode);
        let shared = Arc::new(EngineShared {
            running: AtomicBool::new(true),
            started_at: Instant::now(),
            mode: RwLock::new(mode),
            stun_anti_leak: AtomicBool::new(cfg.stun_anti_leak),
            bypass_lan: AtomicBool::new(cfg.bypass_lan),
            outbound: RwLock::new(active),
            domains: Mutex::new(DomainCache::default()),
            total_tx: AtomicU64::new(0),
            total_rx: AtomicU64::new(0),
            up_bps: AtomicU64::new(0),
            down_bps: AtomicU64::new(0),
            active_conns: AtomicUsize::new(0),
            total_conns: AtomicU64::new(0),
            next_log_id: AtomicU64::new(0),
            conn_logs: Mutex::new(VecDeque::with_capacity(MAX_CONN_LOG)),
            speed_history: Mutex::new(VecDeque::with_capacity(SPEED_HISTORY_LEN)),
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        // Background 1s throughput sampler for live dashboard chart
        let shared_ticker = Arc::clone(&shared);
        let mut tick_stop = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut prev_tx = 0u64;
            let mut prev_rx = 0u64;
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    changed = tick_stop.changed() => {
                        if changed.is_err() || *tick_stop.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        let tx = shared_ticker.total_tx.load(Ordering::Relaxed);
                        let rx = shared_ticker.total_rx.load(Ordering::Relaxed);
                        let up = tx.saturating_sub(prev_tx);
                        let down = rx.saturating_sub(prev_rx);
                        prev_tx = tx;
                        prev_rx = rx;
                        shared_ticker.up_bps.store(up, Ordering::Relaxed);
                        shared_ticker.down_bps.store(down, Ordering::Relaxed);
                        let mut hist = shared_ticker.speed_history.lock().unwrap();
                        if hist.len() >= SPEED_HISTORY_LEN {
                            hist.pop_front();
                        }
                        hist.push_back(SpeedSample { up_bps: up, down_bps: down });
                    }
                }
            }
        });

        // Build ipstack over the TUN stream (packet_information = false on Android VpnService)
        let mut ip_cfg = IpStackConfig::default();
        let mtu = cfg.mtu.clamp(1280, 9000);
        let _ = ip_cfg.mtu(mtu);
        ip_cfg.packet_information(false);
        ip_cfg.udp_timeout(Duration::from_secs(60));
        let mut stack = IpStack::new(ip_cfg, device);

        let shared_loop = Arc::clone(&shared);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = stack.accept() => {
                        match accepted {
                            Ok(IpStackStream::Tcp(tcp)) => {
                                let st = Arc::clone(&shared_loop);
                                tokio::spawn(handle_tcp_stream(tcp, st));
                            }
                            Ok(IpStackStream::Udp(udp)) => {
                                let st = Arc::clone(&shared_loop);
                                tokio::spawn(handle_udp_stream(udp, st));
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
            shared_loop.running.store(false, Ordering::Release);
            let out = shared_loop.outbound.read().unwrap().clone();
            out.shutdown().await;
        });

        Ok(Self {
            shared,
            shutdown_tx,
        })
    }

    pub async fn switch_node(&self, cfg: AndroidStartConfig) -> Result<()> {
        let next = ActiveOutbound::from_config(&cfg)?;
        self.shared
            .stun_anti_leak
            .store(cfg.stun_anti_leak, Ordering::Relaxed);
        self.shared
            .bypass_lan
            .store(cfg.bypass_lan, Ordering::Relaxed);
        let prev = {
            let mut w = self.shared.outbound.write().unwrap();
            std::mem::replace(&mut *w, next)
        };
        prev.shutdown().await;
        Ok(())
    }

    pub fn set_mode(&self, mode: RoutingMode) {
        *self.shared.mode.write().unwrap() = mode;
    }

    pub async fn on_network_change(&self) {
        let out = self.shared.outbound.read().unwrap().clone();
        out.on_network_change().await;
    }

    pub fn stats(&self) -> EngineStatsSnapshot {
        let out = self.shared.outbound.read().unwrap().clone();
        let running = self.shared.running.load(Ordering::Acquire);
        let hist: Vec<SpeedSample> = self
            .shared
            .speed_history
            .lock()
            .unwrap()
            .iter()
            .cloned()
            .collect();
        EngineStatsSnapshot {
            running,
            uptime_secs: if running {
                self.shared.started_at.elapsed().as_secs()
            } else {
                0
            },
            routing_mode: self.shared.mode.read().unwrap().as_str().to_string(),
            active_node_name: out.name.clone(),
            active_node_protocol: out.protocol.clone(),
            up_bps: self.shared.up_bps.load(Ordering::Relaxed),
            down_bps: self.shared.down_bps.load(Ordering::Relaxed),
            total_tx_bytes: self.shared.total_tx.load(Ordering::Relaxed),
            total_rx_bytes: self.shared.total_rx.load(Ordering::Relaxed),
            active_connections: self.shared.active_conns.load(Ordering::Relaxed),
            total_connections: self.shared.total_conns.load(Ordering::Relaxed),
            flit_lane: Some(FlitLaneSnapshot::from(out.stats())),
            speed_history: hist,
        }
    }

    pub fn recent_connections(&self) -> Vec<ConnectionLogEntry> {
        self.shared
            .conn_logs
            .lock()
            .unwrap()
            .iter()
            .rev()
            .cloned()
            .collect()
    }

    pub fn clear_connections(&self) {
        self.shared.conn_logs.lock().unwrap().clear();
    }

    pub fn stop(&self) {
        self.shared.running.store(false, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
    }
}

/// Standalone latency test for any share link (used in FlClash-style node grid!).
pub async fn test_node_latency(link: &str, timeout: Duration) -> Result<u32> {
    let cfg = AndroidStartConfig {
        node_link: link.to_string(),
        ..AndroidStartConfig::default()
    };
    let out = ActiveOutbound::from_config(&cfg)?;
    let rtt = out.probe_ping(timeout).await;
    out.shutdown().await;
    let dur = rtt?;
    Ok((dur.as_millis() as u32).max(1))
}

struct ActiveConnGuard {
    shared: Arc<EngineShared>,
}

impl ActiveConnGuard {
    fn new(shared: &Arc<EngineShared>) -> Self {
        shared.active_conns.fetch_add(1, Ordering::Relaxed);
        shared.total_conns.fetch_add(1, Ordering::Relaxed);
        Self {
            shared: Arc::clone(shared),
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.shared.active_conns.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn handle_tcp_stream(mut client: IpStackTcpStream, shared: Arc<EngineShared>) {
    let _guard = ActiveConnGuard::new(&shared);
    let dst = client.peer_addr();

    // Peek first payload up to 4KiB with short timeout to extract TLS SNI / HTTP Host
    let mut peek = vec![0u8; 4096];
    let peek_len = match tokio::time::timeout(Duration::from_millis(45), client.read(&mut peek)).await {
        Ok(Ok(n)) => n,
        _ => 0,
    };
    peek.truncate(peek_len);

    let sniffed_domain = if dst.port() == 443 {
        extract_tls_sni(&peek)
    } else if dst.port() == 80 {
        extract_http_host(&peek)
    } else {
        extract_tls_sni(&peek).or_else(|| extract_http_host(&peek))
    };
    let domain = sniffed_domain.or_else(|| shared.domains.lock().unwrap().get(dst.ip()));
    let target_label = domain.clone().unwrap_or_else(|| dst.ip().to_string());
    let use_proxy = shared.should_proxy(dst, domain.as_deref(), false);

    if use_proxy {
        let out = shared.outbound.read().unwrap().clone();
        let Ok(mut remote) = out
            .dial_tcp(dst, domain.as_deref(), Duration::from_secs(10))
            .await
        else {
            shared.record_log(target_label, dst, "TCP", "ERR", &out.name, 0, 0);
            return;
        };
        if !peek.is_empty() {
            if remote.write_all(&peek).await.is_err() {
                return;
            }
            shared.total_tx.fetch_add(peek.len() as u64, Ordering::Relaxed);
        }
        let (tx, rx) = copy_counted(&mut client, &mut remote, &shared).await;
        shared.record_log(
            target_label,
            dst,
            "TCP",
            "PROXY",
            &out.name,
            tx + peek.len() as u64,
            rx,
        );
    } else {
        let Ok(Ok(mut remote)) =
            tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(dst)).await
        else {
            shared.record_log(target_label, dst, "TCP", "ERR", "DIRECT", 0, 0);
            return;
        };
        let _ = remote.set_nodelay(true);
        if !peek.is_empty() {
            if remote.write_all(&peek).await.is_err() {
                return;
            }
            shared.total_tx.fetch_add(peek.len() as u64, Ordering::Relaxed);
        }
        let (tx, rx) = copy_counted(&mut client, &mut remote, &shared).await;
        shared.record_log(
            target_label,
            dst,
            "TCP",
            "DIRECT",
            "DIRECT",
            tx + peek.len() as u64,
            rx,
        );
    }
}

async fn copy_counted<A, B>(a: &mut A, b: &mut B, shared: &EngineShared) -> (u64, u64)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);

    let up = async {
        let mut buf = vec![0u8; 16384];
        let mut total = 0u64;
        loop {
            match ar.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if bw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total += n as u64;
                    shared.total_tx.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = bw.shutdown().await;
        total
    };

    let down = async {
        let mut buf = vec![0u8; 16384];
        let mut total = 0u64;
        loop {
            match br.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if aw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    total += n as u64;
                    shared.total_rx.fetch_add(n as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = aw.shutdown().await;
        total
    };

    tokio::join!(up, down)
}

async fn handle_udp_stream(mut client: IpStackUdpStream, shared: Arc<EngineShared>) {
    let _guard = ActiveConnGuard::new(&shared);
    let dst = client.peer_addr();

    let mut first = vec![0u8; 16384];
    let n = match tokio::time::timeout(Duration::from_secs(5), client.read(&mut first)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    first.truncate(n);

    // DNS hijacking on port 53 (prevents Android DNS leak + populates domain cache)
    if dst.port() == 53 {
        handle_dns_udp(client, first, dst, shared).await;
        return;
    }

    let stun = is_stun_packet(&first) || dst.port() == 3478 || dst.port() == 19302;
    let domain = shared.domains.lock().unwrap().get(dst.ip());
    let target_label = domain.clone().unwrap_or_else(|| dst.ip().to_string());
    let use_proxy = shared.should_proxy(dst, domain.as_deref(), stun);
    let proto_label = if stun { "STUN" } else { "UDP" };

    if use_proxy {
        let out = shared.outbound.read().unwrap().clone();
        let Ok(sess) = out
            .dial_udp(dst, domain.as_deref(), Duration::from_secs(6))
            .await
        else {
            shared.record_log(target_label, dst, proto_label, "ERR", &out.name, 0, 0);
            return;
        };
        if sess.send_packet(&first).await.is_err() {
            return;
        }
        let mut tx_sum = first.len() as u64;
        let mut rx_sum = 0u64;
        shared.total_tx.fetch_add(tx_sum, Ordering::Relaxed);

        let mut cbuf = vec![0u8; 16384];
        let mut rbuf = vec![0u8; 16384];
        let idle = Duration::from_secs(60);
        let sleep = tokio::time::sleep(idle);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => break,
                res = client.read(&mut cbuf) => {
                    match res {
                        Ok(m) if m > 0 => {
                            if sess.send_packet(&cbuf[..m]).await.is_err() { break; }
                            tx_sum += m as u64;
                            shared.total_tx.fetch_add(m as u64, Ordering::Relaxed);
                            sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
                res = sess.recv_packet(&mut rbuf) => {
                    match res {
                        Ok((m, _)) if m > 0 => {
                            if client.write_all(&rbuf[..m]).await.is_err() { break; }
                            rx_sum += m as u64;
                            shared.total_rx.fetch_add(m as u64, Ordering::Relaxed);
                            sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
            }
        }
        shared.record_log(target_label, dst, proto_label, "PROXY", &out.name, tx_sum, rx_sum);
    } else {
        let bind_addr = if dst.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            return;
        };
        if sock.send_to(&first, dst).await.is_err() {
            return;
        }
        let mut tx_sum = first.len() as u64;
        let mut rx_sum = 0u64;
        shared.total_tx.fetch_add(tx_sum, Ordering::Relaxed);

        let mut cbuf = vec![0u8; 16384];
        let mut rbuf = vec![0u8; 16384];
        let idle = Duration::from_secs(60);
        let sleep = tokio::time::sleep(idle);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                () = &mut sleep => break,
                res = client.read(&mut cbuf) => {
                    match res {
                        Ok(m) if m > 0 => {
                            if sock.send_to(&cbuf[..m], dst).await.is_err() { break; }
                            tx_sum += m as u64;
                            shared.total_tx.fetch_add(m as u64, Ordering::Relaxed);
                            sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
                res = sock.recv_from(&mut rbuf) => {
                    match res {
                        Ok((m, _)) if m > 0 => {
                            if client.write_all(&rbuf[..m]).await.is_err() { break; }
                            rx_sum += m as u64;
                            shared.total_rx.fetch_add(m as u64, Ordering::Relaxed);
                            sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                        }
                        _ => break,
                    }
                }
            }
        }
        shared.record_log(target_label, dst, proto_label, "DIRECT", "DIRECT", tx_sum, rx_sum);
    }
}

async fn handle_dns_udp(
    mut client: IpStackUdpStream,
    query: Vec<u8>,
    orig_dst: SocketAddr,
    shared: Arc<EngineShared>,
) {
    let qname = parse_dns_qname(&query);
    let mode = *shared.mode.read().unwrap();
    let use_proxy_dns = match mode {
        RoutingMode::Direct => false,
        RoutingMode::Global => true,
        RoutingMode::Rule => qname
            .as_deref()
            .is_none_or(|d| !is_cn_or_local_domain(d)),
    };

    let resp_opt = if use_proxy_dns {
        let out = shared.outbound.read().unwrap().clone();
        match out
            .dial_udp(PROXY_DNS_ADDR, None, Duration::from_secs(4))
            .await
        {
            Ok(sess) => {
                if sess.send_packet(&query).await.is_ok() {
                    let mut rbuf = vec![0u8; 4096];
                    match tokio::time::timeout(Duration::from_secs(4), sess.recv_packet(&mut rbuf))
                        .await
                    {
                        Ok(Ok((n, _))) if n > 0 => {
                            rbuf.truncate(n);
                            Some((rbuf, out.name))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
            Err(_) => None,
        }
    } else {
        match UdpSocket::bind("0.0.0.0:0").await {
            Ok(sock) => {
                if sock.send_to(&query, CN_DNS_ADDR).await.is_ok() {
                    let mut rbuf = vec![0u8; 4096];
                    match tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut rbuf))
                        .await
                    {
                        Ok(Ok((n, _))) if n > 0 => {
                            rbuf.truncate(n);
                            Some((rbuf, "DIRECT".to_string()))
                        }
                        _ => None,
                    }
                } else {
                    None
                }
            }
            Err(_) => None,
        }
    };

    if let Some((resp, node_name)) = resp_opt {
        if let Some(ref dom) = qname {
            let ips = parse_dns_a_answers(&resp);
            if !ips.is_empty() {
                let mut cache = shared.domains.lock().unwrap();
                for ip in ips {
                    cache.insert(IpAddr::V4(ip), dom.clone());
                }
            }
        }
        let _ = client.write_all(&resp).await;
        shared.total_tx.fetch_add(query.len() as u64, Ordering::Relaxed);
        shared.total_rx.fetch_add(resp.len() as u64, Ordering::Relaxed);
        shared.record_log(
            qname.unwrap_or_else(|| orig_dst.ip().to_string()),
            orig_dst,
            "DNS",
            if use_proxy_dns { "PROXY" } else { "DIRECT" },
            &node_name,
            query.len() as u64,
            resp.len() as u64,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flit_lane::sockopt::bind_dual_stack_tcp_listener;
    use flit_lane::{KeygenOptions, generate_server_bundle, serve_with_shutdown};

    #[tokio::test]
    async fn latency_test_and_node_switch_work_against_real_flit_lane_server() {
        let bundle = generate_server_bundle(&KeygenOptions {
            host: "127.0.0.1".to_string(),
            port: 443,
            sni: "localhost".to_string(),
            node_name: "local_flit".to_string(),
            lanes: 2,
        })
        .unwrap();
        let listener = bind_dual_stack_tcp_listener("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut scfg = bundle.server_config.clone();
        scfg.enable_quic_udp = false;
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = serve_with_shutdown(listener, scfg, rx).await;
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let link = bundle.share_link.replace(":443?", &format!(":{port}?"));
        let rtt_ms = test_node_latency(&link, Duration::from_secs(4))
            .await
            .unwrap();
        assert!(rtt_ms >= 1 && rtt_ms < 2000, "unexpected rtt_ms={rtt_ms}");

        let (tun_a, _tun_b) = tokio::io::duplex(65536);
        let engine = AndroidVpnEngine::start(
            tun_a,
            AndroidStartConfig {
                node_link: link.clone(),
                node_name: "local_flit".to_string(),
                routing_mode: "rule".to_string(),
                ..AndroidStartConfig::default()
            },
        )
        .unwrap();

        let st = engine.stats();
        assert!(st.running);
        assert_eq!(st.active_node_name, "local_flit");
        assert_eq!(st.active_node_protocol, "flit-lane");
        assert_eq!(st.routing_mode, "rule");

        engine.set_mode(RoutingMode::Global);
        assert_eq!(engine.stats().routing_mode, "global");

        engine
            .switch_node(AndroidStartConfig {
                node_link: link,
                node_name: "switched_flit".to_string(),
                routing_mode: "global".to_string(),
                ..AndroidStartConfig::default()
            })
            .await
            .unwrap();
        assert_eq!(engine.stats().active_node_name, "switched_flit");

        engine.stop();
        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn default_android_config_does_not_force_port_hopping_and_respects_flit_uri_params() {
        let def = AndroidStartConfig::default();
        assert!(
            def.udp_hop_ports.is_empty(),
            "default udp_hop_ports must be empty so VPS without DNAT does not fail QUIC UDP"
        );

        let tok = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let link = format!(
            "flit://{tok}@127.0.0.1:443?sni=flit.wwa.im&lanes=6&quic=0&hop=20000-29999&hop_interval=45#u"
        );
        let out = ActiveOutbound::from_config(&AndroidStartConfig {
            node_link: link,
            quic_udp_enabled: true,
            ..AndroidStartConfig::default()
        })
        .expect("build outbound from flit URI");
        let OutboundBackend::Flit(pool) = out.backend.as_ref() else {
            panic!("expected flit backend");
        };
        assert!(!pool.config().udp_quic_enabled, "URI quic=0 must override default");
        assert_eq!(pool.config().udp_hop_ports, Some((20000, 29999)));
        assert_eq!(pool.config().udp_hop_interval_secs, 45);
        out.on_network_change().await;
    }
}

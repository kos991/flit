//! Outbound engine adapter reusing `honk-config` + `honk-outbound` (VLESS/VMess Reality +
//! Mux.Cool + XUDP + Hysteria2 + AnyTLS + ECH) backed by `core7`'s Linux 7.x `bpf_arena`
//! 4-quadrant kernel health table.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use honk_config::types::NodeProtocol;
use honk_outbound::proxy::ProxyRegistry;
use honk_outbound::runtime::{OutboundRuntimeRegistry, set_mux_warm_carriers};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::arena::{ArenaView, CORE7_OUT_DIRECT, CORE7_OUT_PROXY_BASE};
use crate::bpf_ffi::Core7Bpf;
use crate::geodata::CnDomainMatcher;

pub struct Core7Outbound {
    pub registry: Arc<ProxyRegistry>,
    pub generation: Arc<OutboundRuntimeRegistry>,
    active: RwLock<(Uuid, String, NodeProtocol)>,
    healthy_order: RwLock<Vec<Uuid>>,
    pub mux_warm_carriers: usize,
    pub total_nodes: usize,
    pub proxy_server_ips: Vec<Ipv4Addr>,
    pub candidate_nodes: Vec<(Uuid, String, NodeProtocol, String, u16)>,
    resolved_node_ips: RwLock<HashMap<Uuid, Vec<Ipv4Addr>>>,
    active_dial_fail_streak: AtomicU32,
    manual_pinned: AtomicBool,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub active_conns: AtomicU64,
    pub total_conns: AtomicU64,
}

impl Core7Outbound {
    pub fn load_from_dae(config_path: &Path, preferred_node: Option<&str>) -> Result<Self> {
        let mut config = honk_config::parser::parse_dae_config_file(config_path)
            .with_context(|| format!("parse {}", config_path.display()))?;
        config.ensure_builtin_nodes();

        let mux_warm = config.global.mux_warm_carriers.clamp(1, 16);
        set_mux_warm_carriers(mux_warm);

        let proxy_nodes: Vec<_> = config
            .nodes
            .iter()
            .filter(|n| !matches!(n.protocol(), NodeProtocol::Direct | NodeProtocol::Block))
            .collect();
        if proxy_nodes.is_empty() {
            bail!("no proxy nodes found in {}", config_path.display());
        }

        let selected = if let Some(name) = preferred_node {
            proxy_nodes
                .iter()
                .copied()
                .find(|n| n.name.eq_ignore_ascii_case(name))
                .with_context(|| format!("node '{name}' not found in {}", config_path.display()))?
        } else {
            // Prefer bwg_vless / dmit / first proxy node in Proxy group
            proxy_nodes
                .iter()
                .copied()
                .find(|n| n.name == "bwg_vless")
                .or_else(|| proxy_nodes.iter().copied().find(|n| n.name == "dmit"))
                .unwrap_or(proxy_nodes[0])
        };

        let registry = Arc::new(ProxyRegistry::default_resolver()?);
        let generation = Arc::new(OutboundRuntimeRegistry::build(&config.nodes)?);

        // Collect all literal proxy server IPv4s (non-blocking!) so core7 bypasses them in kernel
        let mut proxy_server_ips = Vec::new();
        let mut candidate_nodes = Vec::new();
        let mut resolved_node_ips: HashMap<Uuid, Vec<Ipv4Addr>> = HashMap::new();
        for n in &proxy_nodes {
            let host = n.host.clone();
            let port = n.port;
            candidate_nodes.push((n.id, n.name.clone(), n.protocol(), host.clone(), port));
            if let Ok(ip) = host.parse::<Ipv4Addr>() {
                if !proxy_server_ips.contains(&ip) {
                    proxy_server_ips.push(ip);
                }
                resolved_node_ips.entry(n.id).or_default().push(ip);
            }
        }

        Ok(Self {
            registry,
            generation,
            active: RwLock::new((selected.id, selected.name.clone(), selected.protocol())),
            healthy_order: RwLock::new(vec![selected.id]),
            mux_warm_carriers: mux_warm,
            total_nodes: proxy_nodes.len(),
            proxy_server_ips,
            candidate_nodes,
            resolved_node_ips: RwLock::new(resolved_node_ips),
            active_dial_fail_streak: AtomicU32::new(0),
            manual_pinned: AtomicBool::new(false),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
        })
    }

    pub fn active_node(&self) -> (Uuid, String, NodeProtocol) {
        self.active.read().unwrap().clone()
    }

    pub fn set_healthy_order(&self, ids: Vec<Uuid>) {
        *self.healthy_order.write().unwrap() = ids;
    }

    pub fn fallback_node_after(&self, failed_id: Uuid) -> Option<(Uuid, String)> {
        let healthy = self.healthy_order.read().unwrap();
        for id in healthy.iter() {
            if *id != failed_id
                && let Some((_, name, _, _, _)) =
                    self.candidate_nodes.iter().find(|(cid, _, _, _, _)| cid == id)
            {
                return Some((*id, name.clone()));
            }
        }
        None
    }

    pub fn switch_active_node(&self, id_or_name: &str) -> bool {
        let needle = id_or_name.trim();
        if needle.is_empty() {
            return false;
        }
        for (id, name, proto, _, _) in &self.candidate_nodes {
            if id.to_string().eq_ignore_ascii_case(needle) || name.eq_ignore_ascii_case(needle) {
                *self.active.write().unwrap() = (*id, name.clone(), *proto);
                self.active_dial_fail_streak.store(0, Ordering::Relaxed);
                eprintln!("core7 live switched active node -> {name} ({proto:?})");
                return true;
            }
        }
        false
    }

    pub fn set_manual_pinned(&self, pinned: bool) {
        self.manual_pinned.store(pinned, Ordering::Relaxed);
    }

    pub fn is_manual_pinned(&self) -> bool {
        self.manual_pinned.load(Ordering::Relaxed)
    }

    pub fn record_resolved_ip(&self, node_id: Uuid, ip: Ipv4Addr) {
        if ip.is_unspecified() {
            return;
        }
        let mut map = self.resolved_node_ips.write().unwrap();
        let entry = map.entry(node_id).or_default();
        if !entry.contains(&ip) {
            entry.push(ip);
        }
    }

    pub fn record_active_dial_success(&self) {
        self.active_dial_fail_streak.store(0, Ordering::Relaxed);
    }

    pub fn record_active_dial_failure(&self) -> u32 {
        self.active_dial_fail_streak
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    /// Surgical Linux 7.x `iter/tcp + bpf_sock_destroy`: immediately tear down stale TCP
    /// carrier sockets pointing at `node_id`'s `(ip4, port)` on failover, manual switch, or
    /// direct-mode degradation so clients reconnect onto the new path in <1s instead of
    /// hanging for 30-60s.
    pub fn destroy_node_sockets(&self, bpf: &Core7Bpf, node_id: Uuid) -> usize {
        let Some((_, name, _, host, port)) = self
            .candidate_nodes
            .iter()
            .find(|(cid, _, _, _, _)| *cid == node_id)
        else {
            return 0;
        };
        if *port == 0 {
            return 0;
        }
        let mut ips: Vec<Ipv4Addr> = self
            .resolved_node_ips
            .read()
            .unwrap()
            .get(&node_id)
            .cloned()
            .unwrap_or_default();
        if let Ok(lit) = host.parse::<Ipv4Addr>()
            && !ips.contains(&lit)
        {
            ips.push(lit);
        }
        let mut destroyed_targets = 0usize;
        for ip in ips {
            if ip.is_unspecified() {
                continue;
            }
            let ip4_be = u32::from_ne_bytes(ip.octets());
            match bpf.destroy_tcp_sockets(*port, ip4_be, 0) {
                Ok(()) => {
                    destroyed_targets += 1;
                    eprintln!(
                        "core7 bpf_sock_destroy: reset stale TCP sockets for node={name} ({ip}:{port})"
                    );
                }
                Err(err) => {
                    eprintln!(
                        "core7 bpf_sock_destroy err for node={name} ({ip}:{port}): {err:#}"
                    );
                }
            }
        }
        destroyed_targets
    }

    pub fn traffic_snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.active_conns.load(Ordering::Relaxed),
            self.total_conns.load(Ordering::Relaxed),
        )
    }

    /// Auto-select an alive node: keep current preferred node if reachable,
    /// otherwise fail over to the fastest alive candidate via parallel TCP probe.
    pub async fn auto_select_alive(&mut self) {
        let (pref_id, _, _) = self.active_node();
        let mut futs = Vec::new();
        for (id, name, proto, host, port) in self.candidate_nodes.clone() {
            futs.push(tokio::spawn(async move {
                let t0 = Instant::now();
                let addr_str = format!("{host}:{port}");
                let ok = tokio::time::timeout(
                    Duration::from_millis(1500),
                    TcpStream::connect(&addr_str),
                )
                .await
                .is_ok_and(|r| r.is_ok());
                (ok, t0.elapsed(), id, name, proto)
            }));
        }
        let mut alive: Vec<(Duration, Uuid, String, NodeProtocol)> = Vec::new();
        for f in futs {
            if let Ok((true, rtt, id, name, proto)) = f.await {
                alive.push((rtt, id, name, proto));
            }
        }
        alive.sort_by_key(|x| x.0);
        self.set_healthy_order(alive.iter().map(|x| x.1).collect());

        if let Some((rtt, id, name, proto)) = alive.iter().find(|x| x.1 == pref_id) {
            eprintln!(
                "core7 verified preferred node alive: {} ({:?}, tcp_rtt={:.1} ms)",
                name,
                proto,
                rtt.as_secs_f64() * 1000.0
            );
            *self.active.write().unwrap() = (*id, name.clone(), *proto);
            return;
        }
        if let Some((rtt, id, name, proto)) = alive.into_iter().next() {
            eprintln!(
                "core7 boot failover to fastest alive node: {} ({:?}, tcp_rtt={:.1} ms)",
                name,
                proto,
                rtt.as_secs_f64() * 1000.0
            );
            *self.active.write().unwrap() = (id, name, proto);
        }
    }

    async fn warm_carriers_once(&self) -> usize {
        let count = self.mux_warm_carriers.min(6);
        let mut futs = Vec::with_capacity(count);
        let (active_id, _, _) = self.active_node();
        for _ in 0..count {
            let reg = Arc::clone(&self.registry);
            let runtime_gen = Arc::clone(&self.generation);
            let id = active_id;
            futs.push(tokio::spawn(async move {
                reg.warm_session(runtime_gen, id, Duration::from_secs(10)).await
            }));
        }
        let mut ok_count = 0usize;
        for (idx, f) in futs.into_iter().enumerate() {
            match f.await {
                Ok(Ok(outcome)) => {
                    ok_count += 1;
                    eprintln!("core7 warm[{idx}]: {outcome:?}");
                }
                Ok(Err(err)) => eprintln!("core7 warm[{idx}] err: {err:#}"),
                Err(err) => eprintln!("core7 warm[{idx}] join err: {err}"),
            }
        }
        ok_count
    }

    pub async fn warm_carriers(&self) -> Result<()> {
        let _ = self.warm_carriers_once().await;
        Ok(())
    }

    /// Warm Mux.Cool carriers with short backoff retries when boot collides with OxiDNS reload.
    pub async fn warm_carriers_with_retry(&self) {
        let delays = [0u64, 3, 6, 10];
        for (attempt, delay_s) in delays.into_iter().enumerate() {
            if delay_s > 0 {
                eprintln!(
                    "core7 warm retry #{attempt} in {delay_s}s (waiting for DNS/upstream readiness)..."
                );
                tokio::time::sleep(Duration::from_secs(delay_s)).await;
            }
            if self.warm_carriers_once().await > 0 {
                return;
            }
        }
    }
}

/// Run a real high-concurrency SOCKS5 proxy backed by `core7` (`bpf_arena` 4-quadrant
/// kernel health updates + `honk-outbound` Reality/Mux.Cool pool) for head-to-head
/// live traffic benchmarking alongside running `honk-core`.
pub async fn serve_socks5(
    listen: SocketAddr,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, 150_000);

    loop {
        let (stream, _) = listener.accept().await?;
        let arena = Arc::clone(&arena);
        let outbound = Arc::clone(&outbound);
        tokio::spawn(async move {
            if let Err(err) = handle_socks5_client(stream, arena, outbound).await {
                eprintln!("core7 socks5 err: {err:#}");
            }
        });
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    // 1. SOCKS5 greeting
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("unsupported SOCKS version {}", hdr[0]);
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    client.write_all(&[0x05, 0x00]).await?; // NO AUTH

    // 2. SOCKS5 CONNECT request
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        bail!("unsupported SOCKS5 cmd {}", req[1]);
    }

    let (target_addr, target_domain): (SocketAddr, Option<String>) = match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            (SocketAddr::new(IpAddr::V4(ip), port), None)
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut dom = vec![0u8; len[0] as usize];
            client.read_exact(&mut dom).await?;
            let mut pb = [0u8; 2];
            client.read_exact(&mut pb).await?;
            let port = u16::from_be_bytes(pb);
            let domain = String::from_utf8_lossy(&dom).to_string();
            // Dummy target SocketAddr (honk-outbound dials by target_domain when present)
            (
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), port),
                Some(domain),
            )
        }
        0x04 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&b[..16]);
            let ip = Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([b[16], b[17]]);
            (SocketAddr::new(IpAddr::V6(ip), port), None)
        }
        atyp => bail!("unsupported atyp {atyp}"),
    };

    // 3. Dial via honk-outbound (VLESS/VMess Reality + Mux.Cool warm pool!) & update bpf_arena 4Q health
    let t0 = Instant::now();
    let (active_id, _, _) = outbound.active_node();
    let dial_res = outbound
        .registry
        .dial_runtime(
            Arc::clone(&outbound.generation),
            active_id,
            target_addr,
            target_domain.as_deref(),
            Duration::from_secs(10),
        )
        .await;

    let mut remote = match dial_res {
        Ok(ps) => {
            let rtt_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
            arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, rtt_us);
            if let Some(ref dom) = target_domain
                && let IpAddr::V4(v4) = target_addr.ip()
                && !v4.is_unspecified()
            {
                arena.upsert_projection(v4, dom, CORE7_OUT_PROXY_BASE, 0, 0);
            }
            ps.stream
        }
        Err(err) => {
            arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, false, true, true, true, 1, 0);
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    // 4. Reply SOCKS5 success & bidirectional relay
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
    Ok(())
}

/// Extract TLS ClientHello SNI hostname from peeked TCP bytes (for zero-iptables sk_lookup TPROXY).
fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 44 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut pos = 43usize; // 5 (record) + 4 (hs) + 2 (ver) + 32 (random)
    if pos >= buf.len() {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(buf.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let ntype = buf[pos + 2];
            let nlen = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            if ntype == 0 && pos + 5 + nlen <= ext_end {
                return std::str::from_utf8(&buf[pos + 5..pos + 5 + nlen])
                    .ok()
                    .map(|s| s.to_ascii_lowercase());
            }
        }
        pos += elen;
    }
    None
}

/// Real zero-iptables transparent TCP proxy listener driven by Linux 7.x `SEC("sk_lookup")`
/// + `BPF_MAP_TYPE_SOCKMAP` (`bpf_sk_assign`).
///
/// The `std_listener` was created inside the isolated gateway netns (`core7gw`) with
/// `IP_TRANSPARENT`; accepted sockets automatically carry the client's true original
/// destination IP:port in `local_addr()` (`getsockname`), while outbound proxy dials
/// execute in the host netns via `honk-outbound` (`Mux.Cool` warm pool)!
pub async fn serve_transparent_sk_lookup(
    std_listener: std::net::TcpListener,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, 150_000);

    loop {
        let (client, _) = listener.accept().await?;
        let arena = Arc::clone(&arena);
        let outbound = Arc::clone(&outbound);
        tokio::spawn(async move {
            if let Err(err) = handle_tproxy_client(client, arena, outbound).await {
                eprintln!("core7 tproxy err: {err:#}");
            }
        });
    }
}

async fn handle_tproxy_client(
    mut client: TcpStream,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    let _ = client.set_nodelay(true);
    let orig_dst = client.local_addr()?;

    // Peek TLS ClientHello SNI (non-destructive; full ClientHello still forwarded intact)
    let mut peek_buf = [0u8; 1024];
    let sni = match tokio::time::timeout(Duration::from_millis(200), client.peek(&mut peek_buf)).await
    {
        Ok(Ok(n)) if n > 0 => extract_tls_sni(&peek_buf[..n]),
        _ => None,
    };

    let t0 = Instant::now();
    let (active_id, _, _) = outbound.active_node();
    let ps = outbound
        .registry
        .dial_runtime(
            Arc::clone(&outbound.generation),
            active_id,
            orig_dst,
            sni.as_deref(),
            Duration::from_secs(10),
        )
        .await?;
    let rtt_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
    arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, rtt_us);
    if let (Some(dom), IpAddr::V4(v4)) = (sni.as_deref(), orig_dst.ip()) {
        arena.upsert_projection(v4, dom, CORE7_OUT_PROXY_BASE, 0, 0);
    }

    let mut remote = ps.stream;
    outbound.active_conns.fetch_add(1, Ordering::Relaxed);
    outbound.total_conns.fetch_add(1, Ordering::Relaxed);
    if let Ok((up_b, dn_b)) = tokio::io::copy_bidirectional(&mut client, &mut remote).await {
        outbound.tx_bytes.fetch_add(up_b, Ordering::Relaxed);
        outbound.rx_bytes.fetch_add(dn_b, Ordering::Relaxed);
    }
    outbound.active_conns.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

/// Host-originated zero-iptables transparent proxy listener driven by `SEC("cgroup/connect4")`
/// + `SEC("sockops")`.
///
/// Direct-matched flows (e.g. SNI matching `geosite:cn` / `wwa.im`) are spliced in-kernel
/// via `BPF_MAP_TYPE_SOCKHASH` (`sk_skb/stream_verdict`) with ~0% userspace CPU; proxy-bound
/// overseas flows dial the active node via `honk-outbound` (`Mux.Cool` warm pool)!
pub async fn serve_host_cgroup_tproxy(
    listen: SocketAddr,
    bpf: Arc<Core7Bpf>,
    outbound: Arc<Core7Outbound>,
    cn_domains: Arc<CnDomainMatcher>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    bpf.arena
        .set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, 150_000);

    loop {
        let (client, peer) = listener.accept().await?;
        let bpf = Arc::clone(&bpf);
        let outbound = Arc::clone(&outbound);
        let cn = Arc::clone(&cn_domains);
        tokio::spawn(async move {
            let Some((orig_ip, orig_port)) = bpf.pop_orig_dst(peer.port()) else {
                return;
            };
            let orig_dst = SocketAddr::new(IpAddr::V4(orig_ip), orig_port);
            if let Err(err) = handle_gateway_tcp(client, orig_dst, bpf, outbound, cn).await {
                eprintln!("core7 host-gw err ({orig_dst}): {err:#}");
            }
        });
    }
}

/// LAN-forwarded transparent proxy listener (`IP_TRANSPARENT`, `getsockname()` = original dst).
pub async fn serve_lan_transparent(
    std_listener: std::net::TcpListener,
    bpf: Arc<Core7Bpf>,
    outbound: Arc<Core7Outbound>,
    cn_domains: Arc<CnDomainMatcher>,
) -> Result<()> {
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;

    loop {
        let (client, _) = listener.accept().await?;
        let Ok(orig_dst) = client.local_addr() else {
            continue;
        };
        let bpf = Arc::clone(&bpf);
        let outbound = Arc::clone(&outbound);
        let cn = Arc::clone(&cn_domains);
        tokio::spawn(async move {
            if let Err(err) = handle_gateway_tcp(client, orig_dst, bpf, outbound, cn).await {
                eprintln!("core7 lan-gw err ({orig_dst}): {err:#}");
            }
        });
    }
}

async fn handle_gateway_tcp(
    mut client: TcpStream,
    orig_dst: SocketAddr,
    bpf: Arc<Core7Bpf>,
    outbound: Arc<Core7Outbound>,
    cn_domains: Arc<CnDomainMatcher>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    // Peek TLS ClientHello SNI (non-destructive; 4096B handles iOS 18/Chrome post-quantum X25519MLKEM768)
    let mut peek_buf = [0u8; 4096];
    let sni = match tokio::time::timeout(Duration::from_millis(150), client.peek(&mut peek_buf)).await
    {
        Ok(Ok(n)) if n > 0 => extract_tls_sni(&peek_buf[..n]),
        _ => None,
    };

    let is_fake_ip = is_fake_ip_v4(orig_dst.ip());

    // If SNI matches geosite:cn / direct suffix, bypass proxy directly (cache DIRECT in bpf_arena
    // and zero-copy splice via Linux 7.x BPF_MAP_TYPE_SOCKHASH!).
    if let Some(ref dom) = sni
        && cn_domains.matches(dom)
    {
        if !is_fake_ip
            && let IpAddr::V4(v4) = orig_dst.ip()
        {
            bpf.arena.upsert_projection(v4, dom, CORE7_OUT_DIRECT, 0, 0);
        }
        let up = if is_fake_ip {
            TcpStream::connect((dom.as_str(), orig_dst.port())).await?
        } else {
            TcpStream::connect(orig_dst).await?
        };
        let _ = up.set_nodelay(true);
        relay_direct_with_sockhash(client, up, &bpf).await;
        return Ok(());
    }

    if is_fake_ip && sni.is_none() {
        bail!("ignoring unroutable Fake-IP {orig_dst} without SNI");
    }

    // Proxy-bound overseas flow via honk-outbound (spread_sessions pre-warmed carrier pool:
    // 0-RTT warm start + dedicated carrier per active stream + natural TCP backpressure!)
    let (active_id, active_name, _) = outbound.active_node();
    let t0 = Instant::now();
    let (ps, used_name) = match outbound
        .registry
        .dial_runtime(
            Arc::clone(&outbound.generation),
            active_id,
            orig_dst,
            sni.as_deref(),
            Duration::from_secs(8),
        )
        .await
    {
        Ok(ps) => {
            outbound.record_active_dial_success();
            (ps, active_name)
        }
        Err(first_err) => {
            if let Some((fb_id, fb_name)) = outbound.fallback_node_after(active_id) {
                eprintln!(
                    "core7 primary dial failed ({first_err:#}), retrying via fallback node {fb_name}"
                );
                let ps = outbound
                    .registry
                    .dial_runtime(
                        Arc::clone(&outbound.generation),
                        fb_id,
                        orig_dst,
                        sni.as_deref(),
                        Duration::from_secs(8),
                    )
                    .await?;
                let streak = outbound.record_active_dial_failure();
                if streak >= 3
                    && !outbound.is_manual_pinned()
                    && outbound.active_node().0 == active_id
                    && outbound.switch_active_node(&fb_id.to_string())
                {
                    eprintln!(
                        "core7 data-plane fast-failover: {active_name} failed {streak} dials -> switched to {fb_name}"
                    );
                    outbound.destroy_node_sockets(&bpf, active_id);
                    let warm_ob = Arc::clone(&outbound);
                    tokio::spawn(async move {
                        warm_ob.warm_carriers_with_retry().await;
                    });
                }
                (ps, fb_name)
            } else {
                return Err(first_err);
            }
        }
    };
    let rtt_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
    bpf.arena
        .set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, rtt_us);
    if !is_fake_ip
        && let (Some(dom), IpAddr::V4(v4)) = (sni.as_deref(), orig_dst.ip())
    {
        bpf.arena
            .upsert_projection(v4, dom, CORE7_OUT_PROXY_BASE, 0, 0);
    }

    let mut remote = ps.stream;
    outbound.active_conns.fetch_add(1, Ordering::Relaxed);
    outbound.total_conns.fetch_add(1, Ordering::Relaxed);
    match tokio::io::copy_bidirectional(&mut client, &mut remote).await {
        Ok((up_b, dn_b)) => {
            outbound.tx_bytes.fetch_add(up_b, Ordering::Relaxed);
            outbound.rx_bytes.fetch_add(dn_b, Ordering::Relaxed);
        }
        Err(err) => {
            // Suppress routine client-initiated RST / broken pipe (e.g. iOS lock screen or
            // app backgrounding) while still surfacing proxy/carrier/timeout failures.
            let is_routine_client_close = err.get_ref().is_none()
                && matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                );
            if !is_routine_client_close {
                eprintln!(
                    "core7 relay err ({orig_dst} sni={} node={used_name}): {err}",
                    sni.as_deref().unwrap_or("-"),
                );
            }
        }
    }
    outbound.active_conns.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

#[cfg(target_os = "linux")]
struct SpliceGuard<'a> {
    bpf: &'a Core7Bpf,
    fd_a: i32,
    fd_b: i32,
}

#[cfg(target_os = "linux")]
impl Drop for SpliceGuard<'_> {
    fn drop(&mut self) {
        self.bpf.unsplice_pair(self.fd_a, self.fd_b);
    }
}

/// Relay a direct-matched TCP flow in-kernel via `BPF_MAP_TYPE_SOCKHASH` (`sk_skb/stream_verdict`).
///
/// Key ordering guarantee (deadlock-free):
///   1. Drain the already-peeked TLS ClientHello from `client` so its kernel receive queue is empty
///      (and `up`'s receive queue is also empty because ClientHello hasn't been sent yet).
///   2. Attach `(client, up)` to `core7_splice_sockhash`.
///   3. Write the drained ClientHello to `up`; all subsequent bidirectional packets bypass userspace
///      in-kernel while Tokio only sleeps until FIN/RST!
///   4. If `splice_pair` is unavailable, write ClientHello and seamlessly fall back to userspace copy.
#[cfg(target_os = "linux")]
async fn relay_direct_with_sockhash(mut client: TcpStream, mut up: TcpStream, bpf: &Core7Bpf) {
    let mut first_buf = Vec::new();
    let mut drain = [0u8; 4096];
    while first_buf.len() < 16384 {
        match client.try_read(&mut drain) {
            Ok(0) => {
                if first_buf.is_empty() {
                    return;
                }
                break;
            }
            Ok(n) => first_buf.extend_from_slice(&drain[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(_) => return,
        }
    }

    let client_fd = client.as_raw_fd();
    let up_fd = up.as_raw_fd();
    if bpf.splice_pair(client_fd, up_fd).is_err() {
        if !first_buf.is_empty() && up.write_all(&first_buf).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
        return;
    }
    let guard = SpliceGuard {
        bpf,
        fd_a: client_fd,
        fd_b: up_fd,
    };

    if !first_buf.is_empty() && up.write_all(&first_buf).await.is_err() {
        drop(guard);
        return;
    }

    let mut client_eof = false;
    let mut up_eof = false;
    let mut tmp = [0u8; 4096];
    while !(client_eof && up_eof) {
        let half_closed = client_eof || up_eof;
        tokio::select! {
            r = client.readable(), if !client_eof => {
                if r.is_err() {
                    break;
                }
                match client.try_read(&mut tmp) {
                    Ok(0) => {
                        client_eof = true;
                        let _ = up.shutdown().await;
                    }
                    Ok(n) => {
                        if up.write_all(&tmp[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
            r = up.readable(), if !up_eof => {
                if r.is_err() {
                    break;
                }
                match up.try_read(&mut tmp) {
                    Ok(0) => {
                        up_eof = true;
                        let _ = client.shutdown().await;
                    }
                    Ok(n) => {
                        if client.write_all(&tmp[..n]).await.is_err() {
                            break;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(10)), if half_closed => {
                break;
            }
        }
    }
    drop(guard);
}

#[cfg(not(target_os = "linux"))]
async fn relay_direct_with_sockhash(mut client: TcpStream, mut up: TcpStream, _bpf: &Core7Bpf) {
    let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
}

fn is_fake_ip_v4(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
}

//! Outbound engine adapter pairing `honk-config` + `flit-routing::Router` +
//! `flit-lane` (Express + 4 Data TLS 1.3 lanes with per-stream credit flow control
//! and Make-Before-Break rotation) backed by `flit-core`'s Linux eBPF `bpf_arena`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use flit_lane::{LanePoolOptions, LanePoolRegistry, LaneStream};
use flit_routing::{CompiledPredicate, ConnectionInfo, RouteAction, Router};
use honk_config::parser::LoadedConfig;
use honk_config::types::NodeProtocol;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::arena::{ArenaView, CORE7_OUT_PROXY_BASE, DEVICE_MAX};
use crate::contracts::{DeviceFastPathRule, FastPathDecision, FastPathPlan};
use crate::bpf_ffi::Core7Bpf;
use crate::connections::{ConnectionGuard, Connections};
use crate::datapath::qos_classifier::Binding;
use crate::fingerprint::{self, FlowFingerprint};
use crate::geodata::CnDomainMatcher;
use crate::projection::{ProjectionBridge, monotonic_now_ns};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyTcpProfile {
    LossTolerant,
    Configured,
}

static PROXY_TCP_PROFILE: std::sync::OnceLock<ProxyTcpProfile> = std::sync::OnceLock::new();

pub fn init_proxy_tcp_profile(profile: ProxyTcpProfile) -> Result<()> {
    let _ = PROXY_TCP_PROFILE.set(profile);
    Ok(())
}

pub fn proxy_tcp_profile() -> ProxyTcpProfile {
    *PROXY_TCP_PROFILE.get_or_init(|| ProxyTcpProfile::LossTolerant)
}

pub struct FlitGroupManager {
    nodes: HashMap<Uuid, honk_config::node::Node>,
    nodes_by_name: HashMap<String, Uuid>,
    groups: HashMap<String, honk_config::node::Group>,
}

impl FlitGroupManager {
    pub fn new(
        groups: &[honk_config::node::Group],
        nodes: &[honk_config::node::Node],
    ) -> Self {
        let mut node_map = HashMap::with_capacity(nodes.len());
        let mut name_map = HashMap::with_capacity(nodes.len());
        for node in nodes {
            node_map.insert(node.id, node.clone());
            name_map
                .entry(node.name.to_ascii_lowercase())
                .or_insert(node.id);
        }
        let mut group_map: HashMap<String, honk_config::node::Group> = groups
            .iter()
            .map(|g| (g.name.clone(), g.clone()))
            .collect();
        honk_config::group_graph::cut_cycles(&mut group_map);
        Self {
            nodes: node_map,
            nodes_by_name: name_map,
            groups: group_map,
        }
    }

    pub fn select_node(&self, target: &str) -> Option<&honk_config::node::Node> {
        self.resolve_group(target, 0, &mut Vec::new())
    }

    fn find_group(&self, name: &str) -> Option<&honk_config::node::Group> {
        self.groups.get(name).or_else(|| {
            self.groups
                .values()
                .find(|g| g.name.eq_ignore_ascii_case(name))
        })
    }

    fn find_node_by_name(&self, name: &str) -> Option<&honk_config::node::Node> {
        if name.eq_ignore_ascii_case(honk_config::Config::BUILTIN_DIRECT_NODE) {
            static DIRECT: std::sync::LazyLock<honk_config::node::Node> =
                std::sync::LazyLock::new(honk_config::Config::builtin_direct_node);
            return Some(&DIRECT);
        }
        if name.eq_ignore_ascii_case(honk_config::Config::BUILTIN_BLOCK_NODE) {
            static BLOCK: std::sync::LazyLock<honk_config::node::Node> =
                std::sync::LazyLock::new(honk_config::Config::builtin_block_node);
            return Some(&BLOCK);
        }
        self.nodes_by_name
            .get(&name.to_ascii_lowercase())
            .and_then(|id| self.nodes.get(id))
    }

    fn resolve_group<'a>(
        &'a self,
        name: &str,
        depth: usize,
        visited: &mut Vec<&'a str>,
    ) -> Option<&'a honk_config::node::Node> {
        if depth >= 8 {
            return None;
        }
        let group = self.find_group(name)?;
        if visited.contains(&group.name.as_str()) {
            return None;
        }
        visited.push(group.name.as_str());

        let picked = (|| {
            if let Some(def_tag) = group.default.as_deref() {
                if let Some(n) = group
                    .nodes
                    .iter()
                    .filter_map(|id| self.nodes.get(id))
                    .find(|n| n.name.eq_ignore_ascii_case(def_tag))
                {
                    return Some(n);
                }
                if group.groups.iter().any(|g| g.eq_ignore_ascii_case(def_tag))
                    && let Some(n) = self.resolve_group(def_tag, depth + 1, visited)
                {
                    return Some(n);
                }
            }
            if let Some(n) = group
                .nodes
                .iter()
                .filter_map(|id| self.nodes.get(id))
                .find(|n| n.protocol() == NodeProtocol::Flit)
                .or_else(|| group.nodes.iter().find_map(|id| self.nodes.get(id)))
            {
                return Some(n);
            }
            for sub in &group.groups {
                if let Some(n) = self.resolve_group(sub, depth + 1, visited) {
                    return Some(n);
                }
            }
            if let Some(final_out) = group.final_outbound.as_deref() {
                if let Some(n) = self.find_node_by_name(final_out) {
                    return Some(n);
                }
                if let Some(n) = self.resolve_group(final_out, depth + 1, visited) {
                    return Some(n);
                }
            }
            None
        })();

        visited.pop();
        picked
    }
}

pub type CandidateNode = (Uuid, String, NodeProtocol, String, u16);

const MAX_MUX_WARM_CARRIERS: usize = 4;

pub(crate) const BUILTIN_CN_DNS_IPS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(223, 5, 5, 5),
    Ipv4Addr::new(223, 6, 6, 6),
    Ipv4Addr::new(119, 29, 29, 29),
    Ipv4Addr::new(101, 198, 198, 198),
    Ipv4Addr::new(101, 226, 4, 6),
];

fn is_oxidns_process_name(pname: &str) -> bool {
    let low = pname.trim().to_ascii_lowercase();
    low == "oxidns"
        || low == "mosdns"
        || low.starts_with("oxidns-")
        || low.starts_with("mosdns-")
        || low.starts_with("query-recorder")
}

fn is_builtin_cn_dns_ip(ip: Ipv4Addr) -> bool {
    BUILTIN_CN_DNS_IPS.contains(&ip)
}

pub struct PreparedGateway {
    router: Arc<Router>,
    expressions: Vec<String>,
    groups: Arc<FlitGroupManager>,
    generation: Arc<LanePoolRegistry>,
    candidates: Vec<CandidateNode>,
    direct_id: Uuid,
}

fn reconcile_bypass_ip4s(
    old_cands: &[CandidateNode],
    old_proxy_ips: &[Ipv4Addr],
    old_resolved: &HashMap<Uuid, Vec<Ipv4Addr>>,
    new_cands: &[CandidateNode],
) -> (Vec<Ipv4Addr>, HashMap<Uuid, Vec<Ipv4Addr>>, Vec<Ipv4Addr>) {
    use std::collections::BTreeSet;

    let mut new_proxy_ips = Vec::new();
    let mut new_resolved: HashMap<Uuid, Vec<Ipv4Addr>> = HashMap::new();
    let mut new_domain_hosts: HashMap<String, Vec<Uuid>> = HashMap::new();

    for (id, _, _, host, _) in new_cands {
        if let Ok(ip) = host.parse::<Ipv4Addr>() {
            if !new_proxy_ips.contains(&ip) {
                new_proxy_ips.push(ip);
            }
            let entry = new_resolved.entry(*id).or_default();
            if !entry.contains(&ip) {
                entry.push(ip);
            }
        } else {
            new_domain_hosts
                .entry(host.to_ascii_lowercase())
                .or_default()
                .push(*id);
        }
    }

    for (old_id, _, _, old_host, _) in old_cands {
        if old_host.parse::<Ipv4Addr>().is_ok() {
            continue;
        }
        let Some(target_ids) = new_domain_hosts.get(&old_host.to_ascii_lowercase()) else {
            continue;
        };
        let Some(ips) = old_resolved.get(old_id) else {
            continue;
        };
        for target_id in target_ids {
            let entry = new_resolved.entry(*target_id).or_default();
            for &ip in ips {
                if !entry.contains(&ip) {
                    entry.push(ip);
                }
            }
        }
    }

    let old_all: BTreeSet<Ipv4Addr> = old_proxy_ips
        .iter()
        .copied()
        .chain(old_resolved.values().flat_map(|ips| ips.iter().copied()))
        .collect();
    let new_all: BTreeSet<Ipv4Addr> = new_proxy_ips
        .iter()
        .copied()
        .chain(new_resolved.values().flat_map(|ips| ips.iter().copied()))
        .collect();
    let to_remove = old_all.difference(&new_all).copied().collect();

    (new_proxy_ips, new_resolved, to_remove)
}

pub struct Core7Outbound {
    generation: RwLock<Arc<LanePoolRegistry>>,
    active: Arc<RwLock<(Uuid, String, NodeProtocol)>>,
    selector_warm_lock: Arc<tokio::sync::Mutex<()>>,
    healthy_order: RwLock<Vec<Uuid>>,
    pub mux_warm_carriers: usize,
    proxy_server_ips: RwLock<Vec<Ipv4Addr>>,
    candidate_nodes: RwLock<Vec<CandidateNode>>,
    resolved_node_ips: RwLock<HashMap<Uuid, Vec<Ipv4Addr>>>,
    active_dial_fail_streak: AtomicU32,
    manual_pinned: AtomicBool,
    on_dataplane_failover: RwLock<Option<Arc<dyn Fn(Uuid, Uuid) + Send + Sync>>>,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub direct_tx_bytes: AtomicU64,
    pub direct_rx_bytes: AtomicU64,
    pub active_conns: AtomicU64,
    pub total_conns: AtomicU64,
    pub connections: Connections,
    router: RwLock<Option<Arc<Router>>>,
    rule_expressions: RwLock<Vec<String>>,
    groups: RwLock<Arc<FlitGroupManager>>,
    mode: AtomicU32,
    config_gen: AtomicU64,
    arp_cache: Mutex<(Instant, HashMap<Ipv4Addr, String>)>,
    uring_pool: RwLock<Option<Arc<crate::datapath::uring_relay::Core7UringPool>>>,
}

impl Core7Outbound {
    pub fn load_from_dae(config_path: &Path, preferred_node: Option<&str>) -> Result<Self> {
        let config = honk_config::parser::parse_dae_config_file(config_path)
            .with_context(|| format!("parse {}", config_path.display()))?;
        Self::from_config(config, config_path, preferred_node, false)
    }

    pub async fn load_gateway_config(
        config_path: &Path,
        preferred_node: Option<&str>,
    ) -> Result<Self> {
        let mut config = honk_config::parser::parse_dae_config_file(config_path)
            .with_context(|| format!("parse {}", config_path.display()))?;
        crate::providers::populate(&mut config).await;
        Self::from_config(config, config_path, preferred_node, true)
    }

    pub async fn prepare_gateway(LoadedConfig { mut config, sources }: LoadedConfig) -> Result<PreparedGateway> {
        crate::providers::populate(&mut config).await;
        config.ensure_builtin_nodes();

        let mut expressions =
            extract_routing_expressions(sources.iter().map(|source| source.content.as_ref()));
        canonicalize_device_routing_rules(&mut config.routing.rules, &mut expressions);

        let direct_id = config
            .nodes
            .iter()
            .find(|n| n.protocol() == NodeProtocol::Direct)
            .map(|n| n.id)
            .unwrap_or_else(Uuid::nil);

        let candidates: Vec<_> = config
            .nodes
            .iter()
            .filter(|n| !matches!(n.protocol(), NodeProtocol::Direct | NodeProtocol::Block))
            .map(|n| (n.id, n.name.clone(), n.protocol(), n.host.clone(), n.port))
            .collect();

        let (reg, skipped) =
            LanePoolRegistry::from_honk_nodes(&config.nodes, LanePoolOptions::default());
        for warn in skipped {
            eprintln!("flit-core: {warn}");
        }

        Ok(PreparedGateway {
            router: Arc::new(Router::from_config(&config.routing).context("compile routing rules")?),
            expressions,
            groups: Arc::new(FlitGroupManager::new(&config.groups, &config.nodes)),
            generation: Arc::new(reg),
            candidates,
            direct_id,
        })
    }

    /// Publish a validated generation, preserving the selected node when it is still present.
    pub fn apply_gateway(&self, prepared: PreparedGateway, bpf: Option<&Core7Bpf>) -> usize {
        let rule_count = prepared.router.route_count();
        let node_count = prepared.candidates.len();
        #[cfg(target_os = "linux")]
        if let Some(bpf) = bpf {
            for (_, _, _, host, _) in &prepared.candidates {
                if let Ok(ip) = host.parse::<Ipv4Addr>() {
                    let _ = bpf.add_bypass_ip4(ip);
                }
            }
        }

        *self.router.write().unwrap() = Some(prepared.router);
        *self.rule_expressions.write().unwrap() = prepared.expressions;
        *self.groups.write().unwrap() = prepared.groups;
        // Hold candidate_nodes -> active -> proxy_server_ips -> resolved_node_ips
        // in a fixed order so concurrent manual switches or DNS resolutions stay consistent.
        let (old_gen, stale_bypass_ips) = {
            let mut cands = self.candidate_nodes.write().unwrap();
            let mut active = self.active.write().unwrap();
            let mut proxy_ips = self.proxy_server_ips.write().unwrap();
            let mut resolved_ips = self.resolved_node_ips.write().unwrap();
            let (new_proxy_ips, new_resolved, stale_bypass_ips) =
                reconcile_bypass_ip4s(&cands, &proxy_ips, &resolved_ips, &prepared.candidates);
            *proxy_ips = new_proxy_ips;
            *resolved_ips = new_resolved;
            let cur_name = active.1.clone();
            let next_active = if prepared.candidates.is_empty() {
                (prepared.direct_id, "direct".to_string(), NodeProtocol::Direct)
            } else {
                prepared
                    .candidates
                    .iter()
                    .find(|(_, name, _, _, _)| name.eq_ignore_ascii_case(&cur_name))
                    .or_else(|| {
                        prepared
                            .candidates
                            .iter()
                            .find(|(_, _, proto, _, _)| *proto == NodeProtocol::Flit)
                    })
                    .or_else(|| prepared.candidates.first())
                    .map(|(id, name, proto, _, _)| (*id, name.clone(), *proto))
                    .unwrap()
            };
            let old_gen = std::mem::replace(
                &mut *self.generation.write().unwrap(),
                prepared.generation,
            );
            *cands = prepared.candidates;
            *active = next_active;
            (old_gen, stale_bypass_ips)
        };
        #[cfg(target_os = "linux")]
        if let Some(bpf) = bpf {
            for ip in stale_bypass_ips {
                let _ = bpf.del_bypass_ip4(ip);
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = (bpf, stale_bypass_ips);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                old_gen.retire_all().await;
            });
        }
        let gen_num = self.config_gen.fetch_add(1, Ordering::AcqRel) + 1;
        eprintln!("flit-core hot-reloaded config ({rule_count} rules, {node_count} nodes, gen={gen_num})");
        rule_count
    }

    fn from_config(
        mut config: honk_config::Config,
        config_path: &Path,
        preferred_node: Option<&str>,
        route: bool,
    ) -> Result<Self> {
        config.ensure_builtin_nodes();

        let mux_warm = config.global.mux_warm_carriers.clamp(1, MAX_MUX_WARM_CARRIERS);

        let proxy_nodes: Vec<_> = config
            .nodes
            .iter()
            .filter(|n| !matches!(n.protocol(), NodeProtocol::Direct | NodeProtocol::Block))
            .collect();
        let (selected_id, selected_name, selected_proto) = if proxy_nodes.is_empty() {
            if let Some(name) = preferred_node {
                bail!("node '{name}' not found in {}", config_path.display());
            }
            let direct_id = config
                .nodes
                .iter()
                .find(|n| n.protocol() == NodeProtocol::Direct)
                .map(|n| n.id)
                .unwrap_or_else(Uuid::nil);
            eprintln!(
                "flit-core standby direct mode: no proxy nodes configured yet (add nodes via panel)"
            );
            (direct_id, "direct".to_string(), NodeProtocol::Direct)
        } else if let Some(name) = preferred_node {
            let n = proxy_nodes
                .iter()
                .copied()
                .find(|n| n.name.eq_ignore_ascii_case(name))
                .with_context(|| format!("node '{name}' not found in {}", config_path.display()))?;
            (n.id, n.name.clone(), n.protocol())
        } else {
            let n = proxy_nodes
                .iter()
                .copied()
                .find(|n| n.protocol() == NodeProtocol::Flit)
                .or_else(|| proxy_nodes.iter().copied().find(|n| n.name == "bwg_vless"))
                .or_else(|| proxy_nodes.iter().copied().find(|n| n.name == "dmit"))
                .unwrap_or(proxy_nodes[0]);
            (n.id, n.name.clone(), n.protocol())
        };

        let (reg, skipped) =
            LanePoolRegistry::from_honk_nodes(&config.nodes, LanePoolOptions::default());
        for warn in skipped {
            eprintln!("flit-core: {warn}");
        }
        let generation = Arc::new(reg);
        let mut rule_expressions = if route {
            let files = flit_config::ConfigFiles::open(config_path)?.load()?.sources;
            extract_routing_expressions(files.iter().map(|source| source.content.as_ref()))
        } else {
            Vec::new()
        };
        if route {
            canonicalize_device_routing_rules(&mut config.routing.rules, &mut rule_expressions);
        }
        let router = route
            .then(|| Router::from_config(&config.routing).map(Arc::new))
            .transpose()?;
        let groups = Arc::new(FlitGroupManager::new(&config.groups, &config.nodes));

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

        let initial_healthy = if proxy_nodes.is_empty() {
            Vec::new()
        } else {
            vec![selected_id]
        };

        Ok(Self {
            generation: RwLock::new(generation),
            active: Arc::new(RwLock::new((selected_id, selected_name, selected_proto))),
            selector_warm_lock: Arc::new(tokio::sync::Mutex::new(())),
            healthy_order: RwLock::new(initial_healthy),
            mux_warm_carriers: mux_warm,
            proxy_server_ips: RwLock::new(proxy_server_ips),
            candidate_nodes: RwLock::new(candidate_nodes),
            resolved_node_ips: RwLock::new(resolved_node_ips),
            active_dial_fail_streak: AtomicU32::new(0),
            manual_pinned: AtomicBool::new(false),
            on_dataplane_failover: RwLock::new(None),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            direct_tx_bytes: AtomicU64::new(0),
            direct_rx_bytes: AtomicU64::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            connections: Connections::default(),
            router: RwLock::new(router),
            rule_expressions: RwLock::new(rule_expressions),
            groups: RwLock::new(groups),
            mode: AtomicU32::new(0),
            config_gen: AtomicU64::new(1),
            arp_cache: Mutex::new((Instant::now() - Duration::from_secs(60), HashMap::new())),
            uring_pool: RwLock::new(None),
        })
    }

    pub fn set_uring_pool(&self, pool: Arc<crate::datapath::uring_relay::Core7UringPool>) {
        *self.uring_pool.write().unwrap() = Some(pool);
    }

    pub fn uring_pool(&self) -> Option<Arc<crate::datapath::uring_relay::Core7UringPool>> {
        self.uring_pool.read().unwrap().clone()
    }

    pub fn current_generation(&self) -> Arc<LanePoolRegistry> {
        Arc::clone(&self.generation.read().unwrap())
    }

    pub fn candidate_nodes_snapshot(&self) -> Vec<CandidateNode> {
        self.candidate_nodes.read().unwrap().clone()
    }

    pub fn proxy_server_ips_snapshot(&self) -> Vec<Ipv4Addr> {
        self.proxy_server_ips.read().unwrap().clone()
    }

    pub fn total_nodes(&self) -> usize {
        self.candidate_nodes.read().unwrap().len()
    }

    pub fn config_generation(&self) -> u64 {
        self.config_gen.load(Ordering::Acquire)
    }

    pub fn has_router(&self) -> bool {
        self.router.read().unwrap().is_some() || self.mode.load(Ordering::Acquire) != 0
    }

    pub fn userspace_policy(&self) -> FastPathPlan {
        let guard = self.router.read().unwrap();
        let exprs = self.rule_expressions.read().unwrap();
        let mode = self.mode.load(Ordering::Acquire);
        compile_fast_path(guard.as_deref(), &exprs, mode, self.config_generation())
    }

    pub fn compiled_rules_snapshot(&self) -> (Vec<(u32, String, String, bool)>, Option<RouteAction>) {
        let guard = self.router.read().unwrap();
        let exprs = self.rule_expressions.read().unwrap();
        match guard.as_ref() {
            Some(router) => {
                let rows = router
                    .compiled_routes()
                    .iter()
                    .enumerate()
                    .map(|(idx, r)| {
                        let expr = exprs
                            .get(idx)
                            .cloned()
                            .filter(|e| !e.is_empty())
                            .or_else(|| (!r.expression.is_empty()).then(|| r.expression.clone()))
                            .unwrap_or_else(|| r.name.clone());
                        (r.id, expr, r.action.outbound.clone(), r.action.must)
                    })
                    .collect();
                (rows, Some(router.fallback().clone()))
            }
            None => (Vec::new(), None),
        }
    }

    pub fn set_routing_mode(&self, mode: &str) {
        let m = match mode {
            "direct" => 1,
            "global" => 2,
            _ => 0,
        };
        self.mode.store(m, Ordering::Release);
        self.config_gen.fetch_add(1, Ordering::AcqRel);
    }

    pub fn is_proxy_server_ip(&self, v4: Ipv4Addr) -> bool {
        self.proxy_server_ips.read().unwrap().contains(&v4)
            || self
                .resolved_node_ips
                .read()
                .unwrap()
                .values()
                .any(|ips| ips.contains(&v4))
    }

    pub fn route(&self, flow: &ConnectionInfo) -> (String, String, Option<u32>) {
        if let Some(pname) = flow.process_name.as_deref() {
            if is_oxidns_process_name(pname) {
                if flow.dst_port == 53 {
                    return ("direct".to_string(), "builtin:oxidns_dns".to_string(), None);
                }
                if let IpAddr::V4(v4) = flow.dst_ip.to_canonical()
                    && is_builtin_cn_dns_ip(v4)
                {
                    return (
                        "direct".to_string(),
                        "builtin:oxidns_cn_doh".to_string(),
                        None,
                    );
                }
            }
            if pname.eq_ignore_ascii_case("nexttrace") {
                return ("direct".to_string(), "builtin:nexttrace".to_string(), None);
            }
        }
        if is_builtin_direct_ip(flow.dst_ip) {
            return ("direct".to_string(), "builtin:private_ip".to_string(), None);
        }
        if let IpAddr::V4(v4) = flow.dst_ip.to_canonical()
            && self.is_proxy_server_ip(v4)
        {
            return ("direct".to_string(), "builtin:proxy_server_ip".to_string(), None);
        }

        let router_opt = self.router.read().unwrap().clone();
        let mode = self.mode.load(Ordering::Acquire);
        let decision = router_opt.as_ref().map(|router| {
            let (action, hit) = router.route_action(flow);
            let rule_expr = hit
                .map(|m| {
                    let exprs = self.rule_expressions.read().unwrap();
                    exprs
                        .get(m.rule_id as usize)
                        .cloned()
                        .filter(|e| !e.is_empty())
                        .or_else(|| {
                            router
                                .compiled_routes()
                                .get(m.rule_id as usize)
                                .map(|r| r.expression.clone())
                                .filter(|e| !e.is_empty())
                        })
                        .unwrap_or_else(|| m.rule_name.to_string())
                })
                .unwrap_or_else(|| "fallback".to_string());
            (action.clone(), rule_expr)
        });

        match mode {
            1 => return ("direct".to_string(), "全部直连".to_string(), None),
            2 if decision.as_ref().is_none_or(|(action, _)| !action.must) => {
                return ("Proxy".to_string(), "全局代理".to_string(), None);
            }
            _ => {}
        }

        match decision {
            Some((action, rule_expr)) => (
                action.outbound,
                rule_expr,
                action.mark.map(|m| m.get()),
            ),
            None => ("Proxy".to_string(), "fallback".to_string(), None),
        }
    }

    pub fn route_node(&self, target: &str) -> Option<(Uuid, String, NodeProtocol)> {
        if target.eq_ignore_ascii_case("Proxy") {
            return Some(self.active_node());
        }
        let groups = Arc::clone(&self.groups.read().unwrap());
        if let Some(node) = groups.select_node(target) {
            return Some((node.id, node.name.clone(), node.protocol()));
        }
        let cands = self.candidate_nodes.read().unwrap();
        cands
            .iter()
            .find(|(_, name, _, _, _)| name.eq_ignore_ascii_case(target))
            .map(|(id, name, proto, _, _)| (*id, name.clone(), *proto))
    }

    pub fn peek_route_node(&self, target: &str) -> Option<(Uuid, String, NodeProtocol)> {
        self.route_node(target)
    }

    /// Resolve LAN client L2 MAC & DSCP: primary source is eBPF `flit_src_l2`, with a
    /// 5-second cached `/proc/net/arp` fallback so first-packet flows also match `mac(...)`.
    pub fn resolve_lan_mac(&self, ip: IpAddr, bpf: &Core7Bpf) -> (Option<String>, Option<u8>) {
        if let Some((mac, dscp)) = bpf.lan_metadata(ip) {
            return (Some(mac), Some(dscp));
        }
        let IpAddr::V4(ip) = ip else { return (None, None); };
        let mut cache = self.arp_cache.lock().unwrap();
        if cache.0.elapsed() > Duration::from_secs(5) {
            let mut next = HashMap::new();
            if let Ok(raw) = std::fs::read_to_string("/proc/net/arp") {
                for line in raw.lines().skip(1) {
                    let mut cols = line.split_whitespace();
                    let Some(ip_s) = cols.next() else { continue };
                    let _hw = cols.next();
                    let _flags = cols.next();
                    let Some(mac_s) = cols.next() else { continue };
                    if mac_s == "00:00:00:00:00:00" || mac_s.len() != 17 {
                        continue;
                    }
                    if let Ok(parsed_ip) = ip_s.parse::<Ipv4Addr>() {
                        next.insert(parsed_ip, mac_s.to_ascii_lowercase());
                    }
                }
            }
            cache.0 = Instant::now();
            cache.1 = next;
        }
        (cache.1.get(&ip).cloned(), None)
    }

    pub fn active_node(&self) -> (Uuid, String, NodeProtocol) {
        self.active.read().unwrap().clone()
    }

    pub fn set_healthy_order(&self, ids: Vec<Uuid>) {
        *self.healthy_order.write().unwrap() = ids;
    }

    pub fn fallback_candidates_after(&self, failed_id: Uuid) -> Vec<(Uuid, String)> {
        let healthy = self.healthy_order.read().unwrap().clone();
        let cands = self.candidate_nodes.read().unwrap();
        let mut ordered = Vec::with_capacity(cands.len());
        for id in healthy.iter() {
            if *id != failed_id
                && let Some((_, name, _, _, _)) = cands.iter().find(|(cid, _, _, _, _)| cid == id)
            {
                ordered.push((*id, name.clone()));
            }
        }
        for (cid, name, _, _, _) in cands.iter() {
            if *cid != failed_id && !ordered.iter().any(|(id, _)| id == cid) {
                ordered.push((*cid, name.clone()));
            }
        }
        ordered
    }

    pub fn fallback_node_after(&self, failed_id: Uuid) -> Option<(Uuid, String)> {
        self.fallback_candidates_after(failed_id).into_iter().next()
    }

    pub fn switch_active_node(&self, id_or_name: &str) -> bool {
        let needle = id_or_name.trim();
        if needle.is_empty() {
            return false;
        }
        let cands = self.candidate_nodes.read().unwrap();
        for (id, name, proto, _, _) in cands.iter() {
            if id.to_string().eq_ignore_ascii_case(needle) || name.eq_ignore_ascii_case(needle) {
                let prev_id = {
                    let mut active = self.active.write().unwrap();
                    let prev = active.0;
                    *active = (*id, name.clone(), *proto);
                    prev
                };
                self.active_dial_fail_streak.store(0, Ordering::Relaxed);
                if prev_id != *id
                    && let Some(old_pool) = self.current_generation().get(&prev_id).cloned()
                    && let Ok(handle) = tokio::runtime::Handle::try_current()
                {
                    let active_ref = Arc::clone(&self.active);
                    let warm_lock = Arc::clone(&self.selector_warm_lock);
                    handle.spawn(async move {
                        let _guard = warm_lock.lock().await;
                        // Abort stale deselection if the node became active again before this task ran.
                        if active_ref.read().unwrap().0 == prev_id {
                            return;
                        }
                        old_pool.release_warm().await;
                    });
                }
                eprintln!("flit-core live switched active node -> {name} ({proto:?})");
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

    pub fn set_on_dataplane_failover<F>(&self, cb: F)
    where
        F: Fn(Uuid, Uuid) + Send + Sync + 'static,
    {
        *self.on_dataplane_failover.write().unwrap() = Some(Arc::new(cb));
    }

    fn notify_dataplane_failover(&self, old_id: Uuid, new_id: Uuid) {
        let cb = self.on_dataplane_failover.read().unwrap().clone();
        if let Some(cb) = cb {
            cb(old_id, new_id);
        }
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

    pub fn active_dial_fail_streak(&self) -> u32 {
        self.active_dial_fail_streak.load(Ordering::Relaxed)
    }

    pub fn active_node_server_ips(&self) -> (Uuid, Vec<Ipv4Addr>) {
        let (active_id, _, _) = self.active_node();
        let mut ips: Vec<Ipv4Addr> = self
            .resolved_node_ips
            .read()
            .unwrap()
            .get(&active_id)
            .cloned()
            .unwrap_or_default();
        if let Some((_, _, _, host, _)) = self
            .candidate_nodes
            .read()
            .unwrap()
            .iter()
            .find(|(cid, _, _, _, _)| *cid == active_id)
            && let Ok(lit) = host.parse::<Ipv4Addr>()
            && !ips.contains(&lit)
        {
            ips.push(lit);
        }
        (active_id, ips)
    }

    /// Graceful active-node failover triggered by sustained kernel `sockops` carrier degradation.
    /// Does NOT force-reset still-flowing sockets with `bpf_sock_destroy` (preserves video buffers).
    pub fn failover_from_degraded(&self, degraded_id: Uuid) -> Option<(Uuid, String)> {
        if self.is_manual_pinned() || self.active_node().0 != degraded_id {
            return None;
        }
        let (fb_id, fb_name) = self.fallback_node_after(degraded_id)?;
        if !self.switch_active_node(&fb_id.to_string()) {
            return None;
        }
        self.notify_dataplane_failover(degraded_id, fb_id);
        eprintln!(
            "flit-core kernel sockops failover: node {degraded_id} carriers degraded -> switched to {fb_name} (300s backoff)"
        );
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let warm_reg = self.current_generation();
            let active = Arc::clone(&self.active);
            let lock = Arc::clone(&self.selector_warm_lock);
            handle.spawn(async move {
                let _g = lock.lock().await;
                if active.read().unwrap().0 == fb_id {
                    let _ = warm_reg.warm_node(fb_id, Duration::from_secs(10)).await;
                }
            });
        }
        Some((fb_id, fb_name))
    }

    pub fn is_node_used_by_non_proxy_group(&self, node_id: Uuid) -> bool {
        let node_name = self
            .candidate_nodes
            .read()
            .unwrap()
            .iter()
            .find(|(cid, _, _, _, _)| *cid == node_id)
            .map(|(_, name, _, _, _)| name.clone());
        let router_opt = self.router.read().unwrap().clone();
        let Some(router) = router_opt else {
            return false;
        };
        let check_outbound = |outbound: &str| -> bool {
            let low = outbound.to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "proxy" | "direct" | "block" | "reject" | "reject_rst" | "reject_icmp"
            ) || low.starts_with("reject(")
            {
                return false;
            }
            if let Some(name) = node_name.as_deref()
                && (outbound.eq_ignore_ascii_case(name)
                    || outbound.eq_ignore_ascii_case(&format!("G_{name}")))
            {
                return true;
            }
            self.peek_route_node(outbound)
                .is_some_and(|(id, _, _)| id == node_id)
        };
        if check_outbound(&router.fallback().outbound) {
            return true;
        }
        router
            .compiled_routes()
            .iter()
            .any(|r| check_outbound(&r.action.outbound))
    }

    /// Cancel active TCP/UDP flows bound to the shared `"Proxy"` selector while
    /// preserving `direct` and dedicated `G_*` per-device flows.
    pub fn close_active_proxy_flows(&self) -> usize {
        self.connections.close_by_outbound("Proxy")
    }

    /// Re-evaluate active TCP/UDP flows against the newly reloaded `Router` and
    /// cancel only flows whose target outbound or resolved leaf node changed.
    pub fn close_stale_flows_after_reload(&self) -> usize {
        if !self.has_router() {
            return 0;
        }
        self.connections.close_where(|info, old_outbound, old_chain| {
            let (new_target, _, _) = self.route(info);
            if !old_outbound.eq_ignore_ascii_case(&new_target) {
                return true;
            }
            let new_low = new_target.to_ascii_lowercase();
            if matches!(
                new_low.as_str(),
                "direct" | "block" | "reject" | "reject_rst" | "reject_icmp"
            ) || new_low.starts_with("reject(")
            {
                return false;
            }
            if let Some((_, new_leaf, _)) = self.peek_route_node(&new_target)
                && let Some(old_leaf) = old_chain.last()
                && !old_leaf.eq_ignore_ascii_case(&new_leaf)
            {
                return true;
            }
            false
        })
    }

    pub fn destroy_node_sockets(&self, bpf: &Core7Bpf, node_id: Uuid) -> usize {
        let cand = self
            .candidate_nodes
            .read()
            .unwrap()
            .iter()
            .find(|(cid, _, _, _, _)| *cid == node_id)
            .cloned();
        let Some((_, name, _, host, port)) = cand else {
            return 0;
        };
        if port == 0 {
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
            match bpf.destroy_tcp_sockets(port, ip4_be, 0) {
                Ok(()) => {
                    destroyed_targets += 1;
                    eprintln!(
                        "flit-core bpf_sock_destroy: reset stale TCP sockets for node={name} ({ip}:{port})"
                    );
                }
                Err(err) => {
                    eprintln!(
                        "flit-core bpf_sock_destroy err for node={name} ({ip}:{port}): {err:#}"
                    );
                }
            }
        }
        destroyed_targets
    }

    pub fn traffic_snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.tx_bytes.load(Ordering::Relaxed) + self.direct_tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed) + self.direct_rx_bytes.load(Ordering::Relaxed),
            self.active_conns.load(Ordering::Relaxed) + self.connections.active.load(Ordering::Relaxed),
            self.total_conns.load(Ordering::Relaxed) + self.connections.total.load(Ordering::Relaxed),
        )
    }

    pub fn proxy_traffic_snapshot(&self) -> (u64, u64, u64, u64) {
        let total_active = self.connections.active.load(Ordering::Relaxed);
        let direct_active = self.connections.active_direct.load(Ordering::Relaxed);
        let total_all = self.connections.total.load(Ordering::Relaxed);
        let direct_all = self.connections.total_direct.load(Ordering::Relaxed);
        (
            self.tx_bytes.load(Ordering::Relaxed),
            self.rx_bytes.load(Ordering::Relaxed),
            self.active_conns.load(Ordering::Relaxed) + total_active.saturating_sub(direct_active),
            self.total_conns.load(Ordering::Relaxed) + total_all.saturating_sub(direct_all),
        )
    }

    pub fn direct_traffic_snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.direct_tx_bytes.load(Ordering::Relaxed),
            self.direct_rx_bytes.load(Ordering::Relaxed),
            self.connections.active_direct.load(Ordering::Relaxed),
            self.connections.total_direct.load(Ordering::Relaxed),
        )
    }

    pub async fn auto_select_alive(&mut self) {
        let snapshots = self.candidate_nodes_snapshot();
        if snapshots.is_empty() {
            self.set_healthy_order(Vec::new());
            return;
        }
        let (pref_id, _, _) = self.active_node();
        let gen_reg = self.current_generation();
        let has_domain_candidate = snapshots
            .iter()
            .any(|(_, _, _, host, _)| host.trim().trim_matches(['[', ']']).parse::<IpAddr>().is_err());
        let mut alive: Vec<(Duration, Uuid, String, NodeProtocol)> = Vec::new();
        for attempt in 0..2 {
            let mut futs = Vec::new();
            for (id, name, proto, host, port) in snapshots.clone() {
                let reg = Arc::clone(&gen_reg);
                futs.push(tokio::spawn(async move {
                    if !reg.contains(&id) {
                        return (false, Duration::ZERO, id, name, proto);
                    }
                    if proto == NodeProtocol::Hysteria2 {
                        return match reg.probe_ping(id, Duration::from_millis(1800)).await {
                            Ok(rtt) => (true, rtt, id, name, proto),
                            Err(_) => (false, Duration::ZERO, id, name, proto),
                        };
                    }
                    let t0 = Instant::now();
                    let bare = host.trim().trim_matches(['[', ']']);
                    let addr_str = if bare.contains(':') {
                        format!("[{bare}]:{port}")
                    } else {
                        format!("{bare}:{port}")
                    };
                    let timeout = Duration::from_millis(1500);
                    let ok = tokio::time::timeout(timeout, TcpStream::connect(&addr_str))
                        .await
                        .is_ok_and(|r| r.is_ok());
                    (ok, t0.elapsed(), id, name, proto)
                }));
            }
            alive.clear();
            for f in futs {
                if let Ok((true, rtt, id, name, proto)) = f.await {
                    alive.push((rtt, id, name, proto));
                }
            }
            if !alive.is_empty() || !has_domain_candidate || attempt > 0 {
                break;
            }
            // Wait briefly for co-started local DNS (OxiDNS) to finish binding :53 on cold boot.
            tokio::time::sleep(Duration::from_millis(1200)).await;
        }
        alive.sort_by_key(|x| x.0);
        self.set_healthy_order(alive.iter().map(|x| x.1).collect());

        if self.is_manual_pinned() {
            if let Some((rtt, id, name, proto)) = alive.iter().find(|x| x.1 == pref_id) {
                eprintln!(
                    "flit-core verified pinned node alive: {} ({:?}, tcp_rtt={:.1} ms)",
                    name,
                    proto,
                    rtt.as_secs_f64() * 1000.0
                );
                *self.active.write().unwrap() = (*id, name.clone(), *proto);
            } else {
                let (_, pinned_name, pinned_proto) = self.active_node();
                eprintln!(
                    "flit-core keeping manually pinned node despite boot probe miss: {} ({:?})",
                    pinned_name, pinned_proto
                );
            }
            return;
        }
        if let Some((rtt, id, name, proto)) = alive.into_iter().next() {
            eprintln!(
                "flit-core boot auto-selected fastest alive node: {} ({:?}, tcp_rtt={:.1} ms)",
                name,
                proto,
                rtt.as_secs_f64() * 1000.0
            );
            *self.active.write().unwrap() = (id, name, proto);
        }
    }

    pub fn warm_pool_snapshot(&self) -> (usize, usize, usize, usize, u64, &'static str, Option<u32>) {
        let (active_id, _, _) = self.active_node();
        let gen_reg = self.current_generation();
        if let Some(pool) = gen_reg.get(&active_id) {
            let st = pool.stats();
            return (
                st.floor,
                st.live,
                st.idle,
                st.busy,
                st.rotations,
                "flit-lane",
                st.ewma_rtt_ms,
            );
        }
        if let Some(leg) = gen_reg.get_legacy(&active_id) {
            let st = leg.stats();
            return (
                st.floor,
                st.live,
                st.idle,
                st.busy,
                st.rotations,
                "flit-legacy",
                st.ewma_rtt_ms,
            );
        }
        (0, 0, 0, 0, 0, "direct", None)
    }

    pub fn hint_overseas_activity(&self) {
        let (active_id, _, _) = self.active_node();
        if let Some(pool) = self.current_generation().get(&active_id) {
            pool.hint_replenish();
        }
    }

    async fn warm_carriers_once(&self) -> usize {
        let _guard = self.selector_warm_lock.lock().await;
        let (active_id, active_name, active_proto) = self.active_node();
        if matches!(active_proto, NodeProtocol::Direct | NodeProtocol::Block) {
            return 1;
        }
        let gen_reg = self.current_generation();
        if let Some(pool) = gen_reg.get(&active_id).cloned() {
            let max_lanes = pool.config().lanes;
            let st = pool.stats();
            if st.live >= st.floor {
                return st.live;
            }
            let res = pool.warm_all(Duration::from_secs(10)).await;
            if self.active_node().0 != active_id {
                pool.release_warm().await;
            }
            return match res {
                Ok(live_lanes) => {
                    eprintln!(
                        "flit-core warm({active_name}, lanes={live_lanes}/{max_lanes}, floor={}): ready",
                        st.floor
                    );
                    live_lanes
                }
                Err(err) => {
                    eprintln!(
                        "flit-core warm({active_name}, floor={}, max={max_lanes}) err: {err:#}",
                        st.floor
                    );
                    0
                }
            };
        }
        if let Some(leg) = gen_reg.get_legacy(&active_id).cloned() {
            return match leg.probe_ping(Duration::from_secs(5)).await {
                Ok(rtt) => {
                    eprintln!(
                        "flit-core warm({active_name}, legacy={:?}, rtt={:.1}ms): ready",
                        leg.protocol(),
                        rtt.as_secs_f64() * 1000.0
                    );
                    1
                }
                Err(err) => {
                    eprintln!("flit-core warm({active_name}, legacy={:?}) err: {err:#}", leg.protocol());
                    0
                }
            };
        }
        0
    }

    pub async fn warm_carriers(&self) -> Result<()> {
        let _ = self.warm_carriers_once().await;
        Ok(())
    }

    pub async fn warm_carriers_with_retry(&self) {
        let delays = [0u64, 1, 2, 4, 8];
        for (attempt, delay_s) in delays.into_iter().enumerate() {
            if delay_s > 0 {
                eprintln!(
                    "flit-core warm retry #{attempt} in {delay_s}s (waiting for DNS/upstream readiness)..."
                );
                tokio::time::sleep(Duration::from_secs(delay_s)).await;
            }
            if self.warm_carriers_once().await > 0 {
                return;
            }
        }
    }
}

pub async fn serve_socks5(
    listen: SocketAddr,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, 150_000);

    let mut last_warn = None;
    loop {
        let (stream, _) = crate::accept_tcp_resilient(&listener, "socks5", &mut last_warn).await?;
        let arena = Arc::clone(&arena);
        let outbound = Arc::clone(&outbound);
        tokio::spawn(async move {
            if let Err(err) = handle_socks5_client(stream, arena, outbound).await {
                eprintln!("flit-core socks5 err: {err:#}");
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

    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        bail!("unsupported SOCKS version {}", hdr[0]);
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    client.write_all(&[0x05, 0x00]).await?;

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

    let t0 = Instant::now();
    let (active_id, _, _) = outbound.active_node();
    let dial_res = outbound
        .current_generation()
        .dial_tcp(
            active_id,
            target_addr,
            target_domain.as_deref(),
            Duration::from_secs(10),
        )
        .await;

    let ps = match dial_res {
        Ok(ps) => {
            let rtt_us = t0.elapsed().as_micros().min(u32::MAX as u128) as u32;
            arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, rtt_us);
            if let Some(ref dom) = target_domain
                && let IpAddr::V4(v4) = target_addr.ip()
                && !v4.is_unspecified()
            {
                arena.upsert_projection(v4, dom, CORE7_OUT_PROXY_BASE, 0, 0);
            }
            ps
        }
        Err(err) => {
            arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, false, true, true, true, 1, 0);
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    relay_proxy_listener(client, ps, target_addr, target_domain, &outbound).await
}

fn http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let mut headers = text.split("\r\n");
    if !headers.next()?.contains(" HTTP/1.") {
        return None;
    }
    let value = headers.take_while(|line| !line.is_empty()).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then_some(value.trim())
    })?;
    let domain = value.rsplit_once(':').map_or(value, |(name, port)| {
        if port.parse::<u16>().is_ok() { name } else { value }
    });
    (!domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')))
        .then(|| domain.to_ascii_lowercase())
}

pub async fn serve_transparent_sk_lookup(
    std_listener: std::net::TcpListener,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    arena.set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, 150_000);

    let mut last_warn = None;
    loop {
        let (client, _) =
            crate::accept_tcp_resilient(&listener, "sk_lookup tproxy", &mut last_warn).await?;
        let arena = Arc::clone(&arena);
        let outbound = Arc::clone(&outbound);
        tokio::spawn(async move {
            if let Err(err) = handle_tproxy_client(client, arena, outbound).await {
                eprintln!("flit-core tproxy err: {err:#}");
            }
        });
    }
}

async fn handle_tproxy_client(
    client: TcpStream,
    arena: Arc<ArenaView>,
    outbound: Arc<Core7Outbound>,
) -> Result<()> {
    let _ = client.set_nodelay(true);
    let orig_dst = client.local_addr()?;

    let mut peek_buf = [0u8; 1024];
    let sni = match tokio::time::timeout(Duration::from_millis(200), client.peek(&mut peek_buf)).await
    {
        Ok(Ok(n)) if n > 0 => {
            fingerprint::parse_tls_client_hello(&peek_buf[..n]).and_then(|h| h.sni)
        }
        _ => None,
    };

    let t0 = Instant::now();
    let (active_id, _, _) = outbound.active_node();
    let ps = outbound
        .current_generation()
        .dial_tcp(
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

    relay_proxy_listener(client, ps, orig_dst, sni, &outbound).await
}

async fn relay_proxy_listener(
    client: TcpStream,
    mut ps: LaneStream,
    dst: SocketAddr,
    domain: Option<String>,
    outbound: &Core7Outbound,
) -> Result<()> {
    let peer = client.peer_addr()?;
    let flow = ConnectionInfo {
        domain,
        dst_ip: dst.ip(),
        dst_port: dst.port(),
        src_ip: peer.ip(),
        src_port: peer.port(),
        protocol: "tcp",
        process_name: None,
        mac: None,
        dscp: None,
    };
    let binding = Binding::multiplexed(&flow, None);
    let fp = fingerprint::inspect_tcp(None, flow.domain.as_deref(), dst.ip(), dst.port());
    let (guard, cancel) = outbound.connections.track_with_fingerprint(
        &flow, "Proxy", vec!["Proxy".into()], "listener", None, binding, fp,
    );
    #[cfg(target_os = "linux")]
    if let Some(pool) = outbound.uring_pool().filter(|p| p.is_available()) {
        copy_bidirectional_uring(client, &mut ps, &guard, outbound, false, &pool, cancel)
            .await?;
        return Ok(());
    }
    copy_bidirectional_counted(client, &mut ps, &guard, outbound, false, cancel).await?;
    Ok(())
}

/// Host-originated zero-iptables transparent proxy listener driven by `SEC("cgroup/connect4")`
/// + `SEC("sockops")`.
pub async fn serve_host_cgroup_tproxy(
    listen: SocketAddr,
    bpf: Arc<Core7Bpf>,
    outbound: Arc<Core7Outbound>,
    cn_domains: Arc<CnDomainMatcher>,
    projection: Arc<ProjectionBridge>,
) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    bpf.arena
        .set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, 150_000);

    let mut last_warn = None;
    loop {
        let (client, peer) =
            crate::accept_tcp_resilient(&listener, "host cgroup tproxy", &mut last_warn).await?;
        let bpf = Arc::clone(&bpf);
        let outbound = Arc::clone(&outbound);
        let cn = Arc::clone(&cn_domains);
        let proj = Arc::clone(&projection);
        tokio::spawn(async move {
            let Some((orig_ip, orig_port, process_name)) = bpf.pop_orig_dst(peer.port()) else {
                return;
            };
            let orig_dst = SocketAddr::new(IpAddr::V4(orig_ip), orig_port);
            if let Err(err) =
                handle_gateway_tcp(client, orig_dst, bpf, outbound, cn, proj, process_name).await
            {
                eprintln!("flit-core host-gw err ({orig_dst}): {err:#}");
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
    projection: Arc<ProjectionBridge>,
) -> Result<()> {
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;

    let mut last_warn = None;
    loop {
        let (client, _) =
            crate::accept_tcp_resilient(&listener, "lan transparent", &mut last_warn).await?;
        let Ok(orig_dst) = client.local_addr() else {
            continue;
        };
        let bpf = Arc::clone(&bpf);
        let outbound = Arc::clone(&outbound);
        let cn = Arc::clone(&cn_domains);
        let proj = Arc::clone(&projection);
        tokio::spawn(async move {
            if let Err(err) =
                handle_gateway_tcp(client, orig_dst, bpf, outbound, cn, proj, None).await
            {
                eprintln!("flit-core lan-gw err ({orig_dst}): {err:#}");
            }
        });
    }
}

async fn handle_gateway_tcp(
    client: TcpStream,
    orig_dst: SocketAddr,
    bpf: Arc<Core7Bpf>,
    outbound: Arc<Core7Outbound>,
    cn_domains: Arc<CnDomainMatcher>,
    projection: Arc<ProjectionBridge>,
    process_name: Option<String>,
) -> Result<()> {
    let _ = client.set_nodelay(true);

    let peer = client.peer_addr()?;
    let is_fake_ip = is_fake_ip_v4(orig_dst.ip());
    let (mac, dscp) = if process_name.is_none() {
        outbound.resolve_lan_mac(peer.ip(), &bpf)
    } else {
        (None, None)
    };

    let mut connection = ConnectionInfo {
        domain: projection.lookup_domain_by_ip(orig_dst.ip()),
        dst_ip: orig_dst.ip(),
        dst_port: orig_dst.port(),
        src_ip: peer.ip(),
        src_port: peer.port(),
        protocol: "tcp",
        process_name,
        mac,
        dscp,
    };

    let need_peek = connection.domain.is_none()
        && (is_fake_ip
            || needs_domain(
                outbound.router.read().unwrap().as_deref(),
                outbound.mode.load(Ordering::Acquire),
                &connection,
            ));
    let mut pre_fp: Option<FlowFingerprint> = None;
    if need_peek {
        let mut peek_buf = [0u8; 4096];
        match tokio::time::timeout(
            Duration::from_millis(150),
            client.peek(&mut peek_buf),
        )
        .await
        {
            Ok(Ok(n)) if n > 0 => {
                let data = &peek_buf[..n];
                #[cfg(target_os = "linux")]
                let cached = if connection.process_name.is_none()
                    && n >= 44
                    && data[0] == 0x16
                    && data[5] == 1
                {
                    // Match the admitted TCP stream against the bounded kernel prefix.
                    bpf.take_lan_sni(peer, orig_dst, data)
                } else {
                    None
                };
                #[cfg(not(target_os = "linux"))]
                let cached: Option<String> = None;
                let tls_sni = cached.or_else(|| {
                    fingerprint::parse_tls_client_hello(data).and_then(|h| h.sni)
                });
                connection.domain = tls_sni.or_else(|| http_host(data));
                pre_fp = Some(fingerprint::inspect_tcp(
                    Some(data),
                    connection.domain.as_deref(),
                    orig_dst.ip(),
                    orig_dst.port(),
                ));
            }
            _ => {
                connection.domain = None;
            }
        }
    }
    let fp = match pre_fp {
        Some(fp) => fp,
        None => fingerprint::inspect_tcp(
            None,
            connection.domain.as_deref(),
            orig_dst.ip(),
            orig_dst.port(),
        ),
    };
    let domain = connection.domain.clone();
    if is_fake_ip && domain.is_none() {
        bail!("ignoring unroutable Fake-IP {orig_dst} without a domain");
    }

    let (target, matched_rule, mark) = if outbound.has_router() {
        outbound.route(&connection)
    } else if domain.as_ref().is_some_and(|d| cn_domains.matches(d)) {
        ("direct".to_string(), "geosite:cn".to_string(), None)
    } else {
        ("Proxy".to_string(), "fallback".to_string(), None)
    };

    let target_low = target.to_ascii_lowercase();
    let is_block = matches!(
        target_low.as_str(),
        "block" | "reject" | "reject_rst" | "reject_icmp" | "reject(rst)" | "reject(icmp)"
    );
    if is_block {
        outbound
            .connections
            .record_rejected(&connection, &target, &matched_rule);
        return Ok(());
    }

    let preferred = if target.eq_ignore_ascii_case("Proxy") || target_low == "direct" {
        None
    } else {
        match outbound.route_node(&target) {
            Some(node) => Some(node),
            None => {
                eprintln!(
                    "flit-core warn: outbound '{target}' not found for rule '{matched_rule}', falling back to Proxy"
                );
                None
            }
        }
    };
    let selected_proto = preferred.as_ref().map(|(_, _, p)| *p);

    if selected_proto == Some(NodeProtocol::Block) {
        outbound
            .connections
            .record_rejected(&connection, &target, &matched_rule);
        return Ok(());
    }

    if target_low == "direct" || selected_proto == Some(NodeProtocol::Direct) {
        let direct_target = if is_fake_ip {
            let dom = domain.as_deref().context("Fake-IP requires a domain")?;
            tokio::net::lookup_host((dom, orig_dst.port()))
                .await?
                .next()
                .context("domain did not resolve")?
        } else {
            orig_dst
        };
        let (up, binding) = direct_connection(direct_target, mark, &connection).await?;
        let _ = up.set_nodelay(true);
        let (conn_guard, cancel) = outbound.connections.track_with_fingerprint(
            &connection,
            "direct",
            vec!["direct".to_string()],
            &matched_rule,
            None,
            binding,
            fp,
        );
        relay_direct(&bpf, client, up, &conn_guard, &outbound, cancel).await;
        return Ok(());
    }

    let use_active = preferred.is_none();
    let (node_id, node_name, _) = preferred.unwrap_or_else(|| outbound.active_node());
    let t0 = Instant::now();
    let dial_dom = domain.as_deref();
    let gen_reg = outbound.current_generation();
    let attempt = gen_reg
        .dial_tcp_with_source(node_id, orig_dst, dial_dom, Duration::from_secs(8))
        .await;
    let (mut ps, from_pool, used_name) = match attempt {
        Ok((ps, from_pool)) => {
            if use_active {
                outbound.record_active_dial_success();
            }
            (ps, from_pool, node_name)
        }
        Err(first_err) if use_active && !outbound.is_manual_pinned() => {
            let streak = outbound.record_active_dial_failure();
            let fallbacks = outbound.fallback_candidates_after(node_id);
            let mut recovered = None;
            let mut last_err = first_err;
            for (fb_id, fb_name) in fallbacks.into_iter().take(2) {
                if !gen_reg.contains(&fb_id) {
                    continue;
                }
                eprintln!(
                    "flit-core primary dial failed (streak={streak}: {last_err:#}), retrying via fallback node {fb_name}"
                );
                match gen_reg
                    .dial_tcp_with_source(fb_id, orig_dst, dial_dom, Duration::from_secs(6))
                    .await
                {
                    Ok((ps, from_pool)) => {
                        recovered = Some((ps, from_pool, fb_id, fb_name));
                        break;
                    }
                    Err(err) => {
                        last_err = err;
                    }
                }
            }
            if let Some((ps, from_pool, fb_id, fb_name)) = recovered {
                if streak >= 3
                    && outbound.active_node().0 == node_id
                    && outbound.switch_active_node(&fb_id.to_string())
                {
                    outbound.notify_dataplane_failover(node_id, fb_id);
                    eprintln!(
                        "flit-core data-plane fast-failover: {node_name} failed {streak} dials -> switched to {fb_name}"
                    );
                    if proxy_tcp_profile() == ProxyTcpProfile::Configured
                        && !outbound.is_node_used_by_non_proxy_group(node_id)
                    {
                        outbound.destroy_node_sockets(&bpf, node_id);
                    }
                    outbound.close_active_proxy_flows();
                    let warm_ob = Arc::clone(&outbound);
                    tokio::spawn(async move {
                        warm_ob.warm_carriers_with_retry().await;
                    });
                }
                (ps, from_pool, fb_name)
            } else {
                return Err(last_err);
            }
        }
        Err(err) => return Err(err),
    };

    let elapsed = t0.elapsed();
    let rtt_us = elapsed.as_micros().min(u32::MAX as u128) as u32;
    bpf.arena
        .set_health_quadrant(CORE7_OUT_PROXY_BASE, true, true, true, true, 1, rtt_us);
    if bpf.arena.header().userspace_policy == 0
        && !is_fake_ip
        && let (Some(dom), IpAddr::V4(v4)) = (domain.as_deref(), orig_dst.ip())
        && projection.lookup_domain_by_ip(orig_dst.ip()).is_none()
    {
        let expires_ns = monotonic_now_ns().saturating_add(300 * 1_000_000_000);
        bpf.arena
            .upsert_projection(v4, dom, CORE7_OUT_PROXY_BASE, 0, expires_ns);
    }

    let chain = if target.eq_ignore_ascii_case(&used_name) {
        vec![used_name.clone()]
    } else {
        vec![target.clone(), used_name.clone()]
    };
    let dial = crate::connections::DialEvidence {
        elapsed_ms: elapsed.as_millis() as u64,
        carrier_source: Some(if from_pool { "pool" } else { "new_dial" }),
    };
    // Multiplexed flit-lane streams share a carrier connection and do not mark an exclusive outer socket.
    let binding = Binding::multiplexed(&connection, None);
    let (conn_guard, cancel) = outbound.connections.track_with_fingerprint(
        &connection, &target, chain, &matched_rule, Some(dial), binding, fp,
    );

    #[cfg(target_os = "linux")]
    let relay_res = if let Some(pool) = outbound.uring_pool().filter(|p| p.is_available()) {
        copy_bidirectional_uring(
            client,
            &mut ps,
            &conn_guard,
            &outbound,
            false,
            &pool,
            cancel,
        )
        .await
    } else {
        copy_bidirectional_counted(client, &mut ps, &conn_guard, &outbound, false, cancel)
            .await
    };
    #[cfg(not(target_os = "linux"))]
    let relay_res =
        copy_bidirectional_counted(client, &mut ps, &conn_guard, &outbound, false, cancel)
            .await;
    if let Err(err) = relay_res {
        let is_routine_client_close = err.get_ref().is_none()
            && matches!(
                err.kind(),
                std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            );
        if !is_routine_client_close {
            eprintln!(
                "flit-core relay err ({orig_dst} dom={} node={used_name}): {err}",
                domain.as_deref().unwrap_or("-"),
            );
        }
    }
    Ok(())
}

/// Await one read from `reader`, then drain any immediately-ready bytes via
/// non-blocking `poll_read` up to `max_len` without adding interactive latency.
pub(crate) async fn coalesce_ready_reads<R>(
    reader: &mut R,
    dst: &mut [u8],
    max_len: usize,
) -> std::io::Result<usize>
where
    R: AsyncRead + Unpin,
{
    let cap = dst.len().min(max_len);
    if cap == 0 {
        return Ok(0);
    }
    let mut total = reader.read(&mut dst[..cap]).await?;
    if total == 0 {
        return Ok(0);
    }
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    while total < cap {
        let mut rb = tokio::io::ReadBuf::new(&mut dst[total..cap]);
        match std::pin::Pin::new(&mut *reader).poll_read(&mut cx, &mut rb) {
            std::task::Poll::Ready(Ok(())) => {
                let n = rb.filled().len();
                if n == 0 {
                    break;
                }
                total += n;
            }
            std::task::Poll::Pending | std::task::Poll::Ready(Err(_)) => break,
        }
    }
    Ok(total)
}

#[cfg(target_os = "linux")]
async fn copy_bidirectional_uring<B>(
    client: TcpStream,
    remote: B,
    guard: &ConnectionGuard<'_>,
    outbound: &Core7Outbound,
    is_direct: bool,
    pool: &crate::datapath::uring_relay::Core7UringPool,
    mut cancel: oneshot::Receiver<()>,
) -> std::io::Result<()>
where
    B: AsyncRead + AsyncWrite + Unpin,
{
    use crate::datapath::uring_relay::{Core7UringPool, RecvItem, SendAttempt, URING_SLAB_BUF_SIZE};

    let client_raw = client.as_raw_fd();
    let zc_ok = Core7UringPool::enable_zerocopy(client_raw);
    let dup_fd = Core7UringPool::dup_fd(client_raw)?;
    let mut uconn = match pool.register_conn(Arc::clone(&dup_fd)) {
        Ok(c) => c,
        Err(_) => {
            return copy_bidirectional_counted(client, remote, guard, outbound, is_direct, cancel)
                .await;
        }
    };
    let (client_read, mut client_write) = client.into_split();
    let (mut br, mut bw) = tokio::io::split(remote);
    let global_tx = if is_direct {
        &outbound.direct_tx_bytes
    } else {
        &outbound.tx_bytes
    };
    let global_rx = if is_direct {
        &outbound.direct_rx_bytes
    } else {
        &outbound.rx_bytes
    };

    let c_rx = &mut uconn.rx;
    let c_to_r = async {
        let mut inspected = false;
        loop {
            match c_rx.recv().await {
                Some(RecvItem::Data(chunk)) => {
                    if !inspected {
                        inspected = true;
                        guard.inspect_first_tcp_chunk(&chunk[..chunk.len().min(4096)]);
                    }
                    bw.write_all(&chunk).await?;
                    let n = chunk.len() as u64;
                    // Return the provided buffer only after the upstream write completes.
                    drop(chunk);
                    guard.add_upload(n);
                    global_tx.fetch_add(n, Ordering::Relaxed);
                }
                Some(RecvItem::Eof) | None => {
                    let _ = bw.shutdown().await;
                    return Ok::<(), std::io::Error>(());
                }
                Some(RecvItem::Err(e)) => return Err(e),
            }
        }
    };

    let r_fd = Arc::clone(&dup_fd);
    let shard_idx = uconn.shard_idx;
    let r_to_c = async {
        let mut buf = vec![0u8; URING_SLAB_BUF_SIZE];
        loop {
            let n = coalesce_ready_reads(&mut br, &mut buf, URING_SLAB_BUF_SIZE).await?;
            if n == 0 {
                let _ = client_write.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            match pool
                .try_send_chunk(shard_idx, Arc::clone(&r_fd), buf[..n].to_vec(), zc_ok)
                .await
            {
                SendAttempt::SentViaUring(Ok(sent)) => {
                    if sent < n {
                        client_write.write_all(&buf[sent..n]).await?;
                    }
                }
                SendAttempt::SentViaUring(Err(e)) => return Err(e),
                SendAttempt::FullFallback(bytes) => {
                    client_write.write_all(&bytes).await?;
                }
            }
            let bytes = n as u64;
            guard.add_download(bytes);
            global_rx.fetch_add(bytes, Ordering::Relaxed);
        }
    };

    let (cancelled, res) = {
        tokio::pin!(c_to_r);
        tokio::pin!(r_to_c);

        let mut c_done = false;
        let mut r_done = false;
        let mut cancelled = false;
        let mut first_err: Option<std::io::Error> = None;

        while !(c_done && r_done) {
            let half_closed = c_done || r_done;
            tokio::select! {
                _ = &mut cancel => {
                    cancelled = true;
                    break;
                }
                res = &mut c_to_r, if !c_done => {
                    c_done = true;
                    if let Err(e) = res {
                        first_err.get_or_insert(e);
                        break;
                    }
                }
                res = &mut r_to_c, if !r_done => {
                    r_done = true;
                    if let Err(e) = res {
                        first_err.get_or_insert(e);
                        break;
                    }
                }
                _ = tokio::time::sleep(Duration::from_secs(15)), if half_closed => {
                    break;
                }
            }
        }
        (cancelled, first_err)
    };

    if cancelled {
        let _ = client_write.shutdown().await;
    }
    drop(uconn);
    drop(client_write);
    drop(client_read);
    if cancelled {
        return Ok(());
    }
    match res {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn copy_bidirectional_counted<A, B>(
    a: A,
    b: B,
    guard: &ConnectionGuard<'_>,
    outbound: &Core7Outbound,
    is_direct: bool,
    mut cancel: oneshot::Receiver<()>,
) -> std::io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut ar, mut aw) = tokio::io::split(a);
    let (mut br, mut bw) = tokio::io::split(b);
    let global_tx = if is_direct {
        &outbound.direct_tx_bytes
    } else {
        &outbound.tx_bytes
    };
    let global_rx = if is_direct {
        &outbound.direct_rx_bytes
    } else {
        &outbound.rx_bytes
    };

    let c_to_r = async {
        let mut buf = vec![0u8; 131_072];
        let mut inspected = false;
        loop {
            let n = ar.read(&mut buf).await?;
            if n == 0 {
                let _ = bw.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            if !inspected {
                inspected = true;
                guard.inspect_first_tcp_chunk(&buf[..n.min(4096)]);
            }
            bw.write_all(&buf[..n]).await?;
            guard.add_upload(n as u64);
            global_tx.fetch_add(n as u64, Ordering::Relaxed);
        }
    };

    let r_to_c = async {
        let mut buf = vec![0u8; 131_072];
        loop {
            let n = br.read(&mut buf).await?;
            if n == 0 {
                let _ = aw.shutdown().await;
                return Ok::<(), std::io::Error>(());
            }
            aw.write_all(&buf[..n]).await?;
            guard.add_download(n as u64);
            global_rx.fetch_add(n as u64, Ordering::Relaxed);
        }
    };

    tokio::pin!(c_to_r);
    tokio::pin!(r_to_c);

    let mut c_done = false;
    let mut r_done = false;
    let mut first_err: Option<std::io::Error> = None;

    while !(c_done && r_done) {
        let half_closed = c_done || r_done;
        tokio::select! {
            _ = &mut cancel => {
                return Ok(());
            }
            res = &mut c_to_r, if !c_done => {
                c_done = true;
                if let Err(e) = res {
                    first_err.get_or_insert(e);
                    break;
                }
            }
            res = &mut r_to_c, if !r_done => {
                r_done = true;
                if let Err(e) = res {
                    first_err.get_or_insert(e);
                    break;
                }
            }
            _ = tokio::time::sleep(Duration::from_secs(15)), if half_closed => {
                break;
            }
        }
    }

    match first_err {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

async fn direct_connection(
    address: SocketAddr,
    mark: Option<u32>,
    flow: &ConnectionInfo,
) -> Result<(TcpStream, Binding)> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    #[cfg(target_os = "linux")]
    if let Some(mark) = mark {
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&mark as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error())
                .context("set configured direct socket mark");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = mark;
    let binding = Binding::new(flow, None, Some(socket.as_raw_fd()));
    let upstream = tokio::time::timeout(Duration::from_secs(8), socket.connect(address)).await??;
    Ok((upstream, binding))
}

// A peer can send data between draining the sockets and installing both
// sockhash entries. Keep off by default until handoff and FIN ordering are proven.
#[cfg(target_os = "linux")]
pub(crate) fn sockmap_enabled() -> bool {
    std::env::var("FLIT_EXPERIMENTAL_SOCKMAP").as_deref() == Ok("1")
}

#[cfg(target_os = "linux")]
fn fionread(fd: std::os::fd::RawFd) -> std::io::Result<usize> {
    let mut avail: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut avail) };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(avail.max(0) as usize)
}

#[cfg(target_os = "linux")]
async fn wait_sockmap_tx_drained(
    bpf: &Core7Bpf,
    peer_fd: i32,
    peer_base: u64,
    src_cookie: u64,
    userspace_forwarded: u64,
    cancel: &mut oneshot::Receiver<()>,
) {
    let hard_deadline = Instant::now() + Duration::from_secs(30);
    let mut stall_deadline = Instant::now() + Duration::from_secs(5);
    let mut last_enqueued = 0u64;
    loop {
        let target = bpf
            .splice_bytes(src_cookie)
            .unwrap_or(0)
            .saturating_add(userspace_forwarded);
        let Some(st) = crate::bpf_ffi::tcp_tx_state(peer_fd) else {
            break;
        };
        if st.bytes_enqueued_lower.saturating_sub(peer_base) >= target {
            break;
        }
        if st.so_error != 0 || !(st.tcp_state == 1 || st.tcp_state == 8) {
            break;
        }
        if st.bytes_enqueued_lower > last_enqueued {
            last_enqueued = st.bytes_enqueued_lower;
            stall_deadline = Instant::now() + Duration::from_secs(5);
        }
        let now = Instant::now();
        if now >= stall_deadline || now >= hard_deadline {
            break;
        }
        tokio::select! {
            _ = &mut *cancel => break,
            _ = tokio::time::sleep(Duration::from_millis(2)) => {}
        }
    }
}

async fn relay_direct(
    bpf: &Core7Bpf,
    mut client: TcpStream,
    mut upstream: TcpStream,
    connection: &ConnectionGuard<'_>,
    outbound: &Core7Outbound,
    mut cancel: oneshot::Receiver<()>,
) {
    #[cfg(target_os = "linux")]
    {
        if sockmap_enabled() && let Some((c_cookie, u_cookie)) = bpf
            .socket_cookie(client.as_raw_fd())
            .zip(bpf.socket_cookie(upstream.as_raw_fd()))
        {
            let mut drain_buf = [0u8; 8192];
            let mut pre_eof = false;
            let mut pre_err = false;
            loop {
                match client.try_read(&mut drain_buf) {
                    Ok(0) => {
                        pre_eof = true;
                        break;
                    }
                    Ok(n) => {
                        if upstream.write_all(&drain_buf[..n]).await.is_err() {
                            pre_err = true;
                            break;
                        }
                        let bytes = n as u64;
                        connection.add_upload(bytes);
                        outbound.direct_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        pre_err = true;
                        break;
                    }
                }
            }
            if pre_err {
                return;
            }
            if pre_eof {
                let _ = upstream.shutdown().await;
                drain_half_with_pipe(
                    &upstream,
                    &client,
                    connection,
                    outbound,
                    false,
                    &mut cancel,
                )
                .await;
                return;
            }

            let client_fd = client.as_raw_fd();
            let upstream_fd = upstream.as_raw_fd();
            let quiescent_before = matches!(
                (fionread(client_fd), fionread(upstream_fd)),
                (Ok(0), Ok(0))
            );
            let upstream_base = crate::bpf_ffi::tcp_tx_state(upstream_fd)
                .map(|s| s.bytes_enqueued_upper)
                .unwrap_or(0);
            let client_base = crate::bpf_ffi::tcp_tx_state(client_fd)
                .map(|s| s.bytes_enqueued_upper)
                .unwrap_or(0);
            let spliced = quiescent_before && bpf.splice_pair(client_fd, upstream_fd).is_ok();
            let quiescent_after = spliced
                && matches!(
                    (fionread(client_fd), fionread(upstream_fd)),
                    (Ok(0), Ok(0))
                );
            if spliced && !quiescent_after {
                bpf.unsplice_pair(client_fd, upstream_fd);
            }
            if quiescent_after {
                struct SockmapGuard<'a> {
                    bpf: &'a Core7Bpf,
                    client_fd: i32,
                    upstream_fd: i32,
                }
                impl Drop for SockmapGuard<'_> {
                    fn drop(&mut self) {
                        self.bpf.unsplice_pair(self.client_fd, self.upstream_fd);
                    }
                }

                let guard = SockmapGuard {
                    bpf,
                    client_fd,
                    upstream_fd,
                };
                let mut accounted_up = 0u64;
                let mut accounted_down = 0u64;
                let mut userspace_up = 0u64;
                let mut userspace_down = 0u64;
                let mut client_eof = false;
                let mut upstream_eof = false;
                let sync_bytes = |acc_up: &mut u64, acc_down: &mut u64| {
                    if let Some(total_up) = bpf.splice_bytes(c_cookie) {
                        let delta = total_up.saturating_sub(*acc_up);
                        if delta > 0 {
                            *acc_up = total_up;
                            connection.add_upload(delta);
                            outbound.direct_tx_bytes.fetch_add(delta, Ordering::Relaxed);
                        }
                    }
                    if let Some(total_down) = bpf.splice_bytes(u_cookie) {
                        let delta = total_down.saturating_sub(*acc_down);
                        if delta > 0 {
                            *acc_down = total_down;
                            connection.add_download(delta);
                            outbound.direct_rx_bytes.fetch_add(delta, Ordering::Relaxed);
                        }
                    }
                };

                let mut tick = tokio::time::interval(Duration::from_millis(500));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                let mut scratch = [0u8; 8192];

                while !(client_eof && upstream_eof) {
                    tokio::select! {
                        _ = &mut cancel => {
                            sync_bytes(&mut accounted_up, &mut accounted_down);
                            break;
                        }
                        _ = tick.tick() => {
                            sync_bytes(&mut accounted_up, &mut accounted_down);
                        }
                        res = client.readable(), if !client_eof => {
                            let closed = if res.is_err() {
                                true
                            } else {
                                match client.try_read(&mut scratch) {
                                    Ok(0) => true,
                                    Ok(n) => {
                                        if upstream.write_all(&scratch[..n]).await.is_err() {
                                            break;
                                        }
                                        let bytes = n as u64;
                                        userspace_up += bytes;
                                        connection.add_upload(bytes);
                                        outbound.direct_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
                                        false
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
                                    Err(_) => true,
                                }
                            };
                            if closed {
                                wait_sockmap_tx_drained(
                                    bpf,
                                    upstream_fd,
                                    upstream_base,
                                    c_cookie,
                                    userspace_up,
                                    &mut cancel,
                                )
                                .await;
                                sync_bytes(&mut accounted_up, &mut accounted_down);
                                let _ = upstream.shutdown().await;
                                client_eof = true;
                            }
                        }
                        res = upstream.readable(), if !upstream_eof => {
                            let closed = if res.is_err() {
                                true
                            } else {
                                match upstream.try_read(&mut scratch) {
                                    Ok(0) => true,
                                    Ok(n) => {
                                        if client.write_all(&scratch[..n]).await.is_err() {
                                            break;
                                        }
                                        let bytes = n as u64;
                                        userspace_down += bytes;
                                        connection.add_download(bytes);
                                        outbound.direct_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
                                        false
                                    }
                                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
                                    Err(_) => true,
                                }
                            };
                            if closed {
                                wait_sockmap_tx_drained(
                                    bpf,
                                    client_fd,
                                    client_base,
                                    u_cookie,
                                    userspace_down,
                                    &mut cancel,
                                )
                                .await;
                                sync_bytes(&mut accounted_up, &mut accounted_down);
                                let _ = client.shutdown().await;
                                upstream_eof = true;
                            }
                        }
                    }
                }

                sync_bytes(&mut accounted_up, &mut accounted_down);
                drop(guard);
                return;
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = bpf;

    let pipes = crate::transparent::Pipe::new().and_then(|upload| {
        crate::transparent::Pipe::new().map(|download| (upload, download))
    });
    let Ok((upload, download)) = pipes else {
        let _ = copy_bidirectional_counted(client, upstream, connection, outbound, true, cancel).await;
        return;
    };

    let relay = async {
        tokio::try_join!(
            upload.forward(&client, &upstream, |bytes| {
                connection.add_upload(bytes);
                outbound.direct_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
            }),
            download.forward(&upstream, &client, |bytes| {
                connection.add_download(bytes);
                outbound.direct_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
            }),
        )
    };
    tokio::select! {
        _ = &mut cancel => {}
        result = relay => {
            if let Err(err) = result {
                let is_routine_close = matches!(
                    err.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::NotConnected
                );
                if !is_routine_close {
                    eprintln!("Flit direct TCP relay: {err}");
                }
            }
        }
    }
}

async fn drain_half_with_pipe(
    source: &TcpStream,
    destination: &TcpStream,
    connection: &ConnectionGuard<'_>,
    outbound: &Core7Outbound,
    is_upload: bool,
    cancel: &mut oneshot::Receiver<()>,
) {
    let Ok(pipe) = crate::transparent::Pipe::new() else {
        return;
    };
    let forward_fut = pipe.forward(source, destination, |bytes| {
        if is_upload {
            connection.add_upload(bytes);
            outbound.direct_tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        } else {
            connection.add_download(bytes);
            outbound.direct_rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    });
    tokio::select! {
        _ = &mut *cancel => {}
        _ = tokio::time::timeout(Duration::from_secs(15), forward_fut) => {}
    }
}

fn is_builtin_direct_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xffc0) == 0xfe80)
                || ((v6.segments()[0] & 0xfe00) == 0xfc00)
        }
    }
}

fn is_fake_ip_v4(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 198 && (v4.octets()[1] & 0xfe) == 18)
}

#[cfg(target_os = "linux")]
fn classify_lan_udp_miss_with_arena(
    outbound: &Core7Outbound,
    arena: &ArenaView,
    projection: &ProjectionBridge,
    client_addr: SocketAddr,
    orig_dst: SocketAddr,
    resolve_l2: impl FnOnce(IpAddr) -> (Option<String>, Option<u8>),
) -> (ConnectionInfo, String, String, Option<u32>) {
    let make_conn = |domain, mac, dscp| ConnectionInfo {
        domain,
        dst_ip: orig_dst.ip(),
        dst_port: orig_dst.port(),
        src_ip: client_addr.ip(),
        src_port: client_addr.port(),
        protocol: "udp",
        process_name: None,
        mac,
        dscp,
    };
    let hint = match (client_addr.ip().to_canonical(), orig_dst.ip().to_canonical()) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4))
            if !is_builtin_direct_ip(orig_dst.ip()) && !outbound.is_proxy_server_ip(dst_v4) =>
        {
            arena.udp_fastpath_hint(src_v4, dst_v4)
        }
        _ => None,
    };
    match hint {
        Some(FastPathDecision::Direct) => {
            arena.inc_udp_fastpath_direct();
            (
                make_conn(None, None, None),
                "direct".to_string(),
                "arena:fastpath_direct".to_string(),
                None,
            )
        }
        Some(FastPathDecision::Block) => (
            make_conn(None, None, None),
            "block".to_string(),
            "arena:fastpath_block".to_string(),
            None,
        ),
        Some(FastPathDecision::Proxy) => {
            arena.inc_udp_fastpath_proxy();
            (
                make_conn(None, None, None),
                "Proxy".to_string(),
                "arena:fastpath_proxy".to_string(),
                None,
            )
        }
        Some(FastPathDecision::Userspace) | None => {
            let (mac, dscp) = resolve_l2(client_addr.ip());
            let domain = projection.lookup_domain_by_ip(orig_dst.ip());
            let conn_info = make_conn(domain, mac, dscp);
            let (target, matched_rule, mark) = outbound.route(&conn_info);
            (conn_info, target, matched_rule, mark)
        }
    }
}

/// LAN-forwarded transparent UDP proxy using TCX and transparent sockets.
/// Zero nftables: evaluates full `30-routing.dae` rules (including per-device `mac(...)`),
/// supports `Proxy`, dedicated `G_*` groups, `direct`, and `block`/`reject`, and tracks
/// every active UDP session with live tx/rx bytes in `Core7Outbound::connections`.
#[cfg(target_os = "linux")]
pub async fn serve_lan_udp_transparent(
    std_udp: std::net::UdpSocket,
    bpf: Arc<Core7Bpf>,
    outbound: Arc<Core7Outbound>,
    projection: Arc<ProjectionBridge>,
) -> Result<()> {
    use tokio::io::unix::AsyncFd;

    std_udp.set_nonblocking(true)?;
    // The loop owns this socket and uses the stable descriptor only through AsyncFd.
    let async_fd =
        unsafe { AsyncFd::register_with_interest(std_udp, tokio::io::Interest::READABLE)? };

    type SessionKey = (SocketAddr, SocketAddr);
    let mut next_session_id: u64 = 1;

    let sessions: Arc<Mutex<HashMap<SessionKey, UdpSessionEntry>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut batch = crate::datapath::udp_batch::ReceiveBatch::new();

    loop {
        let mut guard = async_fd.readable().await?;
        loop {
            let res = guard.try_io(|inner| batch.receive(inner.get_ref().as_raw_fd()));
            let count = match res {
                Ok(Ok(count)) => count,
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => {
                    eprintln!("flit-core lan udp recvmmsg err: {e}");
                    break;
                }
                Err(_would_block) => break,
            };
            let mut batch_rx_pkts = 0u64;
            for index in 0..count {
                let Some((recv_buf, client_addr, orig_dst)) = batch.packet(index) else {
                    continue;
                };
                batch_rx_pkts += 1;
                if recv_buf.is_empty() || client_addr.port() == 0 || orig_dst.port() == 0 {
                    continue;
                }
                let mut payload = recv_buf.to_vec();
                let active_id = outbound.active.read().unwrap().0;
                let cur_gen = outbound.config_generation();
                let key = (client_addr, orig_dst);

                {
                    let mut map = sessions.lock().unwrap();
                    if let Some(ent) = map.get_mut(&key) {
                        let still_valid = ent.config_gen == cur_gen
                            && (!ent.uses_active_proxy || ent.node_id == Some(active_id));
                        if still_valid {
                            ent.last_seen = Instant::now();
                            let Some(retry) = crate::datapath::enqueue(&ent.tx, payload) else {
                                continue;
                            };
                            payload = retry;
                        }
                        map.remove(&key);
                    } else if map.len() >= 4096 {
                        if let Some(oldest_key) = map
                            .iter()
                            .min_by_key(|(_, ent)| ent.last_seen)
                            .map(|(&k, _)| k)
                        {
                            map.remove(&oldest_key);
                        }
                    }
                }

                let (conn_info, mut target, mut matched_rule, mark) = classify_lan_udp_miss_with_arena(
                    &outbound,
                    &bpf.arena,
                    &projection,
                    client_addr,
                    orig_dst,
                    |ip| outbound.resolve_lan_mac(ip, &bpf),
                );
                let mut target_low = target.to_ascii_lowercase();
                if matches!(
                    target_low.as_str(),
                    "block"
                        | "reject"
                        | "reject_rst"
                        | "reject_icmp"
                        | "reject(rst)"
                        | "reject(icmp)"
                ) {
                    outbound
                        .connections
                        .record_rejected(&conn_info, &target, &matched_rule);
                    continue;
                }

                let session_id = next_session_id;
                next_session_id = next_session_id.wrapping_add(1);
                let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
                let first_len = payload.len();
                let udp_fp = fingerprint::inspect_udp(
                    &payload,
                    conn_info.domain.as_deref(),
                    orig_dst.ip(),
                    orig_dst.port(),
                );
                if udp_fp.l7_proto == Some("stun") && target_low == "direct" {
                    target = "Proxy".to_string();
                    target_low = "proxy".to_string();
                    matched_rule = "stun-anti-leak".to_string();
                }
                let _ = tx.try_send(payload);

                if target_low == "direct" {
                    {
                        let mut map = sessions.lock().unwrap();
                        map.insert(
                            key,
                            UdpSessionEntry {
                                session_id,
                                config_gen: cur_gen,
                                uses_active_proxy: false,
                                node_id: None,
                                last_seen: Instant::now(),
                                tx,
                            },
                        );
                    }
                    let sessions_c = Arc::clone(&sessions);
                    let ob_c = Arc::clone(&outbound);
                    let bpf_c = Arc::clone(&bpf);
                    tokio::spawn(async move {
                        run_lan_udp_direct_session(
                            key,
                            session_id,
                            first_len,
                            conn_info,
                            matched_rule,
                            mark,
                            udp_fp,
                            rx,
                            ob_c,
                            bpf_c,
                            sessions_c,
                        )
                        .await;
                    });
                    continue;
                }

                let uses_active_proxy = target.eq_ignore_ascii_case("Proxy");
                let (node_id, node_name, proto) = if uses_active_proxy {
                    outbound.active_node()
                } else {
                    outbound
                        .route_node(&target)
                        .unwrap_or_else(|| outbound.active_node())
                };
                if proto == NodeProtocol::Block {
                    outbound
                        .connections
                        .record_rejected(&conn_info, &target, &matched_rule);
                    continue;
                }
                if proto == NodeProtocol::Direct {
                    {
                        let mut map = sessions.lock().unwrap();
                        map.insert(
                            key,
                            UdpSessionEntry {
                                session_id,
                                config_gen: cur_gen,
                                uses_active_proxy: false,
                                node_id: None,
                                last_seen: Instant::now(),
                                tx,
                            },
                        );
                    }
                    let sessions_c = Arc::clone(&sessions);
                    let ob_c = Arc::clone(&outbound);
                    let bpf_c = Arc::clone(&bpf);
                    tokio::spawn(async move {
                        run_lan_udp_direct_session(
                            key,
                            session_id,
                            first_len,
                            conn_info,
                            matched_rule,
                            mark,
                            udp_fp,
                            rx,
                            ob_c,
                            bpf_c,
                            sessions_c,
                        )
                        .await;
                    });
                    continue;
                }

                {
                    let mut map = sessions.lock().unwrap();
                    map.insert(
                        key,
                        UdpSessionEntry {
                            session_id,
                            config_gen: cur_gen,
                            uses_active_proxy,
                            node_id: Some(node_id),
                            last_seen: Instant::now(),
                            tx,
                        },
                    );
                }

                let sessions_c = Arc::clone(&sessions);
                let ob_c = Arc::clone(&outbound);
                tokio::spawn(async move {
                    run_lan_udp_proxy_session(
                        key,
                        session_id,
                        first_len,
                        conn_info,
                        target,
                        matched_rule,
                        uses_active_proxy,
                        node_id,
                        node_name,
                        udp_fp,
                        rx,
                        ob_c,
                        sessions_c,
                    )
                    .await;
                });
            }
            bpf.arena.add_udp_batch_rx_pkts(batch_rx_pkts);
        }
    }
}

#[cfg(target_os = "linux")]
struct UdpSessionEntry {
    session_id: u64,
    config_gen: u64,
    uses_active_proxy: bool,
    node_id: Option<Uuid>,
    last_seen: Instant,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_lan_udp_direct_session(
    key: (SocketAddr, SocketAddr),
    session_id: u64,
    first_len: usize,
    conn_info: ConnectionInfo,
    matched_rule: String,
    mark: Option<u32>,
    fp: FlowFingerprint,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    outbound: Arc<Core7Outbound>,
    bpf: Arc<Core7Bpf>,
    sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpSessionEntry>>>,
) {
    let (client_addr, orig_dst) = key;
    let address = if orig_dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let sock = match tokio::net::UdpSocket::bind(address).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("flit-core lan udp direct bind err ({orig_dst}): {e}");
            let mut map = sessions.lock().unwrap();
            if map.get(&key).is_some_and(|ent| ent.session_id == session_id) {
                map.remove(&key);
            }
            return;
        }
    };
    if let Some(m) = mark {
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&m as *const u32).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            );
        }
    }

    let (conn_guard, mut cancel) = outbound.connections.track_with_fingerprint(
        &conn_info,
        "direct",
        vec!["direct".to_string()],
        &matched_rule,
        None,
        Binding::new(&conn_info, Some(first_len), Some(sock.as_raw_fd())),
        fp,
    );

    let mut packets = Vec::with_capacity(crate::datapath::udp_batch::LIMIT);
    let mut rbuf = vec![0u8; 65536];
    let idle_dur = Duration::from_secs(60);
    let sleep = tokio::time::sleep(idle_dur);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            _ = &mut cancel => {
                break;
            }
            maybe_pkt = rx.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                packets.clear();
                packets.push(pkt);
                while packets.len() < crate::datapath::udp_batch::LIMIT {
                    let Ok(next) = rx.try_recv() else { break };
                    packets.push(next);
                }
                if let Err(e) = crate::datapath::udp_batch::send(&sock, &packets, orig_dst).await {
                    eprintln!("flit-core lan udp direct send err ({orig_dst}): {e}");
                    break;
                }
                let sent_pkts = packets.len() as u64;
                bpf.arena.add_udp_batch_tx_pkts(sent_pkts);
                let n = packets.iter().map(|p| p.len() as u64).sum();
                packets.clear();
                conn_guard.add_upload(n);
                outbound.direct_tx_bytes.fetch_add(n, Ordering::Relaxed);
                sleep.as_mut().reset(tokio::time::Instant::now() + idle_dur);
            }
            res = sock.recv_from(&mut rbuf) => {
                match res {
                    Ok((n, from_addr)) if n > 0 => {
                        let reply_src = if from_addr.is_ipv4() == orig_dst.is_ipv4()
                            && !from_addr.ip().is_unspecified() && from_addr.port() != 0
                        {
                            from_addr
                        } else {
                            orig_dst
                        };
                        if let Err(e) = crate::datapath::udp_reply_pool::reply(&rbuf[..n], client_addr, reply_src) {
                            eprintln!("flit-core lan udp direct reply err ({reply_src} -> {client_addr}): {e}");
                        }
                        conn_guard.add_download(n as u64);
                        outbound.direct_rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            () = &mut sleep => {
                break;
            }
        }
    }

    let mut map = sessions.lock().unwrap();
    if map.get(&key).is_some_and(|ent| ent.session_id == session_id) {
        map.remove(&key);
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_lan_udp_proxy_session(
    key: (SocketAddr, SocketAddr),
    session_id: u64,
    first_len: usize,
    conn_info: ConnectionInfo,
    target: String,
    matched_rule: String,
    allow_fallback: bool,
    node_id: Uuid,
    node_name: String,
    fp: FlowFingerprint,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    outbound: Arc<Core7Outbound>,
    sessions: Arc<Mutex<HashMap<(SocketAddr, SocketAddr), UdpSessionEntry>>>,
) {
    let (client_addr, orig_dst) = key;
    let dial_dom = conn_info.domain.as_deref();
    let gen_reg = outbound.current_generation();
    let (transport, used_name) = match gen_reg
        .dial_udp(node_id, orig_dst, dial_dom, Duration::from_secs(6))
        .await
    {
        Ok(t) => (t, node_name),
        Err(first_err) if allow_fallback && !outbound.is_manual_pinned() => {
            if let Some((fb_id, fb_name)) = outbound
                .fallback_candidates_after(node_id)
                .into_iter()
                .find(|(id, _)| gen_reg.contains(id))
            {
                match gen_reg
                    .dial_udp(fb_id, orig_dst, dial_dom, Duration::from_secs(6))
                    .await
                {
                    Ok(t) => {
                        let mut map = sessions.lock().unwrap();
                        if let Some(ent) = map.get_mut(&key)
                            && ent.session_id == session_id
                        {
                            ent.node_id = Some(fb_id);
                        }
                        (t, fb_name)
                    }
                    Err(fb_err) => {
                        eprintln!(
                            "flit-core lan udp dial err ({orig_dst}, primary={node_name}: {first_err:#}, fb={fb_name}: {fb_err:#})"
                        );
                        let mut map = sessions.lock().unwrap();
                        if map.get(&key).is_some_and(|e| e.session_id == session_id) {
                            map.remove(&key);
                        }
                        return;
                    }
                }
            } else {
                eprintln!("flit-core lan udp dial err ({orig_dst}, node={node_name}): {first_err:#}");
                let mut map = sessions.lock().unwrap();
                if map.get(&key).is_some_and(|e| e.session_id == session_id) {
                    map.remove(&key);
                }
                return;
            }
        }
        Err(err) => {
            eprintln!("flit-core lan udp dial err ({orig_dst}, target={target}/{node_name}): {err:#}");
            let mut map = sessions.lock().unwrap();
            if map.get(&key).is_some_and(|e| e.session_id == session_id) {
                map.remove(&key);
            }
            return;
        }
    };

    let chain = if target.eq_ignore_ascii_case(&used_name) {
        vec![used_name.clone()]
    } else {
        vec![target.clone(), used_name.clone()]
    };
    // PacketTransport may multiplex many flows and exports no exclusive FD.
    let (conn_guard, mut cancel) = outbound.connections.track_with_fingerprint(
        &conn_info,
        &target,
        chain,
        &matched_rule,
        None,
        Binding::multiplexed(&conn_info, Some(first_len)),
        fp,
    );

    let mut rbuf = vec![0u8; 65536];
    let idle_dur = Duration::from_secs(60);
    let sleep = tokio::time::sleep(idle_dur);
    tokio::pin!(sleep);

    loop {
        tokio::select! {
            _ = &mut cancel => {
                break;
            }
            maybe_pkt = rx.recv() => {
                let Some(pkt) = maybe_pkt else { break; };
                if let Err(e) = transport.send_packet(&pkt).await {
                    eprintln!("flit-core lan udp send err ({orig_dst}): {e}");
                    break;
                }
                let n = pkt.len() as u64;
                conn_guard.add_upload(n);
                outbound.tx_bytes.fetch_add(n, Ordering::Relaxed);
                sleep.as_mut().reset(tokio::time::Instant::now() + idle_dur);
            }
            res = transport.recv_packet(&mut rbuf) => {
                match res {
                    Ok((n, from_addr)) if n > 0 => {
                        let reply_src = if from_addr.is_ipv4() == orig_dst.is_ipv4()
                            && !from_addr.ip().is_unspecified() && from_addr.port() != 0
                        {
                            from_addr
                        } else {
                            orig_dst
                        };
                        if let Err(e) = crate::datapath::udp_reply_pool::reply(&rbuf[..n], client_addr, reply_src) {
                            eprintln!("flit-core lan udp reply err ({reply_src} -> {client_addr}): {e}");
                        }
                        conn_guard.add_download(n as u64);
                        outbound.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        sleep.as_mut().reset(tokio::time::Instant::now() + idle_dur);
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            () = &mut sleep => {
                break;
            }
        }
    }

    let mut map = sessions.lock().unwrap();
    if map.get(&key).is_some_and(|e| e.session_id == session_id) {
        map.remove(&key);
    }
}

fn cached_geosite_cardinalities() -> Option<&'static std::collections::BTreeMap<String, u32>> {
    static CACHE: std::sync::OnceLock<Option<std::collections::BTreeMap<String, u32>>> =
        std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let candidates = [
                std::env::var_os("DAE_LOCATION_ASSET")
                    .map(|d| std::path::PathBuf::from(d).join("geosite.dat")),
                Some(std::path::PathBuf::from("/var/lib/flit/geosite.dat")),
                Some(std::path::PathBuf::from("/usr/share/flit/geosite.dat")),
                flit_routing::find_geosite_dat(),
            ];
            for path in candidates.into_iter().flatten() {
                if let Ok(tags) = flit_config::app_catalog::list_geosite_tags(&path)
                    && !tags.is_empty()
                {
                    return Some(tags.into_iter().map(|t| (t.tag, t.count)).collect());
                }
            }
            None
        })
        .as_ref()
}

fn canonicalize_device_routing_rules(
    rules: &mut Vec<honk_config::routing::RoutingRule>,
    expressions: &mut Vec<String>,
) {
    if rules.len() != expressions.len() || rules.len() <= 1 {
        return;
    }
    let perm = flit_config::app_catalog::canonical_device_rule_permutation(
        expressions,
        cached_geosite_cardinalities(),
    );
    if perm.iter().enumerate().all(|(i, &p)| i == p) {
        return;
    }
    let mut r_slots: Vec<Option<_>> = rules.drain(..).map(Some).collect();
    let mut e_slots: Vec<Option<_>> = expressions.drain(..).map(Some).collect();
    for (new_idx, idx) in perm.into_iter().enumerate() {
        if let (Some(mut r), Some(e)) = (r_slots[idx].take(), e_slots[idx].take()) {
            // Keep RoutingRule.priority strictly monotonic with the reordered slice
            // so Router::from_config's `compiled.sort_by_key(|r| r.priority)` preserves
            // canonical LPM order and stays 1:1 aligned with `rule_expressions`.
            r.priority = new_idx as u32;
            if r.name.starts_with("rule-") {
                r.name = format!("rule-{new_idx}");
            }
            rules.push(r);
            expressions.push(e);
        }
    }
}

/// Extract source-spelled rule expressions in compiled order from `config.dae` and
/// `config.d/*.dae` so `/api/v1/rules`, `/api/v1/routing/trace`, and `/api/v1/connections`
/// display human-readable expressions when `honk-core` is compiled without `native-api`.
fn extract_routing_expressions<'a>(sources: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut exprs = Vec::new();
    for raw in sources {
        let mut in_routing = false;
        let mut depth = 0i32;
        for line in raw.lines() {
            let code = line.split('#').next().unwrap_or("").trim();
            if code.is_empty() {
                continue;
            }
            if !in_routing {
                if code.starts_with("routing") && code.contains('{') {
                    in_routing = true;
                    depth = code.chars().filter(|&c| c == '{').count() as i32
                        - code.chars().filter(|&c| c == '}').count() as i32;
                    if depth <= 0 {
                        in_routing = false;
                    }
                }
                continue;
            }
            let opens = code.chars().filter(|&c| c == '{').count() as i32;
            let closes = code.chars().filter(|&c| c == '}').count() as i32;
            if depth == 1
                && let Some((lhs, _)) = code.split_once("->")
            {
                let expr = lhs.trim();
                if !expr.is_empty() {
                    exprs.push(expr.to_string());
                }
            }
            depth += opens - closes;
            if depth <= 0 {
                in_routing = false;
            }
        }
    }
    exprs
}

fn normalized_expr_tokens(expr: &str) -> String {
    expr.chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .to_ascii_lowercase()
}

// A domain matcher before the first known match could change first-match
// routing. Global proxy mode still honors earlier must rules.
fn needs_domain(router: Option<&Router>, mode: u32, flow: &ConnectionInfo) -> bool {
    if mode == 1 {
        return false;
    }
    let Some(router) = router else {
        return mode == 0;
    };
    if mode == 2
        && !router.fallback().must
        && !router.compiled_routes().iter().any(|r| r.action.must)
    {
        return false;
    }
    let hit = router.route_full(flow).map(|r| r.rule_id);
    for rule in router.compiled_routes() {
        if rule.has_domain_conditions() {
            return true;
        }
        if Some(rule.id) == hit {
            break;
        }
    }
    false
}

fn compile_fast_path(
    router: Option<&Router>,
    rule_expressions: &[String],
    mode: u32,
    generation: u64,
) -> FastPathPlan {
    let disabled = FastPathPlan {
        policy_generation: generation,
        ..true.into()
    };
    if mode != 0 {
        return disabled;
    }
    let Some(router) = router else {
        return FastPathPlan {
            global_cn_lpm_enabled: true,
            ..disabled
        };
    };
    if !router.fallback().outbound.eq_ignore_ascii_case("Proxy") || router.fallback().mark.is_some()
    {
        return disabled;
    }
    let mut overrides = Vec::new();
    let mut has_geoip_cn = false;
    for (idx, r) in router.compiled_routes().iter().enumerate() {
        if !r.action.outbound.eq_ignore_ascii_case("direct") || r.action.mark.is_some() {
            // A positive source predicate safely bounds the exception even
            // for composite rules. Let Honk evaluate the remaining conditions.
            let selector = r.conditions.iter().find(|c| {
                !c.not
                    && matches!(
                        c.predicate,
                        CompiledPredicate::Mac(_) | CompiledPredicate::SourceIp(_)
                    )
            });
            let Some(selector) = selector else {
                return disabled;
            };
            let decision = if idx == 0
                && r.conditions.len() == 1
                && r.action.mark.is_none()
                && r.action.outbound.eq_ignore_ascii_case("proxy")
            {
                FastPathDecision::Proxy
            } else {
                FastPathDecision::Userspace
            };
            let mut add = |device_key: String, cidr: Option<String>| {
                if overrides.len() >= DEVICE_MAX {
                    return false;
                }
                overrides.push(DeviceFastPathRule {
                    device_key,
                    cidr,
                    decision: Some(decision),
                    reason: r.name.clone(),
                    qos_tier: 0,
                });
                true
            };
            match &selector.predicate {
                CompiledPredicate::Mac(macs) => {
                    if macs.is_empty() {
                        return disabled;
                    }
                    for [a, b, c, d, e, f] in macs {
                        if !add(
                            format!("mac:{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"),
                            None,
                        ) {
                            return disabled;
                        }
                    }
                }
                CompiledPredicate::SourceIp(ips) => {
                    if ips.nets().is_empty() {
                        return disabled;
                    }
                    for net in ips.nets() {
                        if net.addr().is_ipv4() && !add(format!("ip:{net}"), Some(net.to_string()))
                        {
                            return disabled;
                        }
                    }
                }
                _ => unreachable!(),
            }
            continue;
        }
        let expr = if !r.expression.is_empty() {
            r.expression.as_str()
        } else {
            rule_expressions
                .get(idx)
                .map(String::as_str)
                .unwrap_or(r.name.as_str())
        };
        let norm = normalized_expr_tokens(expr);
        if norm == "dip(geoip:cn)" {
            has_geoip_cn = true;
        }
    }
    if !has_geoip_cn {
        return disabled;
    }
    FastPathPlan {
        global_cn_lpm_enabled: true,
        per_device_overrides: overrides,
        ..disabled
    }
}

#[cfg(test)]
fn kernel_direct_fastpath_allowed(
    router: Option<&Router>,
    expressions: &[String],
    mode: u32,
) -> bool {
    compile_fast_path(router, expressions, mode, 0).global_cn_lpm_enabled
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_test_router(dae_text: &str) -> (Router, Vec<String>) {
        let cfg = honk_config::parser::parse_dae_config(dae_text).expect("parse dae test config");
        let router = Router::from_config(&cfg.routing).expect("compile router");
        let exprs = extract_routing_expressions(std::iter::once(dae_text));
        (router, exprs)
    }

    #[test]
    fn kernel_direct_fastpath_allows_host_direct_only_rules_in_rule_mode() {
        let dae = r#"
routing {
    pname(oxidns) && dport(53) -> direct(must)
    pname(nexttrace) -> direct(must)
    dip(192.0.2.142) -> direct(must)
    dip(geoip:private) -> direct(must)
    domain(suffix:example.org, suffix:example.net) -> direct(must)
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}
"#;
        let (router, exprs) = compile_test_router(dae);
        assert!(kernel_direct_fastpath_allowed(Some(&router), &exprs, 0));
        assert!(!kernel_direct_fastpath_allowed(Some(&router), &exprs, 1));
        assert!(!kernel_direct_fastpath_allowed(Some(&router), &exprs, 2));
    }

    #[test]
    fn kernel_direct_fastpath_disables_on_proxy_group_block_mark_or_missing_cn() {
        let with_mac_proxy = r#"
routing {
    mac('aa:bb:cc:dd:ee:ff') -> Proxy
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}
"#;
        let (r1, e1) = compile_test_router(with_mac_proxy);
        let plan = compile_fast_path(Some(&r1), &e1, 0, 7);
        assert!(plan.global_cn_lpm_enabled);
        assert_eq!(plan.per_device_overrides.len(), 1);
        assert_eq!(
            plan.per_device_overrides[0].device_key,
            "mac:aa:bb:cc:dd:ee:ff"
        );
        assert_eq!(
            plan.per_device_overrides[0].decision,
            Some(FastPathDecision::Proxy)
        );
        assert_eq!(plan.policy_generation, 7);

        let with_group = r#"
routing {
    domain(suffix:youtube.com) -> G_node
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}
"#;
        let (r2, e2) = compile_test_router(with_group);
        assert!(!kernel_direct_fastpath_allowed(Some(&r2), &e2, 0));

        let with_block = r#"
routing {
    l4proto(udp) && dport(443) -> block
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}
"#;
        let (r3, e3) = compile_test_router(with_block);
        assert!(!kernel_direct_fastpath_allowed(Some(&r3), &e3, 0));

        let with_mark = r#"
routing {
    dip(geoip:cn) -> direct(mark: 0x10)
    domain(geosite:cn) -> direct
    fallback: Proxy
}
"#;
        let (r4, e4) = compile_test_router(with_mark);
        assert!(!kernel_direct_fastpath_allowed(Some(&r4), &e4, 0));

        let only_geoip_cn = r#"
routing {
    dip(geoip:cn) -> direct
    fallback: Proxy
}
"#;
        let (r5, e5) = compile_test_router(only_geoip_cn);
        assert!(kernel_direct_fastpath_allowed(Some(&r5), &e5, 0));

        let missing_geoip = r#"
routing {
    domain(geosite:cn) -> direct
    fallback: Proxy
}
"#;
        let (r_no_ip, e_no_ip) = compile_test_router(missing_geoip);
        assert!(!kernel_direct_fastpath_allowed(Some(&r_no_ip), &e_no_ip, 0));

        let non_proxy_fallback = r#"
routing {
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: direct
}
"#;
        let (r6, e6) = compile_test_router(non_proxy_fallback);
        assert!(!kernel_direct_fastpath_allowed(Some(&r6), &e6, 0));
    }

    #[test]
    fn peek_only_for_unresolved_domain_precedence() {
        let flow = ConnectionInfo {
            domain: None,
            dst_ip: "203.0.113.1".parse().unwrap(),
            dst_port: 443,
            src_ip: "192.168.1.8".parse().unwrap(),
            src_port: 1234,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        for (first, second, expected) in [
            (
                "dport(443) -> direct",
                "domain(suffix:test.org) -> block",
                false,
            ),
            (
                "domain(suffix:test.org) -> block",
                "dport(443) -> direct",
                true,
            ),
            ("dport(80) -> direct", "dport(22) -> block", false),
        ] {
            let (router, _) = compile_test_router(&format!(
                "routing {{\n {first}\n {second}\n fallback: Proxy\n}}"
            ));
            assert_eq!(needs_domain(Some(&router), 0, &flow), expected);
            assert!(!needs_domain(Some(&router), 1, &flow));
            assert!(!needs_domain(Some(&router), 2, &flow));
        }
    }

    #[test]
    fn composite_device_rule_defers_only_source_subnet() {
        let (router, e) = compile_test_router(
            "routing {\n sip(192.168.1.0/24) && dport(443) -> block\n domain(geosite:cn) -> direct\n dip(geoip:cn) -> direct\n fallback: Proxy\n}",
        );
        let p = compile_fast_path(Some(&router), &e, 0, 1);
        assert!(p.global_cn_lpm_enabled);
        assert_eq!(
            p.per_device_overrides[0].cidr.as_deref(),
            Some("192.168.1.0/24")
        );
        assert_eq!(
            p.per_device_overrides[0].decision,
            Some(FastPathDecision::Userspace)
        );
    }

    #[tokio::test]
    async fn direct_ipv6_cancellation_clears_traffic_class() {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let dst = listener.local_addr().unwrap();
        let flow = ConnectionInfo {
            domain: None,
            dst_ip: dst.ip(),
            dst_port: dst.port(),
            src_ip: dst.ip(),
            src_port: 1234,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: Some(34),
        };
        let (socket, binding) = direct_connection(dst, None, &flow).await.unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let probe = socket2::SockRef::from(&socket).try_clone().unwrap();
        let (ready, wait) = oneshot::channel();
        let task = tokio::spawn(async move {
            let owner = Connections::default();
            let (guard, _stop) = owner.track(&flow, "direct", vec![], "test", None, binding);
            ready.send(()).unwrap();
            std::future::pending::<()>().await;
            drop(guard);
            drop(socket);
        });
        wait.await.unwrap();
        assert_eq!(probe.tclass_v6().unwrap() & 0xfc, 34 << 2);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(probe.tclass_v6().unwrap() & 0xfc, 0);
    }

    #[test]
    fn builtin_protection_invariants_hold_even_under_global_proxy_mode() {
        let mut diags = Vec::new();
        let config = honk_config::parser::parse_dae_sources(
            &[(
                std::path::PathBuf::from("test.dae"),
                Arc::from("node {\n test-node: 'socks5://203.0.113.10:443'\n}\ngroup {\n Proxy {\n }\n}\nrouting {\n fallback: Proxy\n}\n"),
            )],
            honk_config::parser::SourceLimits::DEFAULT,
            &mut diags,
        )
        .unwrap()
        .config;
        let node = config.nodes[0].clone();
        let (router, _) = compile_test_router("routing {\n fallback: Proxy\n}");
        let (reg, _) =
            LanePoolRegistry::from_honk_nodes(&config.nodes, LanePoolOptions::default());
        let outbound = Core7Outbound {
            generation: RwLock::new(Arc::new(reg)),
            active: Arc::new(RwLock::new((node.id, node.name.clone(), node.protocol()))),
            selector_warm_lock: Arc::new(tokio::sync::Mutex::new(())),
            healthy_order: RwLock::new(vec![node.id]),
            mux_warm_carriers: 1,
            proxy_server_ips: RwLock::new(vec![Ipv4Addr::new(203, 0, 113, 10)]),
            candidate_nodes: RwLock::new(vec![(
                node.id,
                node.name.clone(),
                node.protocol(),
                node.host.clone(),
                node.port,
            )]),
            resolved_node_ips: RwLock::new(HashMap::new()),
            active_dial_fail_streak: AtomicU32::new(0),
            manual_pinned: AtomicBool::new(false),
            on_dataplane_failover: RwLock::new(None),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            direct_tx_bytes: AtomicU64::new(0),
            direct_rx_bytes: AtomicU64::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            connections: Connections::default(),
            router: RwLock::new(Some(Arc::new(router))),
            rule_expressions: RwLock::new(Vec::new()),
            groups: RwLock::new(Arc::new(FlitGroupManager::new(&config.groups, &config.nodes))),
            mode: AtomicU32::new(2), // global proxy mode
            config_gen: AtomicU64::new(1),
            arp_cache: Mutex::new((Instant::now(), HashMap::new())),
            uring_pool: RwLock::new(None),
        };

        let make_flow = |dst_ip: IpAddr, dst_port: u16, process: Option<&str>| ConnectionInfo {
            domain: None,
            dst_ip,
            dst_port,
            src_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 28)),
            src_port: 54321,
            protocol: "tcp",
            process_name: process.map(str::to_string),
            mac: None,
            dscp: None,
        };

        // OxiDNS port 53 forced direct, port 443 DoH follows Proxy in global mode
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53, Some("oxidns"))),
            ("direct".to_string(), "builtin:oxidns_dns".to_string(), None)
        );
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443, Some("oxidns"))),
            ("Proxy".to_string(), "全局代理".to_string(), None)
        );
        // nexttrace forced direct
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443, Some("nexttrace"))),
            ("direct".to_string(), "builtin:nexttrace".to_string(), None)
        );
        // RFC1918 / loopback / multicast / ULA forced direct; Fake-IP 198.18.0.1 is NOT bypassed
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)), 80, None)),
            ("direct".to_string(), "builtin:private_ip".to_string(), None)
        );
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 251)), 5353, None)),
            ("direct".to_string(), "builtin:private_ip".to_string(), None)
        );
        assert!(!is_builtin_direct_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)), 443, None)),
            ("Proxy".to_string(), "全局代理".to_string(), None)
        );
        // Proxy server IP forced direct even under global proxy mode
        assert_eq!(
            outbound.route(&make_flow(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 443, None)),
            ("direct".to_string(), "builtin:proxy_server_ip".to_string(), None)
        );
    }

    #[test]
    fn loads_zero_node_config_in_standby_direct_mode() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.dae");
        std::fs::write(
            &cfg_path,
            "global {\n}\nnode {\n}\ngroup {\n Proxy {\n filter: name(direct)\n }\n}\nrouting {\n dip(geoip:cn) -> direct\n fallback: Proxy\n}\n",
        )
        .unwrap();
        let outbound = Core7Outbound::load_from_dae(&cfg_path, None).unwrap();
        assert_eq!(outbound.active_node().2, NodeProtocol::Direct);
        assert_eq!(outbound.active_node().1, "direct");
        assert!(outbound.candidate_nodes_snapshot().is_empty());
        assert_eq!(outbound.route_node("Proxy").unwrap().2, NodeProtocol::Direct);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sockmap_defaults_disabled_and_fionread_tracks_queued_bytes() {
        if std::env::var("FLIT_EXPERIMENTAL_SOCKMAP").as_deref() != Ok("1") {
            assert!(!sockmap_enabled());
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (mut cli, (mut srv, _)) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        cli.write_all(&[0x42u8; 4096]).await.unwrap();
        srv.readable().await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(fionread(srv.as_raw_fd()).unwrap(), 4096);
        let mut buf = vec![0u8; 4096];
        srv.read_exact(&mut buf).await.unwrap();
        assert_eq!(fionread(srv.as_raw_fd()).unwrap(), 0);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sockmap_direct_relay_preserves_sha256_on_pipelined_and_half_close() {
        if unsafe { libc::geteuid() } != 0 || !crate::kernel7::probe().bpf_arena {
            eprintln!("skipping sockmap kernel test: requires root + Linux 7.x bpf_arena");
            return;
        }
        let bpf = crate::bpf_ffi::Core7Bpf::load_gateway(false).expect("load gateway bpf");
        bpf.arena.set_datapath_ready(true);
        bpf.attach_sockmap().expect("attach sockmap");

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.dae");
        std::fs::write(
            &cfg_path,
            "global {}\nnode {}\ngroup { Proxy { filter: name(direct) } }\nrouting { fallback: Proxy }\n",
        )
        .unwrap();
        let ob = Core7Outbound::load_from_dae(&cfg_path, None).unwrap();

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let (c, (s, _)) = tokio::try_join!(TcpStream::connect(a), l.accept()).unwrap();
            let _ = c.set_nodelay(true);
            let _ = s.set_nodelay(true);
            (c, s)
        }
        let (mut client_end, relay_in) = tcp_pair().await;
        let (relay_out, mut upstream_end) = tcp_pair().await;

        let flow = ConnectionInfo {
            domain: None,
            dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dst_port: 80,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: 50000,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        let relay_task = tokio::spawn(async move {
            let (conn_guard, cancel) = ob.connections.track_with_fingerprint(
                &flow,
                "direct",
                vec!["direct".into()],
                "test",
                None,
                Binding::new(&flow, None, Some(relay_out.as_raw_fd())),
                fingerprint::inspect_tcp(None, None, flow.dst_ip, flow.dst_port),
            );
            relay_direct(&bpf, relay_in, relay_out, &conn_guard, &ob, cancel).await;
            bpf.arena.header().sockmap_redirect_bytes
        });

        let up_total = 4 * 1024 * 1024usize;
        let down_total = 4 * 1024 * 1024usize;
        let up_data: Vec<u8> = (0..up_total).map(|i| (i.wrapping_mul(31) ^ 0x5A) as u8).collect();
        let down_data: Vec<u8> = (0..down_total).map(|i| (i.wrapping_mul(17) ^ 0xA5) as u8).collect();
        let up_expected = up_data.clone();
        let down_expected = down_data.clone();

        let cli_fut = async move {
            client_end.write_all(&up_data[..1024]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            client_end.write_all(&up_data[1024..]).await.unwrap();
            client_end.shutdown().await.unwrap();
            let mut got = Vec::with_capacity(down_total);
            client_end.read_to_end(&mut got).await.unwrap();
            got
        };
        let up_fut = async move {
            let mut got = Vec::with_capacity(up_total);
            upstream_end.read_to_end(&mut got).await.unwrap();
            upstream_end.write_all(&down_data).await.unwrap();
            upstream_end.shutdown().await.unwrap();
            got
        };
        let (down_got, up_got) = tokio::time::timeout(
            Duration::from_secs(15),
            async { tokio::join!(cli_fut, up_fut) },
        )
        .await
        .expect("sockmap relay timeout");
        let redirected = relay_task.await.unwrap();
        assert_eq!(up_got.len(), up_expected.len());
        assert_eq!(up_got, up_expected);
        assert_eq!(down_got.len(), down_expected.len());
        assert_eq!(down_got, down_expected);
        assert!(
            redirected >= (up_total + down_total - 1024) as u64,
            "expected both directions via sockmap (>= {}), got {redirected}",
            up_total + down_total - 1024
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sockmap_direct_relay_slow_reader_backpressure_is_lossless() {
        if unsafe { libc::geteuid() } != 0 || !crate::kernel7::probe().bpf_arena {
            eprintln!("skipping sockmap kernel test: requires root + Linux 7.x bpf_arena");
            return;
        }
        let bpf = crate::bpf_ffi::Core7Bpf::load_gateway(false).expect("load gateway bpf");
        bpf.arena.set_datapath_ready(true);
        bpf.attach_sockmap().expect("attach sockmap");

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.dae");
        std::fs::write(
            &cfg_path,
            "global {}\nnode {}\ngroup { Proxy { filter: name(direct) } }\nrouting { fallback: Proxy }\n",
        )
        .unwrap();
        let ob = Core7Outbound::load_from_dae(&cfg_path, None).unwrap();

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let (c, (s, _)) = tokio::try_join!(TcpStream::connect(a), l.accept()).unwrap();
            let _ = c.set_nodelay(true);
            let _ = s.set_nodelay(true);
            (c, s)
        }
        let (mut client_end, relay_in) = tcp_pair().await;
        let (relay_out, mut upstream_end) = tcp_pair().await;

        let flow = ConnectionInfo {
            domain: None,
            dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dst_port: 80,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: 50001,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        let relay_task = tokio::spawn(async move {
            let (conn_guard, cancel) = ob.connections.track_with_fingerprint(
                &flow,
                "direct",
                vec!["direct".into()],
                "test",
                None,
                Binding::new(&flow, None, Some(relay_out.as_raw_fd())),
                fingerprint::inspect_tcp(None, None, flow.dst_ip, flow.dst_port),
            );
            relay_direct(&bpf, relay_in, relay_out, &conn_guard, &ob, cancel).await;
            bpf.arena.header().sockmap_redirect_bytes
        });

        let up_total = 2 * 1024 * 1024usize;
        let up_data: Vec<u8> = (0..up_total).map(|i| (i.wrapping_mul(29) ^ 0x3C) as u8).collect();
        let up_expected = up_data.clone();

        let cli_fut = async move {
            client_end.write_all(&up_data[..1024]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            client_end.write_all(&up_data[1024..]).await.unwrap();
            client_end.shutdown().await.unwrap();
            let mut tail = Vec::new();
            let _ = client_end.read_to_end(&mut tail).await;
        };
        let up_fut = async move {
            let mut got = Vec::with_capacity(up_total);
            let mut chunk = [0u8; 16 * 1024];
            loop {
                let n = upstream_end.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&chunk[..n]);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            upstream_end.shutdown().await.unwrap();
            got
        };
        let ((), up_got) = tokio::time::timeout(
            Duration::from_secs(20),
            async { tokio::join!(cli_fut, up_fut) },
        )
        .await
        .expect("sockmap slow reader timeout");
        let redirected = relay_task.await.unwrap();
        assert_eq!(up_got.len(), up_expected.len());
        assert_eq!(up_got, up_expected);
        assert!(redirected > 0, "expected sockmap_redirect_bytes > 0, got {redirected}");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sockmap_direct_relay_simultaneous_bidirectional_4mib_is_lossless() {
        if unsafe { libc::geteuid() } != 0 || !crate::kernel7::probe().bpf_arena {
            eprintln!("skipping sockmap kernel test: requires root + Linux 7.x bpf_arena");
            return;
        }
        let bpf = crate::bpf_ffi::Core7Bpf::load_gateway(false).expect("load gateway bpf");
        bpf.arena.set_datapath_ready(true);
        bpf.attach_sockmap().expect("attach sockmap");

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.dae");
        std::fs::write(
            &cfg_path,
            "global {}\nnode {}\ngroup { Proxy { filter: name(direct) } }\nrouting { fallback: Proxy }\n",
        )
        .unwrap();
        let ob = Core7Outbound::load_from_dae(&cfg_path, None).unwrap();

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let (c, (s, _)) = tokio::try_join!(TcpStream::connect(a), l.accept()).unwrap();
            let _ = c.set_nodelay(true);
            let _ = s.set_nodelay(true);
            (c, s)
        }
        let (client_end, relay_in) = tcp_pair().await;
        let (relay_out, upstream_end) = tcp_pair().await;

        let flow = ConnectionInfo {
            domain: None,
            dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dst_port: 80,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: 50002,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        let relay_task = tokio::spawn(async move {
            let (conn_guard, cancel) = ob.connections.track_with_fingerprint(
                &flow,
                "direct",
                vec!["direct".into()],
                "test",
                None,
                Binding::new(&flow, None, Some(relay_out.as_raw_fd())),
                fingerprint::inspect_tcp(None, None, flow.dst_ip, flow.dst_port),
            );
            relay_direct(&bpf, relay_in, relay_out, &conn_guard, &ob, cancel).await;
            bpf.arena.header().sockmap_redirect_bytes
        });

        let total = 4 * 1024 * 1024usize;
        let up_data: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(37) ^ 0x11) as u8).collect();
        let down_data: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(41) ^ 0xEE) as u8).collect();
        let up_expected = up_data.clone();
        let down_expected = down_data.clone();

        let (mut cli_r, mut cli_w) = client_end.into_split();
        let (mut up_r, mut up_w) = upstream_end.into_split();
        tokio::time::sleep(Duration::from_millis(50)).await;

        let (((), down_got), ((), up_got)) = tokio::time::timeout(
            Duration::from_secs(20),
            async {
                tokio::join!(
                    async {
                        tokio::join!(
                            async move {
                                cli_w.write_all(&up_data).await.unwrap();
                                cli_w.shutdown().await.unwrap();
                            },
                            async move {
                                let mut got = Vec::with_capacity(total);
                                cli_r.read_to_end(&mut got).await.unwrap();
                                got
                            }
                        )
                    },
                    async {
                        tokio::join!(
                            async move {
                                up_w.write_all(&down_data).await.unwrap();
                                up_w.shutdown().await.unwrap();
                            },
                            async move {
                                let mut got = Vec::with_capacity(total);
                                up_r.read_to_end(&mut got).await.unwrap();
                                got
                            }
                        )
                    }
                )
            },
        )
        .await
        .expect("sockmap bidirectional timeout");
        let redirected = relay_task.await.unwrap();
        assert_eq!(up_got.len(), up_expected.len());
        assert_eq!(up_got, up_expected);
        assert_eq!(down_got.len(), down_expected.len());
        assert_eq!(down_got, down_expected);
        assert!(
            redirected >= (total) as u64,
            "expected sockmap_redirect_bytes >= {total}, got {redirected}"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn copy_bidirectional_uring_matches_sha256_and_propagates_half_close() {
        use crate::datapath::uring_relay::Core7UringPool;
        let pool = Core7UringPool::new(2, Some(4096), None).expect("init Core7UringPool");
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.dae");
        std::fs::write(
            &cfg_path,
            "global {}\nnode {}\ngroup { Proxy { filter: name(direct) } }\nrouting { fallback: Proxy }\n",
        )
        .unwrap();
        let ob = Core7Outbound::load_from_dae(&cfg_path, None).unwrap();

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let (c, (s, _)) = tokio::try_join!(TcpStream::connect(a), l.accept()).unwrap();
            let _ = c.set_nodelay(true);
            let _ = s.set_nodelay(true);
            (c, s)
        }
        let (mut cli_end, relay_cli) = tcp_pair().await;
        let (relay_rem, mut rem_end) = tcp_pair().await;

        let flow = ConnectionInfo {
            domain: None,
            dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            dst_port: 443,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: 50005,
            protocol: "tcp",
            process_name: None,
            mac: None,
            dscp: None,
        };
        let pool_relay = Arc::clone(&pool);
        let relay_task = tokio::spawn(async move {
            let (conn_guard, cancel) = ob.connections.track_with_fingerprint(
                &flow,
                "Proxy",
                vec!["Proxy".into()],
                "test",
                None,
                Binding::new(&flow, None, Some(relay_rem.as_raw_fd())),
                fingerprint::inspect_tcp(None, None, flow.dst_ip, flow.dst_port),
            );
            copy_bidirectional_uring(
                relay_cli,
                relay_rem,
                &conn_guard,
                &ob,
                false,
                &pool_relay,
                cancel,
            )
            .await
            .expect("copy_bidirectional_uring failed");
        });

        let total = 4 * 1024 * 1024usize;
        let up_data: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(23) ^ 0x33) as u8).collect();
        let down_data: Vec<u8> = (0..total).map(|i| (i.wrapping_mul(47) ^ 0xCC) as u8).collect();
        let up_expected = up_data.clone();
        let down_expected = down_data.clone();

        let cli_fut = async move {
            cli_end.write_all(&up_data).await.unwrap();
            cli_end.shutdown().await.unwrap();
            let mut got = Vec::with_capacity(total);
            cli_end.read_to_end(&mut got).await.unwrap();
            got
        };
        let rem_fut = async move {
            let mut got = Vec::with_capacity(total);
            rem_end.read_to_end(&mut got).await.unwrap();
            rem_end.write_all(&down_data).await.unwrap();
            rem_end.shutdown().await.unwrap();
            got
        };
        let (down_got, up_got) = tokio::time::timeout(
            Duration::from_secs(20),
            async { tokio::join!(cli_fut, rem_fut) },
        )
        .await
        .expect("copy_bidirectional_uring timeout");
        relay_task.await.unwrap();
        assert_eq!(up_got.len(), up_expected.len());
        assert_eq!(up_got, up_expected);
        assert_eq!(down_got.len(), down_expected.len());
        assert_eq!(down_got, down_expected);

        for _ in 0..50 {
            if pool.metrics_snapshot().active_pinned_slots == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m = pool.metrics_snapshot();
        assert_eq!(m.rx_bytes, total as u64);
        assert!(m.zc_tx_bytes > 0 || m.regular_sends > 0, "expected tx activity: {m:?}");
        assert_eq!(m.active_pinned_slots, 0, "slab leak: {m:?}");
        assert_eq!(m.pbuf_bufs_inflight, 0, "pbuf leak: {m:?}");
        pool.shutdown();
    }

    #[tokio::test]
    async fn coalesce_ready_reads_batches_ready_chunks_without_blocking_on_pending() {
        use std::collections::VecDeque;
        use std::pin::Pin;
        use std::task::{Context, Poll};

        struct MockChunks(VecDeque<Option<Vec<u8>>>);
        impl AsyncRead for MockChunks {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                match self.0.pop_front() {
                    Some(Some(bytes)) => {
                        let take = bytes.len().min(buf.remaining());
                        buf.put_slice(&bytes[..take]);
                        if take < bytes.len() {
                            self.0.push_front(Some(bytes[take..].to_vec()));
                        }
                        Poll::Ready(Ok(()))
                    }
                    Some(None) => Poll::Pending,
                    None => Poll::Ready(Ok(())),
                }
            }
        }

        let mut dst = vec![0u8; 64 * 1024];
        let mut r1 = MockChunks(VecDeque::from([
            Some(vec![1u8; 4096]),
            Some(vec![2u8; 4096]),
            Some(vec![3u8; 4096]),
            None,
        ]));
        let n1 = coalesce_ready_reads(&mut r1, &mut dst, 64 * 1024).await.unwrap();
        assert_eq!(n1, 12_288);

        let mut r2 = MockChunks(VecDeque::from([Some(vec![7u8; 1024]), None]));
        let n2 = coalesce_ready_reads(&mut r2, &mut dst, 64 * 1024).await.unwrap();
        assert_eq!(n2, 1024);

        let mut r3 = MockChunks(VecDeque::from([
            Some(vec![5u8; 64 * 1024]),
            Some(vec![6u8; 4096]),
        ]));
        let n3 = coalesce_ready_reads(&mut r3, &mut dst, 64 * 1024).await.unwrap();
        assert_eq!(n3, 65_536);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn copy_bidirectional_uring_slow_reader_triggers_send_fallback_sha256_integrity() {
        use crate::datapath::uring_relay::{Core7UringPool, UringPoolConfig};
        let cfg = UringPoolConfig {
            shards: 1,
            send_slots_per_shard: 2,
            pbuf_count_per_shard: 64,
            pbuf_size: 16 * 1024,
            ring_entries: 256,
            max_inflight_recv_per_conn: 4,
        };
        let pool = Core7UringPool::with_config(cfg, None).expect("init narrow-send pool");
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.dae");
        std::fs::write(
            &cfg_path,
            "node {\n t: 'socks5://127.0.0.1:1080'\n}\ngroup {\n Proxy {}\n}\nrouting {\n fallback: Proxy\n}\n",
        )
        .unwrap();
        let ob = Arc::new(Core7Outbound::load_from_dae(&cfg_path, None).unwrap());

        async fn tcp_pair() -> (TcpStream, TcpStream) {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = l.local_addr().unwrap();
            let (c, (s, _)) = tokio::try_join!(TcpStream::connect(a), l.accept()).unwrap();
            let _ = c.set_nodelay(true);
            let _ = s.set_nodelay(true);
            (c, s)
        }

        let total = 2 * 1024 * 1024usize;
        let mut tasks = Vec::new();
        for i in 0..8usize {
            let pool_i = Arc::clone(&pool);
            let ob_i = Arc::clone(&ob);
            tasks.push(tokio::spawn(async move {
                let (mut cli_end, relay_cli) = tcp_pair().await;
                let (relay_rem, mut rem_end) = tcp_pair().await;
                let flow = ConnectionInfo {
                    domain: None,
                    dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    dst_port: 443,
                    src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                    src_port: 51000 + i as u16,
                    protocol: "tcp",
                    process_name: None,
                    mac: None,
                    dscp: None,
                };
                let down_data: Vec<u8> = (0..total)
                    .map(|j| ((j.wrapping_mul(37) ^ (i * 17)) & 0xff) as u8)
                    .collect();
                let exp = down_data.clone();
                let relay = tokio::spawn(async move {
                    let (conn_guard, cancel) = ob_i.connections.track_with_fingerprint(
                        &flow,
                        "Proxy",
                        vec!["Proxy".into()],
                        "test",
                        None,
                        Binding::new(&flow, None, Some(relay_rem.as_raw_fd())),
                        fingerprint::inspect_tcp(None, None, flow.dst_ip, flow.dst_port),
                    );
                    copy_bidirectional_uring(
                        relay_cli,
                        relay_rem,
                        &conn_guard,
                        &ob_i,
                        false,
                        &pool_i,
                        cancel,
                    )
                    .await
                    .unwrap();
                });
                let writer = tokio::spawn(async move {
                    rem_end.write_all(&down_data).await.unwrap();
                    let _ = rem_end.shutdown().await;
                });
                let mut got = Vec::with_capacity(total);
                let mut chunk = vec![0u8; 32 * 1024];
                loop {
                    let n = cli_end.read(&mut chunk).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&chunk[..n]);
                    if got.len() % (256 * 1024) == 0 {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
                writer.await.unwrap();
                relay.await.unwrap();
                assert_eq!(got.len(), exp.len(), "stream {i} len mismatch");
                assert_eq!(got, exp, "stream {i} byte reordering/corruption");
            }));
        }
        for t in tasks {
            tokio::time::timeout(Duration::from_secs(30), t)
                .await
                .expect("slow reader test timeout")
                .unwrap();
        }
        for _ in 0..50 {
            let m = pool.metrics_snapshot();
            if m.active_pinned_slots == 0 && m.pbuf_bufs_inflight == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let m = pool.metrics_snapshot();
        assert_eq!(m.active_pinned_slots, 0, "send slab leak: {m:?}");
        assert_eq!(m.pbuf_bufs_inflight, 0, "pbuf leak: {m:?}");
        // Record whether fallback fired under contention (may be 0 on very fast loopback).
        eprintln!("slow_reader fallback_sends={} regular={} zc={}", m.fallback_sends, m.regular_sends, m.zc_sends);
        pool.shutdown();
    }

    #[test]
    fn reconcile_bypass_ip4s_prunes_stale_literals_and_removed_domains() {
        let old_lit_id = Uuid::new_v4();
        let kept_lit_id = Uuid::new_v4();
        let kept_dom_old_id = Uuid::new_v4();
        let kept_dom_new_id = Uuid::new_v4();
        let removed_dom_id = Uuid::new_v4();
        let new_lit_id = Uuid::new_v4();

        let ip_old_lit = Ipv4Addr::new(198, 51, 100, 1);
        let ip_kept_lit = Ipv4Addr::new(198, 51, 100, 2);
        let ip_new_lit = Ipv4Addr::new(198, 51, 100, 3);
        let ip_kept_dom = Ipv4Addr::new(203, 0, 113, 10);
        let ip_removed_dom = Ipv4Addr::new(203, 0, 113, 20);

        let old_cands = vec![
            (old_lit_id, "old-lit".into(), NodeProtocol::Socks5, ip_old_lit.to_string(), 443),
            (kept_lit_id, "kept-lit".into(), NodeProtocol::Socks5, ip_kept_lit.to_string(), 443),
            (kept_dom_old_id, "kept-dom".into(), NodeProtocol::Socks5, "Keep.Example.com".into(), 443),
            (removed_dom_id, "rem-dom".into(), NodeProtocol::Socks5, "gone.example.com".into(), 443),
        ];
        let old_proxy_ips = vec![ip_old_lit, ip_kept_lit];
        let mut old_resolved = HashMap::new();
        old_resolved.insert(old_lit_id, vec![ip_old_lit]);
        old_resolved.insert(kept_lit_id, vec![ip_kept_lit]);
        old_resolved.insert(kept_dom_old_id, vec![ip_kept_dom]);
        old_resolved.insert(removed_dom_id, vec![ip_removed_dom]);

        let new_cands = vec![
            (kept_lit_id, "kept-lit".into(), NodeProtocol::Socks5, ip_kept_lit.to_string(), 443),
            (new_lit_id, "new-lit".into(), NodeProtocol::Socks5, ip_new_lit.to_string(), 443),
            (kept_dom_new_id, "kept-dom".into(), NodeProtocol::Socks5, "keep.example.com".into(), 443),
        ];

        let (new_proxy, new_resolved, stale) =
            reconcile_bypass_ip4s(&old_cands, &old_proxy_ips, &old_resolved, &new_cands);
        assert_eq!(new_proxy, vec![ip_kept_lit, ip_new_lit]);
        assert_eq!(new_resolved.get(&kept_dom_new_id), Some(&vec![ip_kept_dom]));
        assert_eq!(new_resolved.get(&kept_lit_id), Some(&vec![ip_kept_lit]));
        assert_eq!(new_resolved.get(&new_lit_id), Some(&vec![ip_new_lit]));
        assert!(!new_resolved.contains_key(&old_lit_id));
        assert!(!new_resolved.contains_key(&removed_dom_id));
        assert_eq!(stale, vec![ip_old_lit, ip_removed_dom]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lan_udp_miss_uses_arena_fastpath_hint_without_overriding_builtins() {
        use crate::arena::{CORE7_OUT_DIRECT, CORE7_ROUTE_MODE_RULE};

        let mut diags = Vec::new();
        let config = honk_config::parser::parse_dae_sources(
            &[(
                std::path::PathBuf::from("test.dae"),
                Arc::from("node {\n test-node: 'socks5://203.0.113.10:443'\n}\ngroup {\n Proxy {\n }\n}\nrouting {\n fallback: Proxy\n}\n"),
            )],
            honk_config::parser::SourceLimits::DEFAULT,
            &mut diags,
        )
        .unwrap()
        .config;
        let node = config.nodes[0].clone();
        let (router, _) = compile_test_router("routing {\n fallback: Proxy\n}");
        let (reg, _) =
            LanePoolRegistry::from_honk_nodes(&config.nodes, LanePoolOptions::default());
        let outbound = Core7Outbound {
            generation: RwLock::new(Arc::new(reg)),
            active: Arc::new(RwLock::new((node.id, node.name.clone(), node.protocol()))),
            selector_warm_lock: Arc::new(tokio::sync::Mutex::new(())),
            healthy_order: RwLock::new(vec![node.id]),
            mux_warm_carriers: 1,
            proxy_server_ips: RwLock::new(vec![Ipv4Addr::new(203, 0, 113, 10)]),
            candidate_nodes: RwLock::new(vec![(
                node.id,
                node.name.clone(),
                node.protocol(),
                node.host.clone(),
                node.port,
            )]),
            resolved_node_ips: RwLock::new(HashMap::new()),
            active_dial_fail_streak: AtomicU32::new(0),
            manual_pinned: AtomicBool::new(false),
            on_dataplane_failover: RwLock::new(None),
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            direct_tx_bytes: AtomicU64::new(0),
            direct_rx_bytes: AtomicU64::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            connections: Connections::default(),
            router: RwLock::new(Some(Arc::new(router))),
            rule_expressions: RwLock::new(Vec::new()),
            groups: RwLock::new(Arc::new(FlitGroupManager::new(&config.groups, &config.nodes))),
            mode: AtomicU32::new(0),
            config_gen: AtomicU64::new(1),
            arp_cache: Mutex::new((Instant::now(), HashMap::new())),
            uring_pool: RwLock::new(None),
        };

        let tb = crate::projection::test_support::TestBridge::new();
        tb.view.set_routing_mode(CORE7_ROUTE_MODE_RULE);
        let direct_ip = Ipv4Addr::new(180, 101, 51, 73);
        tb.view
            .upsert_projection(direct_ip, "www.baidu.com", CORE7_OUT_DIRECT, 0, 0);

        let src: SocketAddr = "192.168.0.50:55555".parse().unwrap();
        let (_, target, rule, _) = classify_lan_udp_miss_with_arena(
            &outbound,
            &tb.view,
            &tb.bridge,
            src,
            SocketAddr::new(IpAddr::V4(direct_ip), 443),
            |_| panic!("fastpath hint should skip L2 resolution"),
        );
        assert_eq!(target, "direct");
        assert_eq!(rule, "arena:fastpath_direct");
        assert_eq!(tb.view.header().udp_fastpath_direct_pkts, 1);

        // Device CIDR Proxy hint applies to public destinations, but never overrides private/proxy IPs.
        tb.view
            .apply_fast_path_plan(&FastPathPlan {
                policy_generation: 1,
                global_cn_lpm_enabled: true,
                per_device_overrides: vec![DeviceFastPathRule {
                    device_key: "ip:192.168.0.50/32".into(),
                    cidr: Some("192.168.0.50/32".into()),
                    decision: Some(FastPathDecision::Proxy),
                    reason: "device_proxy".into(),
                    qos_tier: 0,
                }],
            })
            .unwrap();
        let (_, target, rule, _) = classify_lan_udp_miss_with_arena(
            &outbound,
            &tb.view,
            &tb.bridge,
            src,
            "8.8.8.8:443".parse().unwrap(),
            |_| panic!("fastpath proxy hint should skip L2 resolution"),
        );
        assert_eq!(target, "Proxy");
        assert_eq!(rule, "arena:fastpath_proxy");
        assert_eq!(tb.view.header().udp_fastpath_proxy_pkts, 1);

        let mut l2_called = false;
        let (_, target, rule, _) = classify_lan_udp_miss_with_arena(
            &outbound,
            &tb.view,
            &tb.bridge,
            src,
            "203.0.113.10:443".parse().unwrap(),
            |_| {
                l2_called = true;
                (None, None)
            },
        );
        assert!(l2_called);
        assert_eq!(target, "direct");
        assert_eq!(rule, "builtin:proxy_server_ip");
        assert_eq!(tb.view.header().udp_fastpath_proxy_pkts, 1);
    }

    #[tokio::test]
    async fn flit_lane_warm_pool_snapshot_and_legacy_node_graceful_skip() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let srv_addr = std_listener.local_addr().unwrap();
        drop(std_listener);

        let bundle = flit_lane::config::generate_server_bundle(&flit_lane::KeygenOptions {
            host: "127.0.0.1".into(),
            port: srv_addr.port(),
            sni: "localhost".into(),
            node_name: "bwg_lane".into(),
            lanes: 5,
        })
        .unwrap();
        let listener = tokio::net::TcpListener::bind(srv_addr).await.unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_cfg = bundle.server_config.clone();
        let srv_task = tokio::spawn(async move {
            let _ = flit_lane::server::serve_with_shutdown(listener, srv_cfg, shutdown_rx).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        std::fs::write(
            &cfg,
            format!(
                "node {{\n    legacy_vless: 'vless://11111111-1111-4111-8111-111111111111@203.0.113.10:443?encryption=none&security=tls&sni=example.com#legacy'\n    unsupported_juicity: 'juicity://00000000-0000-0000-0000-000000000000:pass@203.0.113.11:443?sni=example.com#juicity'\n    bwg_lane: '{}'\n}}\ngroup {{\n    Proxy {{\n        filter: name(legacy_vless, unsupported_juicity, bwg_lane)\n    }}\n    G_bwg_lane {{\n        filter: name(bwg_lane)\n    }}\n}}\nrouting {{\n    fallback: Proxy\n}}\n",
                bundle.share_link
            ),
        )
        .unwrap();

        // Default selection prefers the flit:// node while registering supported legacy nodes!
        let ob = Core7Outbound::load_from_dae(&cfg, None).unwrap();
        let (_, active_name, active_proto) = ob.active_node();
        assert_eq!(active_name, "bwg_lane");
        assert_eq!(active_proto, NodeProtocol::Flit);
        assert_eq!(
            ob.route_node("G_bwg_lane").map(|(_, n, _)| n),
            Some("bwg_lane".to_string())
        );

        let (floor, live, idle, busy, rotations, mode, rtt0) = ob.warm_pool_snapshot();
        assert_eq!(floor, 5);
        assert_eq!((live, idle, busy, rotations), (0, 0, 0, 0));
        assert_eq!(mode, "flit-lane");
        assert!(rtt0.is_none());

        ob.warm_carriers().await.unwrap();
        let (floor, live, idle, busy, _rotations, mode, rtt_warm) = ob.warm_pool_snapshot();
        assert_eq!((floor, live, idle, busy), (5, 2, 2, 0));
        assert_eq!(mode, "flit-lane");
        assert!(rtt_warm.is_some());

        // Switching to a supported pure-Rust legacy node reports mode="flit-legacy"
        assert!(ob.switch_active_node("legacy_vless"));
        assert_eq!(ob.warm_pool_snapshot().5, "flit-legacy");

        // Switching to an unsupported protocol node reports mode="direct" without crashing
        assert!(ob.switch_active_node("unsupported_juicity"));
        assert_eq!(ob.warm_pool_snapshot().5, "direct");

        let _ = shutdown_tx.send(true);
        let _ = srv_task.await;
    }

    #[tokio::test]
    async fn prepare_gateway_canonicalizes_per_device_domain_rules_and_cuts_only_changed_flows() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        // Write suffix-based device rules in deliberately inverted order (broad google.com + base before specific video.google.com)
        std::fs::write(
            &cfg,
            r#"node {
    bwg_vless: 'socks5://127.0.0.1:1081'
    bwg: 'socks5://127.0.0.1:1082'
}
group {
    Proxy {
        filter: name(bwg_vless, bwg)
    }
    G_bwg_vless {
        filter: name(bwg_vless)
    }
    G_bwg {
        filter: name(bwg)
    }
}
routing {
    mac('4e:fe:51:3e:16:95') -> Proxy(must)
    mac('4e:fe:51:3e:16:95') && domain(suffix:google.com) -> G_bwg_vless(must)
    mac('4e:fe:51:3e:16:95') && domain(suffix:video.google.com) -> G_bwg(must)
    fallback: Proxy
}
"#,
        )
        .unwrap();

        let ob = Core7Outbound::load_gateway_config(&cfg, Some("bwg_vless"))
            .await
            .unwrap();
        let yt_like = ConnectionInfo {
            src_ip: "192.168.0.28".parse().unwrap(),
            src_port: 52000,
            dst_ip: "142.250.185.78".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some("4e:fe:51:3e:16:95".into()),
            dscp: None,
            process_name: None,
            domain: Some("a.video.google.com".into()),
        };
        let search_like = ConnectionInfo {
            domain: Some("www.google.com".into()),
            src_port: 52001,
            ..yt_like.clone()
        };
        let (yt_out, yt_expr, _) = ob.route(&yt_like);
        let (search_out, search_expr, _) = ob.route(&search_like);
        assert_eq!(yt_out, "G_bwg");
        assert!(yt_expr.contains("video.google.com"), "unexpected expr: {yt_expr}");
        assert_eq!(search_out, "G_bwg_vless");
        assert!(search_expr.contains("suffix:google.com"), "unexpected expr: {search_expr}");

        let (_g1, mut rx_yt) = ob.connections.track(
            &yt_like,
            "G_bwg",
            vec!["G_bwg".into(), "bwg".into()],
            "video",
            None,
            Binding::new(&yt_like, None, None),
        );
        let (_g2, mut rx_search) = ob.connections.track(
            &search_like,
            "G_bwg_vless",
            vec!["G_bwg_vless".into(), "bwg_vless".into()],
            "google",
            None,
            Binding::new(&search_like, None, None),
        );

        // Hot-reload switching video.google.com -> direct while keeping google.com -> G_bwg_vless
        std::fs::write(
            &cfg,
            r#"node {
    bwg_vless: 'socks5://127.0.0.1:1081'
    bwg: 'socks5://127.0.0.1:1082'
}
group {
    Proxy {
        filter: name(bwg_vless, bwg)
    }
    G_bwg_vless {
        filter: name(bwg_vless)
    }
    G_bwg {
        filter: name(bwg)
    }
}
routing {
    mac('4e:fe:51:3e:16:95') && domain(suffix:google.com) -> G_bwg_vless(must)
    mac('4e:fe:51:3e:16:95') && domain(suffix:video.google.com) -> direct(must)
    fallback: Proxy
}
"#,
        )
        .unwrap();
        let loaded = flit_config::ConfigFiles::open(&cfg).unwrap().load().unwrap();
        let prepared = Core7Outbound::prepare_gateway(loaded).await.unwrap();
        ob.apply_gateway(prepared, None);
        let closed = ob.close_stale_flows_after_reload();
        assert_eq!(closed, 1);
        assert!(rx_yt.try_recv().is_ok(), "changed flow must be cancelled immediately");
        assert!(rx_search.try_recv().is_err(), "unchanged flow on same device must stay alive");
    }

    #[test]
    fn oxidns_worker_threads_and_cn_bootstrap_doh_stay_direct_and_mux_warm_clamps_to_four() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        std::fs::write(
            &cfg,
            r#"global {
    mux_warm_carriers: 16
}
node {
    n1: 'socks5://127.0.0.1:1081'
    n2: 'socks5://127.0.0.1:1082'
    n3: 'socks5://127.0.0.1:1083'
}
group {
    Proxy {
        filter: name(n1, n2, n3)
    }
}
routing {
    pname(oxidns) && dip(223.5.5.5, 223.6.6.6, 101.198.198.198, 101.226.4.6) -> direct(must)
    fallback: Proxy
}
"#,
        )
        .unwrap();
        let ob = Core7Outbound::load_from_dae(&cfg, Some("n1")).unwrap();
        assert_eq!(ob.mux_warm_carriers, 4, "mux_warm_carriers must clamp to <= 4 to prevent burst dial storms");

        // Switch to global proxy mode (mode=2) to verify builtin invariants cannot be overridden.
        ob.set_routing_mode("global");
        let make_host_flow = |dst_ip: Ipv4Addr, dst_port: u16, comm: &str| ConnectionInfo {
            domain: None,
            dst_ip: IpAddr::V4(dst_ip),
            dst_port,
            src_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            src_port: 44624,
            protocol: "tcp",
            process_name: Some(comm.to_string()),
            mac: None,
            dscp: None,
        };

        // oxidns-worker & query-recorder- on port 53 -> direct
        assert_eq!(
            ob.route(&make_host_flow(Ipv4Addr::new(1, 1, 1, 1), 53, "oxidns-worker")).0,
            "direct"
        );
        assert_eq!(
            ob.route(&make_host_flow(Ipv4Addr::new(8, 8, 8, 8), 53, "query-recorder-")).0,
            "direct"
        );
        // oxidns-worker to all CN DoH / bootstrap DNS IPs on :443 -> direct even in global mode
        for ip in [
            Ipv4Addr::new(223, 5, 5, 5),
            Ipv4Addr::new(223, 6, 6, 6),
            Ipv4Addr::new(119, 29, 29, 29),
            Ipv4Addr::new(101, 198, 198, 198),
            Ipv4Addr::new(101, 226, 4, 6),
        ] {
            assert_eq!(
                ob.route(&make_host_flow(ip, 443, "oxidns-worker")).0,
                "direct",
                "CN DoH upstream {ip}:443 from oxidns-worker must never route into Proxy"
            );
        }
        // oxidns-worker to overseas DoH (1.1.1.1:443) still routes via Proxy
        assert_eq!(
            ob.route(&make_host_flow(Ipv4Addr::new(1, 1, 1, 1), 443, "oxidns-worker")).0,
            "Proxy"
        );

        // Fallback candidate ordering: even when healthy_order only contains n1 (boot state)
        // or is empty, fallback_candidates_after(n1) still yields n2 and n3!
        let cands = ob.candidate_nodes_snapshot();
        let n1_id = cands[0].0;
        let n2_id = cands[1].0;
        let n3_id = cands[2].0;
        ob.set_healthy_order(vec![n1_id]);
        let fbs = ob.fallback_candidates_after(n1_id);
        assert_eq!(fbs.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![n2_id, n3_id]);

        ob.set_healthy_order(vec![n3_id, n1_id]);
        let fbs2 = ob.fallback_candidates_after(n1_id);
        assert_eq!(fbs2.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![n3_id, n2_id]);
    }
}

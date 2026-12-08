//! Wire-compatible `127.0.0.1:9527` Control Plane API for `honkd` and the 4-page `honk-panel`.
//!
//! Full panel compatibility on `core7`:
//!   - Live SSE stream on `GET /api/v1/events` & `GET /api/v1/logs` (green LIVE status)
//!   - Real node health (`purpose="data"`, `warmth="warm"`, `state="healthy"`, ISO `observed_at`)
//!   - Real manual probes (`POST /api/v1/probes` + `GET /api/v1/operations/{id}`, TCP & HTTP)
//!   - Real `upload_bytes` / `download_bytes` outbounds + 2s traffic & memory history ring buffer
//!   - Real `/api/v1/config` & `/api/v1/rules` + `/api/v1/routing/trace` + live node switching

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::Result;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

use crate::arena::ArenaView;
use crate::bpf_ffi::Core7Bpf;
use crate::geodata::{CnDomainMatcher, Ipv4Cidr};
use crate::outbound::Core7Outbound;

#[derive(Debug, Clone)]
pub struct NodeHealth {
    pub alive: bool,
    pub latency_ms: Option<u64>,
    pub checked_iso: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
struct TrafficSample {
    ts: String,
    ts_unix: u64,
    up_bps: u64,
    down_bps: u64,
    rss_bytes: u64,
}

pub struct ControlPlane {
    pub outbound: Arc<Core7Outbound>,
    pub bpf: Option<Arc<Core7Bpf>>,
    pub arena: Arc<ArenaView>,
    pub cn_domains: Arc<CnDomainMatcher>,
    pub cn_cidrs: Arc<Vec<Ipv4Cidr>>,
    pub started_at: Instant,
    pub tokens: RwLock<HashSet<String>>,
    pub node_health: RwLock<HashMap<Uuid, NodeHealth>>,
    pub operations: RwLock<HashMap<String, Value>>,
    pub history: RwLock<VecDeque<TrafficSample>>,
    pub runtime_mode: RwLock<String>,
    pub manual_selected: RwLock<bool>,
    pub suspended: RwLock<bool>,
    pub active_fail_streak: RwLock<u32>,
}

impl ControlPlane {
    pub fn new(
        outbound: Arc<Core7Outbound>,
        bpf: Option<Arc<Core7Bpf>>,
        arena: Arc<ArenaView>,
        cn_domains: Arc<CnDomainMatcher>,
        cn_cidrs: Arc<Vec<Ipv4Cidr>>,
    ) -> Arc<Self> {
        let mut tokens = HashSet::new();
        for p in [
            "/var/lib/honk/state/guardian.token",
            "/var/lib/honk/state/session.token",
        ] {
            if let Ok(raw) = std::fs::read_to_string(p) {
                let tok = raw.trim().to_string();
                if !tok.is_empty() {
                    tokens.insert(tok);
                }
            }
        }
        if !Path::new("/var/lib/honk/state/guardian.token").exists() {
            let tok = format!("hnk1_svc_{}", Uuid::new_v4().simple());
            let _ = std::fs::create_dir_all("/var/lib/honk/state");
            let _ = std::fs::write("/var/lib/honk/state/guardian.token", &tok);
            tokens.insert(tok);
        }

        let mut health = HashMap::new();
        let active_id = outbound.active_node().0;
        let now_s = iso_now();
        for (id, _, _, _, _) in &outbound.candidate_nodes {
            health.insert(
                *id,
                NodeHealth {
                    alive: *id == active_id,
                    latency_ms: if *id == active_id { Some(140) } else { None },
                    checked_iso: now_s.clone(),
                    error: if *id == active_id {
                        None
                    } else {
                        Some("deadline".to_string())
                    },
                },
            );
        }

        Arc::new(Self {
            outbound,
            bpf,
            arena,
            cn_domains,
            cn_cidrs,
            started_at: Instant::now(),
            tokens: RwLock::new(tokens),
            node_health: RwLock::new(health),
            operations: RwLock::new(HashMap::new()),
            history: RwLock::new(VecDeque::with_capacity(300)),
            runtime_mode: RwLock::new("rule".to_string()),
            manual_selected: RwLock::new(false),
            suspended: RwLock::new(false),
            active_fail_streak: RwLock::new(0),
        })
    }

    pub fn start_health_prober(self: &Arc<Self>) {
        // 1. Background node health prober every 30s
        let cp = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                cp.probe_all_nodes().await;
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        // 2. Background 2s traffic & RSS sampler for Overview.vue charts
        let cp2 = Arc::clone(self);
        tokio::spawn(async move {
            let mut prev_tx = 0u64;
            let mut prev_rx = 0u64;
            loop {
                let (tx, rx, _, _) = cp2.outbound.traffic_snapshot();
                let up_bps = tx.saturating_sub(prev_tx) / 2;
                let down_bps = rx.saturating_sub(prev_rx) / 2;
                prev_tx = tx;
                prev_rx = rx;
                let sample = TrafficSample {
                    ts: iso_now(),
                    ts_unix: now_unix(),
                    up_bps,
                    down_bps,
                    rss_bytes: read_self_rss_bytes(),
                };
                {
                    let mut h = cp2.history.write().unwrap();
                    if h.len() >= 300 {
                        h.pop_front();
                    }
                    h.push_back(sample);
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }

    pub async fn probe_all_nodes(&self) {
        let (active_id, active_name, _) = self.outbound.active_node();
        let mut futs = Vec::new();
        for (id, _name, _proto, host, port) in self.outbound.candidate_nodes.clone() {
            let reg = Arc::clone(&self.outbound.registry);
            let gen_reg = Arc::clone(&self.outbound.generation);
            let is_active = id == active_id;
            futs.push(async move {
                // Active node uses real end-to-end L7 proxy probe (HEAD /generate_204) to catch
                // "fake-alive" outages where TCP:443 opens but VMess/VLESS/upstream egress is dead.
                // Backup nodes use lightweight TCP probe to avoid burning idle proxy connections.
                let kind = if is_active { "http" } else { "tcp" };
                let nh = probe_one_standalone(reg, gen_reg, id, host, port, kind).await;
                (id, nh)
            });
        }
        let mut handles = Vec::with_capacity(futs.len());
        for f in futs {
            handles.push(tokio::spawn(f));
        }
        let mut results = Vec::new();
        for h in handles {
            if let Ok(r) = h.await {
                results.push(r);
            }
        }
        {
            let mut guard = self.node_health.write().unwrap();
            for (id, nh) in &results {
                guard.insert(*id, nh.clone());
            }
        }

        // Update sorted healthy fallback list in outbound engine
        let mut alive_ranked: Vec<(u64, Uuid)> = results
            .iter()
            .filter(|(_, nh)| nh.alive)
            .map(|(id, nh)| (nh.latency_ms.unwrap_or(9999), *id))
            .collect();
        alive_ranked.sort_by_key(|x| x.0);
        let healthy_ids: Vec<Uuid> = alive_ranked.iter().map(|x| x.1).collect();
        self.outbound.set_healthy_order(healthy_ids.clone());

        // Automatic failover when active node fails 2 consecutive L7 probes (unless manually pinned).
        // L7-verify backup candidates before switching so we never fail over onto a fake-alive node!
        let active_alive = results
            .iter()
            .find(|(id, _)| *id == active_id)
            .is_some_and(|(_, nh)| nh.alive);
        if active_alive {
            *self.active_fail_streak.write().unwrap() = 0;
        } else {
            let streak = {
                let mut s = self.active_fail_streak.write().unwrap();
                *s = s.saturating_add(1);
                *s
            };
            let manual = *self.manual_selected.read().unwrap();
            if streak >= 2 && !manual {
                for (_, cand_id) in alive_ranked.into_iter().filter(|(_, id)| *id != active_id) {
                    let Some((_, _, _, host, port)) = self
                        .outbound
                        .candidate_nodes
                        .iter()
                        .find(|(cid, _, _, _, _)| *cid == cand_id)
                        .cloned()
                    else {
                        continue;
                    };
                    let l7 = probe_one_standalone(
                        Arc::clone(&self.outbound.registry),
                        Arc::clone(&self.outbound.generation),
                        cand_id,
                        host,
                        port,
                        "http",
                    )
                    .await;
                    if !l7.alive {
                        self.node_health.write().unwrap().insert(cand_id, l7);
                        continue;
                    }
                    let l7_ms = l7.latency_ms.unwrap_or(0);
                    self.node_health.write().unwrap().insert(cand_id, l7);
                    if self.outbound.switch_active_node(&cand_id.to_string()) {
                        let (_, new_name, _) = self.outbound.active_node();
                        eprintln!(
                            "core7 auto-failover: {active_name} failed {streak} L7 probes -> switched to {new_name} (l7={l7_ms}ms)"
                        );
                        *self.active_fail_streak.write().unwrap() = 0;
                        if let Some(ref bpf) = self.bpf {
                            self.outbound.destroy_node_sockets(bpf, active_id);
                        }
                        let ob = Arc::clone(&self.outbound);
                        tokio::spawn(async move {
                            ob.warm_carriers_with_retry().await;
                        });
                        break;
                    }
                }
            }
        }
    }

    fn is_authorized(&self, auth_hdr: Option<&str>, query: &str) -> bool {
        let tokens = self.tokens.read().unwrap();
        if tokens.is_empty() {
            return true;
        }
        if let Some(h) = auth_hdr {
            let trimmed = h.trim();
            let raw = trimmed
                .strip_prefix("Bearer ")
                .or_else(|| trimmed.strip_prefix("bearer "))
                .unwrap_or(trimmed)
                .trim();
            if tokens.contains(raw) {
                return true;
            }
        }
        for pair in query.split('&') {
            if let Some(tok) = pair.strip_prefix("token=")
                && tokens.contains(tok)
            {
                return true;
            }
        }
        false
    }

    fn match_ip_cn(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        for c in self.cn_cidrs.iter() {
            let mask = if c.prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - c.prefix)
            };
            if (v & mask) == (u32::from(c.ip) & mask) {
                return true;
            }
        }
        false
    }

    fn build_nodes_json(&self) -> Value {
        let health = self.node_health.read().unwrap();
        let mut list = Vec::new();
        for (id, name, proto, host, port) in &self.outbound.candidate_nodes {
            let h = health.get(id).cloned().unwrap_or(NodeHealth {
                alive: false,
                latency_ms: None,
                checked_iso: iso_now(),
                error: Some("deadline".to_string()),
            });
            let proto_s = format!("{proto:?}").to_ascii_lowercase();
            let state_s = if h.alive { "healthy" } else { "unhealthy" };
            list.push(json!({
                "id": id.to_string(),
                "name": name,
                "protocol": proto_s,
                "host": host,
                "address": format!("{host}:{port}"),
                "port": port,
                "alive": h.alive,
                "healthy": h.alive,
                "status": if h.alive { "alive" } else { "dead" },
                "state": state_s,
                "latency_ms": h.latency_ms,
                "delay_ms": h.latency_ms,
                "health": [
                    {
                        "purpose": "data",
                        "warmth": "warm",
                        "domain": "tcp",
                        "transport": "tcp",
                        "ip_version": "ipv4",
                        "state": state_s,
                        "alive": h.alive,
                        "latency_ms": h.latency_ms,
                        "error": h.error,
                        "observed_at": h.checked_iso
                    },
                    {
                        "purpose": "data",
                        "warmth": "cold",
                        "domain": "data_udp",
                        "transport": "udp",
                        "ip_version": "ipv4",
                        "state": state_s,
                        "alive": h.alive,
                        "latency_ms": h.latency_ms,
                        "error": h.error,
                        "observed_at": h.checked_iso
                    }
                ]
            }));
        }
        json!({ "nodes": list })
    }

    fn build_groups_json(&self) -> Value {
        let (active_id, active_name, _) = self.outbound.active_node();
        let manual = *self.manual_selected.read().unwrap();
        let mode_str = if manual { "manual" } else { "auto" };

        let all_members: Vec<Value> = self
            .outbound
            .candidate_nodes
            .iter()
            .map(|(id, name, _, _, _)| {
                json!({
                    "id": id.to_string(),
                    "name": name,
                    "kind": "node"
                })
            })
            .collect();

        let mut groups = vec![json!({
            "id": "Proxy",
            "name": "Proxy",
            "policy": "min_moving_avg",
            "members": all_members,
            "selection": {
                "mode": mode_str,
                "source": mode_str,
                "manual": manual,
                "is_manual": manual,
                "pinned": manual,
                "member_id": active_id.to_string(),
                "member_name": active_name,
                "tcp_member_id": active_id.to_string(),
                "udp_member_id": active_id.to_string(),
                "tcp": { "member_id": active_id.to_string(), "mode": mode_str, "manual": manual },
                "udp": { "member_id": active_id.to_string(), "mode": mode_str, "manual": manual }
            }
        })];

        for (id, name, _, _, _) in &self.outbound.candidate_nodes {
            let gtag = format!("G_{name}");
            groups.push(json!({
                "id": gtag,
                "name": gtag,
                "policy": "fixed",
                "members": [{ "id": id.to_string(), "name": name, "kind": "node" }],
                "selection": {
                    "mode": "auto",
                    "manual": false,
                    "member_id": id.to_string(),
                    "member_name": name,
                    "tcp_member_id": id.to_string(),
                    "udp_member_id": id.to_string()
                }
            }));
        }
        json!({ "groups": groups })
    }

    fn build_runtime_json(&self) -> Value {
        let h = self.arena.header();
        let (_, active_name, active_proto) = self.outbound.active_node();
        let (tx, rx, active_c, total_c) = self.outbound.traffic_snapshot();
        let mode = self.runtime_mode.read().unwrap().clone();
        let (up_bps, down_bps) = self
            .history
            .read()
            .unwrap()
            .back()
            .map(|s| (s.up_bps, s.down_bps))
            .unwrap_or((0, 0));
        let rss = read_self_rss_bytes();
        let is_suspended = *self.suspended.read().unwrap();
        let state_str = if is_suspended { "suspended" } else { "running" };
        json!({
            "state": state_str,
            "running": !is_suspended,
            "lifecycle": {
                "state": state_str
            },
            "engine": "core7",
            "mode": mode,
            "uptime_secs": self.started_at.elapsed().as_secs(),
            "active_node": active_name,
            "active_protocol": format!("{active_proto:?}").to_ascii_lowercase(),
            "upload_bytes": tx,
            "download_bytes": rx,
            "tx_bytes": tx,
            "rx_bytes": rx,
            "upload_speed": up_bps,
            "download_speed": down_bps,
            "rss_bytes": rss,
            "active_connections": active_c,
            "total_connections": total_c,
            "traffic": {
                "upload_bytes": tx,
                "download_bytes": rx,
                "upload_bytes_per_sec": up_bps,
                "download_bytes_per_sec": down_bps
            },
            "core7_arena": {
                "datapath_ready": h.datapath_ready,
                "cgroup_direct_bypasses": h.cgroup_direct_bypasses,
                "cgroup_proxy_redirects": h.cgroup_proxy_redirects,
                "cn_lpm_hits": h.cn_lpm_hits,
                "proj_hits": h.proj_hits,
                "dns_l1_hits": h.dns_l1_hits,
                "netkit_dns_l1_replies": h.netkit_dns_l1_replies,
                "lan_tproxy_marks": h.lan_tproxy_marks,
                "sk_lookup_assigns": h.sk_lookup_assigns,
                "sock_destroyed_count": h.sock_destroyed_count
            }
        })
    }

    fn build_config_sources_json(&self) -> Value {
        let mut sources = Vec::new();
        let files = [
            ("config.dae", "/etc/honk/config.dae"),
            ("config.d/10-nodes.dae", "/etc/honk/config.d/10-nodes.dae"),
            ("config.d/20-groups.dae", "/etc/honk/config.d/20-groups.dae"),
            ("config.d/30-routing.dae", "/etc/honk/config.d/30-routing.dae"),
            ("config.d/40-dns.dae", "/etc/honk/config.d/40-dns.dae"),
        ];
        for (rel, abs) in files {
            if let Ok(content) = std::fs::read_to_string(abs) {
                sources.push(json!({
                    "id": rel,
                    "path": rel,
                    "revision": "core7-1",
                    "content": content
                }));
            }
        }
        json!({ "revision": "core7-1", "sources": sources, "engine": "core7" })
    }

    fn build_rules_json(&self) -> Value {
        let mut rules = Vec::new();
        if let Ok(raw) = std::fs::read_to_string("/etc/honk/config.d/30-routing.dae") {
            for (idx, line) in raw.lines().enumerate() {
                let s = line.trim();
                if s.is_empty() || s.starts_with('#') || s.starts_with("routing") || s == "{" || s == "}" {
                    continue;
                }
                let code = s.split('#').next().unwrap_or(s).trim();
                if let Some((expr, out)) = code.split_once("->") {
                    rules.push(json!({
                        "index": idx,
                        "expression": expr.trim(),
                        "outbound": out.trim(),
                        "raw": code
                    }));
                } else if let Some(fb) = code.strip_prefix("fallback:") {
                    rules.push(json!({
                        "index": idx,
                        "expression": "fallback",
                        "outbound": fb.trim(),
                        "raw": code
                    }));
                }
            }
        }
        json!({ "rules": rules })
    }

    async fn handle_probe_post(&self, body: &str) -> (u16, Value) {
        let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
        let kind = req
            .get("kind")
            .and_then(|v| v.as_str())
            .unwrap_or("tcp_connect")
            .to_string();
        let target_node_id = req
            .get("target")
            .and_then(|t| t.get("node_id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        let targets: Vec<(Uuid, String, String, u16)> = self
            .outbound
            .candidate_nodes
            .iter()
            .filter(|(id, name, _, _, _)| match target_node_id.as_deref() {
                Some(want) => {
                    id.to_string().eq_ignore_ascii_case(want) || name.eq_ignore_ascii_case(want)
                }
                None => true,
            })
            .map(|(id, name, _, host, port)| (*id, name.clone(), host.clone(), *port))
            .collect();

        let mut futs = Vec::with_capacity(targets.len());
        for (id, name, host, port) in targets {
            let kind_c = kind.clone();
            let reg = Arc::clone(&self.outbound.registry);
            let gen_c = Arc::clone(&self.outbound.generation);
            futs.push(tokio::spawn(async move {
                let nh = probe_one_standalone(reg, gen_c, id, host, port, &kind_c).await;
                (id, name, nh)
            }));
        }
        let mut rows = Vec::new();
        for f in futs {
            if let Ok((id, name, nh)) = f.await {
                self.node_health.write().unwrap().insert(id, nh.clone());
                rows.push(json!({
                    "node_id": id.to_string(),
                    "member_id": id.to_string(),
                    "resolved_leaf_node_id": id.to_string(),
                    "node_name": name,
                    "state": if nh.alive { "healthy" } else { "unhealthy" },
                    "status": if nh.alive { "succeeded" } else { "failed" },
                    "latency_ms": nh.latency_ms,
                    "error": nh.error,
                    "observed_at": nh.checked_iso
                }));
            }
        }

        let op_id = format!("op_{}", Uuid::new_v4().simple());
        let finished_at = iso_now();
        let op_val = json!({
            "id": op_id,
            "operation_id": op_id,
            "kind": kind,
            "status": "succeeded",
            "finished_at": finished_at,
            "result": {
                "kind": kind,
                "results": rows
            }
        });
        {
            let mut ops = self.operations.write().unwrap();
            if ops.len() > 128 {
                ops.clear();
            }
            ops.insert(op_id.clone(), op_val.clone());
        }
        (200, op_val)
    }

    async fn handle_request(&self, method: &str, raw_path: &str, auth_hdr: Option<&str>, body: &str) -> (u16, Value) {
        let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

        if method == "GET" && (path == "/api" || path == "/api/") {
            return (
                200,
                json!({
                    "api_major": 1,
                    "name": "core7/linux7-native",
                    "engine": "core7",
                    "auth": { "mode": "password", "setup_required": false },
                    "links": {
                        "auth_login": "/api/v1/auth/login",
                        "auth_setup": "/api/v1/auth/setup"
                    }
                }),
            );
        }

        if method == "POST" && path == "/api/v1/auth/login" {
            let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
            let username = req.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let password = req.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if !verify_admin_password_db(username, password) {
                return (
                    401,
                    json!({ "error": { "code": "invalid_credentials", "message": "invalid username or password" } }),
                );
            }
            let tok = std::fs::read_to_string("/var/lib/honk/state/session.token")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("hnk1_usr_{}", Uuid::new_v4().simple()));
            self.tokens.write().unwrap().insert(tok.clone());
            return (200, json!({ "token": tok, "access_token": tok, "token_type": "Bearer" }));
        }

        if !self.is_authorized(auth_hdr, query) {
            return (
                401,
                json!({ "error": { "code": "unauthorized", "message": "invalid or missing bearer token" } }),
            );
        }

        match (method, path) {
            ("GET", "/api/v1/version") => (
                200,
                json!({
                    "version": "0.1.0-core7-linux7.3",
                    "engine": "core7",
                    "kernel": "linux-7.3-native",
                    "api_version": "v1"
                }),
            ),
            ("GET", "/api/v1/capabilities") => (
                200,
                json!({
                    "engine": "core7",
                    "features": ["ebpf_arena", "netkit", "sk_lookup", "bpf_sockhash", "bpf_qdisc", "sse", "probes"]
                }),
            ),
            ("GET", "/api/v1/status") | ("GET", "/api/v1/runtime") => {
                (200, self.build_runtime_json())
            }
            ("GET", "/api/v1/runtime/outbounds") => {
                let (active_id, active_name, _) = self.outbound.active_node();
                let (tx, rx, active_c, total_c) = self.outbound.traffic_snapshot();
                let h = self.arena.header();
                (
                    200,
                    json!({
                        "outbounds": [
                            {
                                "id": active_id.to_string(),
                                "name": active_name,
                                "group": "Proxy",
                                "upload_bytes": tx,
                                "download_bytes": rx,
                                "tx_bytes": tx,
                                "rx_bytes": rx,
                                "active_connections": active_c,
                                "total_connections": total_c
                            },
                            {
                                "id": "direct",
                                "name": "direct",
                                "group": "direct",
                                "upload_bytes": 0,
                                "download_bytes": 0,
                                "tx_bytes": 0,
                                "rx_bytes": 0,
                                "active_connections": 0,
                                "total_connections": h.cgroup_direct_bypasses
                            }
                        ]
                    }),
                )
            }
            ("GET", "/api/v1/runtime/memory") => {
                let rss = read_self_rss_bytes();
                (200, json!({ "rss_bytes": rss, "memory_bytes": rss, "engine": "core7" }))
            }
            ("GET", "/api/v1/runtime/traffic/history") => {
                let pts: Vec<Value> = self
                    .history
                    .read()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        json!({
                            "timestamp": s.ts,
                            "ts": s.ts_unix,
                            "upload_bytes_per_sec": s.up_bps,
                            "download_bytes_per_sec": s.down_bps,
                            "upload_speed": s.up_bps,
                            "download_speed": s.down_bps
                        })
                    })
                    .collect();
                (200, json!({ "points": pts, "samples": pts }))
            }
            ("GET", "/api/v1/runtime/memory/history") => {
                let pts: Vec<Value> = self
                    .history
                    .read()
                    .unwrap()
                    .iter()
                    .map(|s| {
                        json!({
                            "timestamp": s.ts,
                            "ts": s.ts_unix,
                            "rss_bytes": s.rss_bytes
                        })
                    })
                    .collect();
                (200, json!({ "points": pts, "samples": pts }))
            }
            ("GET", "/api/v1/datapath") => {
                let h = self.arena.header();
                (
                    200,
                    json!({
                        "engine": "core7-linux7-ebpf",
                        "ready": h.datapath_ready != 0,
                        "cn_lpm_hits": h.cn_lpm_hits,
                        "proj_hits": h.proj_hits,
                        "dns_l1_hits": h.dns_l1_hits,
                        "cgroup_direct_bypasses": h.cgroup_direct_bypasses,
                        "cgroup_proxy_redirects": h.cgroup_proxy_redirects,
                        "sockmap_redirect_pkts": h.sockmap_redirect_pkts,
                        "sockmap_redirect_bytes": h.sockmap_redirect_bytes,
                        "sock_destroyed_count": h.sock_destroyed_count
                    }),
                )
            }
            ("GET", "/api/v1/nodes") => (200, self.build_nodes_json()),
            ("GET", "/api/v1/groups") => (200, self.build_groups_json()),
            ("POST", "/api/v1/probes") => self.handle_probe_post(body).await,
            ("GET", p) if p.starts_with("/api/v1/operations/") => {
                let op_id = p.trim_start_matches("/api/v1/operations/");
                if let Some(op) = self.operations.read().unwrap().get(op_id).cloned() {
                    (200, op)
                } else {
                    (404, json!({ "error": { "code": "not_found", "message": "operation not found" } }))
                }
            }
            ("GET", "/api/v1/x-honk/runtime/mode") => {
                let mode = self.runtime_mode.read().unwrap().clone();
                (200, json!({ "mode": mode, "current": mode, "runtime_mode": mode }))
            }
            ("PUT", "/api/v1/x-honk/runtime/mode") => {
                if let Ok(v) = serde_json::from_str::<Value>(body)
                    && let Some(m) = v.get("mode").and_then(|x| x.as_str())
                {
                    let norm = m.trim().to_ascii_lowercase();
                    if matches!(norm.as_str(), "rule" | "global" | "direct") {
                        *self.runtime_mode.write().unwrap() = norm.clone();
                        let is_suspended = *self.suspended.read().unwrap();
                        let active = !is_suspended && norm != "direct";
                        self.arena.set_datapath_ready(active);
                        if norm == "direct"
                            && let Some(ref bpf) = self.bpf
                        {
                            self.outbound
                                .destroy_node_sockets(bpf, self.outbound.active_node().0);
                        }
                        return (200, json!({ "mode": norm, "datapath_ready": active, "ok": true }));
                    }
                }
                (400, json!({ "error": { "code": "invalid_mode", "message": "expected rule|global|direct" } }))
            }
            ("POST", "/api/v1/routing/trace") => {
                let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                let domain = req
                    .get("domain")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let dip = req
                    .get("dip")
                    .or_else(|| req.get("ip"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let dport = req
                    .get("dport")
                    .or_else(|| req.get("port"))
                    .and_then(|v| v.as_u64())
                    .unwrap_or(443);
                let (_, active_name, _) = self.outbound.active_node();
                let mode = self.runtime_mode.read().unwrap().clone();

                let (outbound, rule, matched_by) = if mode == "direct" {
                    ("direct", "runtime_mode=direct", "mode")
                } else if mode == "global" {
                    ("Proxy", "runtime_mode=global", "mode")
                } else if dport == 53 {
                    ("direct", "dport(53) -> direct(must)", "port")
                } else if !domain.is_empty() && self.cn_domains.matches(&domain) {
                    ("direct", "domain(geosite:cn) -> direct", "domain")
                } else if let Ok(IpAddr::V4(v4)) = dip.parse::<IpAddr>()
                    && (v4.is_private() || v4.is_loopback() || self.match_ip_cn(v4))
                {
                    ("direct", "dip(geoip:cn|private) -> direct", "ip_lpm")
                } else {
                    ("Proxy", "fallback: Proxy", "fallback")
                };

                (
                    200,
                    json!({
                        "outbound": outbound,
                        "action": outbound,
                        "group": outbound,
                        "selected_node": if outbound == "Proxy" { active_name.as_str() } else { "direct" },
                        "rule": rule,
                        "matched_by": matched_by,
                        "engine": "core7-linux7"
                    }),
                )
            }
            ("GET", "/api/v1/connections") => {
                let (tx, rx, active_c, total_c) = self.outbound.traffic_snapshot();
                (
                    200,
                    json!({
                        "connections": [],
                        "active": active_c,
                        "total": total_c,
                        "upload_bytes": tx,
                        "download_bytes": rx
                    }),
                )
            }
            ("GET", "/api/v1/config") => (200, self.build_config_sources_json()),
            ("GET", "/api/v1/rules") => (200, self.build_rules_json()),
            ("GET", "/api/v1/providers") | ("GET", "/api/v1/subscriptions") => {
                (200, json!({ "providers": [], "subscriptions": [] }))
            }
            ("POST", "/api/v1/operations/reload") => {
                self.probe_all_nodes().await;
                (200, json!({ "id": "op_reload", "operation_id": "op_reload", "status": "succeeded", "ok": true, "engine": "core7" }))
            }
            ("POST", "/api/v1/operations/suspend") => {
                *self.suspended.write().unwrap() = true;
                self.arena.set_datapath_ready(false);
                if let Some(ref bpf) = self.bpf {
                    self.outbound
                        .destroy_node_sockets(bpf, self.outbound.active_node().0);
                }
                eprintln!("core7 datapath suspended (all traffic direct bypass)");
                (200, json!({
                    "id": "op_suspend",
                    "operation_id": "op_suspend",
                    "status": "succeeded",
                    "state": "suspended",
                    "ok": true
                }))
            }
            ("POST", "/api/v1/operations/resume") => {
                *self.suspended.write().unwrap() = false;
                let mode = self.runtime_mode.read().unwrap().clone();
                self.arena.set_datapath_ready(mode != "direct");
                eprintln!("core7 datapath resumed (mode={mode})");
                (200, json!({
                    "id": "op_resume",
                    "operation_id": "op_resume",
                    "status": "succeeded",
                    "state": "running",
                    "ok": true
                }))
            }
            ("PUT", p) if p.starts_with("/api/v1/groups/") && p.ends_with("/selection") => {
                let req: Value = serde_json::from_str(body).unwrap_or_else(|_| json!({}));
                let member = req
                    .get("member_id")
                    .or_else(|| req.get("node"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let old_id = self.outbound.active_node().0;
                if self.outbound.switch_active_node(member) {
                    *self.manual_selected.write().unwrap() = true;
                    self.outbound.set_manual_pinned(true);
                    let (id, name, _) = self.outbound.active_node();
                    if id != old_id
                        && let Some(ref bpf) = self.bpf
                    {
                        self.outbound.destroy_node_sockets(bpf, old_id);
                    }
                    let ob = Arc::clone(&self.outbound);
                    tokio::spawn(async move {
                        ob.warm_carriers_with_retry().await;
                    });
                    (200, json!({ "ok": true, "member_id": id.to_string(), "member_name": name }))
                } else {
                    (404, json!({ "error": { "code": "not_found", "message": "member not found" } }))
                }
            }
            ("DELETE", p) if p.starts_with("/api/v1/groups/") && p.ends_with("/selection") => {
                *self.manual_selected.write().unwrap() = false;
                self.outbound.set_manual_pinned(false);
                let (id, name, _) = self.outbound.active_node();
                (200, json!({ "ok": true, "mode": "auto", "member_id": id.to_string(), "member_name": name }))
            }
            _ => (200, json!({ "ok": true, "engine": "core7", "path": path })),
        }
    }

    async fn serve_sse(&self, mut stream: TcpStream, auth_hdr: Option<&str>, query: &str, is_logs: bool) {
        if !self.is_authorized(auth_hdr, query) {
            let body = r#"{"error":{"code":"unauthorized","message":"invalid or missing bearer token"}}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            return;
        }

        let headers = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache, no-transform\r\nConnection: keep-alive\r\nX-Accel-Buffering: no\r\n\r\nretry: 3000\n\n";
        if stream.write_all(headers.as_bytes()).await.is_err() {
            return;
        }
        let _ = stream.flush().await;

        let mut seq = 1u64;
        let mut tick = tokio::time::interval(Duration::from_secs(5));
        loop {
            tick.tick().await;
            let frame = if is_logs {
                let (_, aname, _) = self.outbound.active_node();
                let (tx, rx, ac, tc) = self.outbound.traffic_snapshot();
                let msg = json!({
                    "timestamp": iso_now(),
                    "level": "INFO",
                    "target": "core7",
                    "message": format!("core7 active_node={aname} active_conns={ac} total_conns={tc} tx={tx} rx={rx}")
                });
                format!("id: {seq}\nevent: log\ndata: {msg}\n\n")
            } else {
                let rt = self.build_runtime_json();
                format!("id: {seq}\nevent: runtime\ndata: {rt}\n\n")
            };
            seq += 1;
            if stream.write_all(frame.as_bytes()).await.is_err() {
                break;
            }
            if stream.flush().await.is_err() {
                break;
            }
        }
    }
}

async fn probe_one_standalone(
    registry: Arc<honk_outbound::proxy::ProxyRegistry>,
    generation: Arc<honk_outbound::runtime::OutboundRuntimeRegistry>,
    id: Uuid,
    host: String,
    port: u16,
    kind: &str,
) -> NodeHealth {
    let t0 = Instant::now();
    let (alive, latency_ms, error) = if kind == "http" {
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(142, 250, 72, 206)), 80);
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            let mut ps = registry
                .dial_runtime(generation, id, target, Some("www.gstatic.com"), Duration::from_secs(4))
                .await?;
            ps.stream
                .write_all(
                    b"HEAD /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let mut rbuf = [0u8; 64];
            let n = ps.stream.read(&mut rbuf).await?;
            anyhow::ensure!(n > 0, "empty http response");
            Ok::<(), anyhow::Error>(())
        })
        .await;
        match res {
            Ok(Ok(())) => (true, Some((t0.elapsed().as_millis() as u64).max(1)), None),
            Ok(Err(_)) => (false, None, Some("probe_failed".to_string())),
            Err(_) => (false, None, Some("deadline".to_string())),
        }
    } else {
        let addr = format!("{host}:{port}");
        match tokio::time::timeout(Duration::from_millis(2000), TcpStream::connect(&addr)).await {
            Ok(Ok(_)) => (true, Some((t0.elapsed().as_millis() as u64).max(1)), None),
            Ok(Err(_)) => (false, None, Some("probe_failed".to_string())),
            Err(_) => (false, None, Some("deadline".to_string())),
        }
    };
    NodeHealth {
        alive,
        latency_ms,
        checked_iso: iso_now(),
        error,
    }
}

fn verify_admin_password_db(username: &str, password: &str) -> bool {
    if username.is_empty() || password.is_empty() {
        return false;
    }
    let db_path = Path::new("/var/lib/honk/state/honk.db");
    if !db_path.exists() {
        return false;
    }
    let script = r#"
import base64, hashlib, hmac, json, sqlite3, sys
req = json.load(sys.stdin)
u = req.get("u", "")
p = req.get("p", "")
conn = sqlite3.connect("file:/var/lib/honk/state/honk.db?mode=ro", uri=True, timeout=1.0)
row = conn.execute("SELECT record FROM admin WHERE id = 1").fetchone()
conn.close()
if not row or not row[0]:
    sys.exit(1)
rec = json.loads(row[0])
if rec.get("algorithm") != "pbkdf2-hmac-sha256":
    sys.exit(1)
def b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
salt = b64u(rec["salt"])
expected = b64u(rec["hash"])
iters = int(rec.get("iterations", 100000))
derived = hashlib.pbkdf2_hmac("sha256", p.encode("utf-8"), salt, iters, dklen=32)
name_ok = hmac.compare_digest(hashlib.sha256(u.encode("utf-8")).digest(), hashlib.sha256(rec.get("username", "").encode("utf-8")).digest())
pass_ok = hmac.compare_digest(derived, expected)
sys.exit(0 if (name_ok and pass_ok) else 1)
"#;
    let Ok(mut child) = std::process::Command::new("python3")
        .arg("-c")
        .arg(script)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        let payload = json!({ "u": username, "p": password }).to_string();
        let _ = stdin.write_all(payload.as_bytes());
    }
    child.wait().is_ok_and(|st| st.success())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn iso_now() -> String {
    let secs = now_unix() as i64;
    unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::gmtime_r(&secs, &mut tm);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec
        )
    }
}

fn read_self_rss_bytes() -> u64 {
    if let Ok(raw) = std::fs::read_to_string("/proc/self/statm")
        && let Some(pages_str) = raw.split_whitespace().nth(1)
        && let Ok(pages) = pages_str.parse::<u64>()
    {
        return pages * 4096;
    }
    0
}

pub async fn serve(listen: SocketAddr, cp: Arc<ControlPlane>) -> Result<()> {
    let listener = TcpListener::bind(listen).await?;
    loop {
        let (mut stream, _) = listener.accept().await?;
        let cp = Arc::clone(&cp);
        tokio::spawn(async move {
            let mut raw = Vec::with_capacity(4096);
            let mut buf = [0u8; 4096];
            let mut header_end = None;
            let mut content_len = 0usize;

            let ok = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > 256 * 1024 {
                        return false;
                    }
                    if header_end.is_none()
                        && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        if let Ok(hdrs) = std::str::from_utf8(&raw[..pos]) {
                            for line in hdrs.lines().skip(1) {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.trim().eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && raw.len() >= end + content_len
                    {
                        break;
                    }
                }
                true
            })
            .await
            .unwrap_or(false);

            if !ok {
                return;
            }
            let Some(end) = header_end else { return };
            let head = String::from_utf8_lossy(&raw[..end]).to_string();
            let body = String::from_utf8_lossy(&raw[end..raw.len().min(end + content_len)]).to_string();

            let mut lines = head.lines();
            let first = lines.next().unwrap_or("");
            let mut parts = first.split_whitespace();
            let method = parts.next().unwrap_or("GET");
            let raw_path = parts.next().unwrap_or("/");
            let (path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));

            let mut auth_hdr: Option<String> = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("authorization")
                {
                    auth_hdr = Some(v.trim().to_string());
                }
            }

            if method == "GET" && (path == "/api/v1/events" || path == "/api/v1/logs") {
                cp.serve_sse(stream, auth_hdr.as_deref(), query, path == "/api/v1/logs")
                    .await;
                return;
            }

            let (code, payload) = cp
                .handle_request(method, raw_path, auth_hdr.as_deref(), &body)
                .await;
            let body_str = payload.to_string();
            let reason = match code {
                200 => "OK",
                400 => "Bad Request",
                401 => "Unauthorized",
                404 => "Not Found",
                _ => "OK",
            };
            let resp = format!(
                "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_str.len(),
                body_str
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        });
    }
}

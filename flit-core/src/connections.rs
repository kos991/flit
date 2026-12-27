//! Real-time per-connection tracker and recent-flow ring buffer for `flit-panel` and
//! `honk-panel` (live TCP/UDP byte accounting, per-device traffic,
//! and instant connection cutover via `DELETE /api/v1/connections`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::contracts::FlowQosSummary;
use crate::datapath::qos_classifier::{self, Binding, FlowQos};
use crate::fingerprint::FlowFingerprint;
use honk_core::routing::ConnectionInfo;
use serde::Serialize;
use tokio::sync::oneshot;
use uuid::Uuid;

const MAX_RECENT_FLOWS: usize = 300;
const MAX_CLIENT_COUNTERS: usize = 1024;

#[derive(Default)]
pub struct ClientTrafficCounter {
    pub upload_bytes: AtomicU64,
    pub download_bytes: AtomicU64,
    pub last_seen_unix: AtomicU64,
}

#[derive(Clone, Debug, Default)]
pub struct ClientTrafficRow {
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub active_connections: usize,
    pub last_seen_unix: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ClientTrafficSnapshot {
    pub by_ip: HashMap<IpAddr, ClientTrafficRow>,
    pub by_mac: HashMap<String, ClientTrafficRow>,
    pub ip_to_mac: HashMap<IpAddr, String>,
}

#[derive(Clone, Serialize)]
pub struct ConnectionView {
    pub id: String,
    pub connection_id: String,
    pub src_ip: String,
    pub src_port: u16,
    pub src: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub dst: String,
    pub domain: Option<String>,
    pub mac: Option<String>,
    pub network: &'static str,
    pub protocol: &'static str,
    pub outbound: String,
    pub chain: Vec<String>,
    pub matched_rule: String,
    pub rule: String,
    pub process: Option<String>,
    pub upload_bytes: u64,
    pub download_bytes: u64,
    pub opened_at_unix: u64,
    pub duration_ms: u64,
    pub state: &'static str,
    pub dial: Option<DialEvidence>,
    #[serde(flatten)]
    pub fingerprint: FlowFingerprint,
    #[serde(flatten)]
    pub qos: FlowQosSummary,
}

#[derive(Clone, Copy, Serialize)]
pub struct DialEvidence {
    pub elapsed_ms: u64,
    pub carrier_source: Option<&'static str>,
}

#[derive(Clone)]
struct FlowMeta {
    id: Uuid,
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    domain: Option<String>,
    mac: Option<String>,
    dscp: Option<u8>,
    network: &'static str,
    outbound: String,
    chain: Vec<String>,
    matched_rule: String,
    process: Option<String>,
    opened_at_unix: u64,
    opened_at: Instant,
    dial: Option<DialEvidence>,
    fingerprint: FlowFingerprint,
}

struct RunningFlow {
    qos: Arc<FlowQos>,
    meta: FlowMeta,
    upload_bytes: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
    cancel: Option<oneshot::Sender<()>>,
}

impl RunningFlow {
    fn snapshot(&self, state: &'static str) -> ConnectionView {
        let up = self.upload_bytes.load(Ordering::Relaxed);
        let dn = self.download_bytes.load(Ordering::Relaxed);
        let id_str = self.meta.id.to_string();
        ConnectionView {
            id: id_str.clone(),
            connection_id: id_str,
            src: SocketAddr::new(self.meta.src_ip, self.meta.src_port).to_string(),
            dst: SocketAddr::new(self.meta.dst_ip, self.meta.dst_port).to_string(),
            src_ip: self.meta.src_ip.to_string(),
            src_port: self.meta.src_port,
            dst_ip: self.meta.dst_ip.to_string(),
            dst_port: self.meta.dst_port,
            domain: self.meta.domain.clone(),
            mac: self.meta.mac.clone(),
            network: self.meta.network,
            protocol: self.meta.network,
            outbound: self.meta.outbound.clone(),
            chain: self.meta.chain.clone(),
            matched_rule: self.meta.matched_rule.clone(),
            rule: self.meta.matched_rule.clone(),
            process: self.meta.process.clone(),
            upload_bytes: up,
            download_bytes: dn,
            opened_at_unix: self.meta.opened_at_unix,
            duration_ms: self.meta.opened_at.elapsed().as_millis() as u64,
            state,
            dial: self.meta.dial,
            fingerprint: self.meta.fingerprint.clone(),
            qos: self.qos.summary(),
        }
    }
}

#[derive(Default)]
pub struct Connections {
    flows: Mutex<HashMap<Uuid, RunningFlow>>,
    recent: Mutex<VecDeque<ConnectionView>>,
    client_by_ip: RwLock<HashMap<IpAddr, Arc<ClientTrafficCounter>>>,
    client_by_mac: RwLock<HashMap<String, Arc<ClientTrafficCounter>>>,
    client_ip_mac: RwLock<HashMap<IpAddr, String>>,
    pub active: AtomicU64,
    pub active_direct: AtomicU64,
    pub total: AtomicU64,
    pub total_direct: AtomicU64,
}

pub struct ConnectionGuard<'a> {
    owner: &'a Connections,
    qos: Arc<FlowQos>,
    binding: Binding,
    id: Uuid,
    is_direct: bool,
    fp_finalized: AtomicBool,
    upload_bytes: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
    ip_counter: Option<Arc<ClientTrafficCounter>>,
    mac_counter: Option<Arc<ClientTrafficCounter>>,
}

impl ConnectionGuard<'_> {
    pub fn add_upload(&self, n: u64) {
        if n > 0 {
            self.qos.account(n, &self.binding);
            self.upload_bytes.fetch_add(n, Ordering::Relaxed);
            if let Some(c) = &self.ip_counter {
                c.upload_bytes.fetch_add(n, Ordering::Relaxed);
            }
            if let Some(c) = &self.mac_counter {
                c.upload_bytes.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    pub fn add_download(&self, n: u64) {
        if n > 0 {
            self.qos.account(n, &self.binding);
            self.download_bytes.fetch_add(n, Ordering::Relaxed);
            if let Some(c) = &self.ip_counter {
                c.download_bytes.fetch_add(n, Ordering::Relaxed);
            }
            if let Some(c) = &self.mac_counter {
                c.download_bytes.fetch_add(n, Ordering::Relaxed);
            }
        }
    }

    pub fn inspect_first_tcp_chunk(&self, chunk: &[u8]) {
        if chunk.is_empty() || self.fp_finalized.swap(true, Ordering::AcqRel) {
            return;
        }
        let mut flows = self.owner.flows.lock().unwrap();
        let Some(flow) = flows.get_mut(&self.id) else {
            return;
        };
        if flow.meta.domain.is_none()
            && let Some(hello) = crate::fingerprint::parse_tls_client_hello(chunk)
            && let Some(sni) = hello.sni
        {
            flow.meta.domain = Some(sni);
        }
        let next = crate::fingerprint::inspect_tcp(
            Some(chunk),
            flow.meta.domain.as_deref(),
            flow.meta.dst_ip,
            flow.meta.dst_port,
        );
        let fp = &mut flow.meta.fingerprint;
        if fp.l7_proto.is_none() {
            fp.l7_proto = next.l7_proto;
        }
        if fp.ja4.is_none() {
            fp.ja4 = next.ja4;
        }
        if next.app_id.is_some() && (fp.app_id.is_none() || fp.ja4.is_some()) {
            fp.app_id = next.app_id;
            fp.app_name = next.app_name;
            fp.app_category = next.app_category;
            if next.app_evidence.is_some() {
                fp.app_evidence = next.app_evidence;
            }
        }
    }
}

impl Connections {
    #[allow(dead_code)]
    pub fn track<'a>(
        &'a self,
        flow: &ConnectionInfo,
        outbound: &str,
        chain: Vec<String>,
        matched_rule: &str,
        dial: Option<DialEvidence>,
        binding: Binding,
    ) -> (ConnectionGuard<'a>, oneshot::Receiver<()>) {
        self.track_with_fingerprint(
            flow,
            outbound,
            chain,
            matched_rule,
            dial,
            binding,
            FlowFingerprint::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn track_with_fingerprint<'a>(
        &'a self,
        flow: &ConnectionInfo,
        outbound: &str,
        chain: Vec<String>,
        matched_rule: &str,
        dial: Option<DialEvidence>,
        binding: Binding,
        fingerprint: FlowFingerprint,
    ) -> (ConnectionGuard<'a>, oneshot::Receiver<()>) {
        let id = Uuid::new_v4();
        let qos = Arc::new(binding.start());
        let (cancel, stop) = oneshot::channel();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let is_direct = outbound.eq_ignore_ascii_case("direct");
        let upload_bytes = Arc::new(AtomicU64::new(0));
        let download_bytes = Arc::new(AtomicU64::new(0));

        let track_client = !flow.src_ip.is_loopback()
            && !flow.src_ip.is_unspecified()
            && !flow.src_ip.is_multicast();
        let mac_norm = flow
            .mac
            .as_deref()
            .map(|m| m.trim().to_ascii_lowercase())
            .filter(|m| !m.is_empty());
        let mut ip_reassigned = false;
        if track_client
            && let Some(m) = mac_norm.as_deref()
            && let Ok(mut map) = self.client_ip_mac.write()
        {
            if let Some(prev) = map.get(&flow.src_ip)
                && prev != m
            {
                ip_reassigned = true;
            }
            if !map.contains_key(&flow.src_ip) && map.len() >= MAX_CLIENT_COUNTERS {
                let ip_map = self.client_by_ip.read().ok();
                if let Some(oldest_ip) = map.keys().copied().min_by_key(|k| {
                    ip_map
                        .as_ref()
                        .and_then(|im| im.get(k))
                        .map(|c| c.last_seen_unix.load(Ordering::Relaxed))
                        .unwrap_or(0)
                }) {
                    map.remove(&oldest_ip);
                }
            }
            map.insert(flow.src_ip, m.to_string());
        }
        if ip_reassigned && let Ok(mut by_ip) = self.client_by_ip.write() {
            by_ip.remove(&flow.src_ip);
        }
        let ip_counter = if track_client {
            self.get_or_create_ip_counter(flow.src_ip, now_unix)
        } else {
            None
        };
        let mac_counter = if track_client {
            mac_norm
                .as_deref()
                .and_then(|m| self.get_or_create_mac_counter(m, now_unix))
        } else {
            None
        };

        let fp_finalized = fingerprint.l7_proto.is_some()
            && (fingerprint.ja4.is_some() || !matches!(fingerprint.l7_proto, Some("tls")));
        let meta = FlowMeta {
            id,
            src_ip: flow.src_ip,
            src_port: flow.src_port,
            dst_ip: flow.dst_ip,
            dst_port: flow.dst_port,
            domain: flow.domain.clone(),
            mac: flow.mac.clone(),
            dscp: flow.dscp,
            network: flow.protocol,
            outbound: outbound.to_string(),
            chain,
            matched_rule: matched_rule.to_string(),
            process: flow.process_name.clone(),
            opened_at_unix: now_unix,
            opened_at: Instant::now(),
            dial,
            fingerprint,
        };

        self.flows.lock().unwrap().insert(
            id,
            RunningFlow {
                qos: qos.clone(),
                meta,
                upload_bytes: Arc::clone(&upload_bytes),
                download_bytes: Arc::clone(&download_bytes),
                cancel: Some(cancel),
            },
        );
        self.active.fetch_add(1, Ordering::Relaxed);
        self.total.fetch_add(1, Ordering::Relaxed);
        if is_direct {
            self.active_direct.fetch_add(1, Ordering::Relaxed);
            self.total_direct.fetch_add(1, Ordering::Relaxed);
        }

        (
            ConnectionGuard {
                qos,
                binding,
                owner: self,
                id,
                is_direct,
                fp_finalized: AtomicBool::new(fp_finalized),
                upload_bytes,
                download_bytes,
                ip_counter,
                mac_counter,
            },
            stop,
        )
    }

    fn get_or_create_ip_counter(
        &self,
        ip: IpAddr,
        now_unix: u64,
    ) -> Option<Arc<ClientTrafficCounter>> {
        if let Ok(read) = self.client_by_ip.read()
            && let Some(c) = read.get(&ip)
        {
            c.last_seen_unix.store(now_unix, Ordering::Relaxed);
            return Some(Arc::clone(c));
        }
        let mut write = self.client_by_ip.write().ok()?;
        if let Some(c) = write.get(&ip) {
            c.last_seen_unix.store(now_unix, Ordering::Relaxed);
            return Some(Arc::clone(c));
        }
        if write.len() >= MAX_CLIENT_COUNTERS
            && let Some(oldest) = write
                .iter()
                .min_by_key(|(_, c)| c.last_seen_unix.load(Ordering::Relaxed))
                .map(|(k, _)| *k)
        {
            write.remove(&oldest);
        }
        let c = Arc::new(ClientTrafficCounter::default());
        c.last_seen_unix.store(now_unix, Ordering::Relaxed);
        write.insert(ip, Arc::clone(&c));
        Some(c)
    }

    fn get_or_create_mac_counter(
        &self,
        mac_low: &str,
        now_unix: u64,
    ) -> Option<Arc<ClientTrafficCounter>> {
        if let Ok(read) = self.client_by_mac.read()
            && let Some(c) = read.get(mac_low)
        {
            c.last_seen_unix.store(now_unix, Ordering::Relaxed);
            return Some(Arc::clone(c));
        }
        let mut write = self.client_by_mac.write().ok()?;
        if let Some(c) = write.get(mac_low) {
            c.last_seen_unix.store(now_unix, Ordering::Relaxed);
            return Some(Arc::clone(c));
        }
        if write.len() >= MAX_CLIENT_COUNTERS
            && let Some(oldest) = write
                .iter()
                .min_by_key(|(_, c)| c.last_seen_unix.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
        {
            write.remove(&oldest);
        }
        let c = Arc::new(ClientTrafficCounter::default());
        c.last_seen_unix.store(now_unix, Ordering::Relaxed);
        write.insert(mac_low.to_string(), Arc::clone(&c));
        Some(c)
    }

    pub fn snapshot_client_traffic(&self) -> ClientTrafficSnapshot {
        let mut by_ip = HashMap::new();
        if let Ok(map) = self.client_by_ip.read() {
            for (ip, c) in map.iter() {
                by_ip.insert(
                    *ip,
                    ClientTrafficRow {
                        upload_bytes: c.upload_bytes.load(Ordering::Relaxed),
                        download_bytes: c.download_bytes.load(Ordering::Relaxed),
                        active_connections: 0,
                        last_seen_unix: c.last_seen_unix.load(Ordering::Relaxed),
                    },
                );
            }
        }
        let mut by_mac = HashMap::new();
        if let Ok(map) = self.client_by_mac.read() {
            for (mac, c) in map.iter() {
                by_mac.insert(
                    mac.clone(),
                    ClientTrafficRow {
                        upload_bytes: c.upload_bytes.load(Ordering::Relaxed),
                        download_bytes: c.download_bytes.load(Ordering::Relaxed),
                        active_connections: 0,
                        last_seen_unix: c.last_seen_unix.load(Ordering::Relaxed),
                    },
                );
            }
        }
        let mut ip_to_mac = HashMap::new();
        if let Ok(map) = self.client_ip_mac.read() {
            ip_to_mac = map.clone();
        }
        if let Ok(flows) = self.flows.lock() {
            for f in flows.values() {
                if let Some(row) = by_ip.get_mut(&f.meta.src_ip) {
                    row.active_connections += 1;
                }
                if let Some(mac) = f.meta.mac.as_deref() {
                    let m = mac.trim().to_ascii_lowercase();
                    if let Some(row) = by_mac.get_mut(&m) {
                        row.active_connections += 1;
                    }
                    ip_to_mac.entry(f.meta.src_ip).or_insert(m);
                }
            }
        }
        ClientTrafficSnapshot {
            by_ip,
            by_mac,
            ip_to_mac,
        }
    }

    pub fn record_rejected(&self, flow: &ConnectionInfo, outbound: &str, matched_rule: &str) {
        let id = Uuid::new_v4();
        let id_str = id.to_string();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let view = ConnectionView {
            id: id_str.clone(),
            connection_id: id_str,
            src_ip: flow.src_ip.to_string(),
            src_port: flow.src_port,
            src: SocketAddr::new(flow.src_ip, flow.src_port).to_string(),
            dst_ip: flow.dst_ip.to_string(),
            dst_port: flow.dst_port,
            dst: SocketAddr::new(flow.dst_ip, flow.dst_port).to_string(),
            domain: flow.domain.clone(),
            mac: flow.mac.clone(),
            network: flow.protocol,
            protocol: flow.protocol,
            outbound: outbound.to_string(),
            chain: vec![outbound.to_string()],
            matched_rule: matched_rule.to_string(),
            rule: matched_rule.to_string(),
            process: flow.process_name.clone(),
            upload_bytes: 0,
            download_bytes: 0,
            opened_at_unix: now_unix,
            duration_ms: 0,
            state: "rejected",
            qos: qos_classifier::rejected(flow),
            dial: None,
            fingerprint: FlowFingerprint::default(),
        };
        let mut recent = self.recent.lock().unwrap();
        if recent.len() >= MAX_RECENT_FLOWS {
            recent.pop_front();
        }
        recent.push_back(view);
        self.total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn close_one(&self, id: Uuid) -> bool {
        let mut flows = self.flows.lock().unwrap();
        let Some(flow) = flows.get_mut(&id) else {
            return false;
        };
        if let Some(cancel) = flow.cancel.take() {
            let _ = cancel.send(());
        }
        true
    }

    pub fn close_filtered(
        &self,
        src_ip: Option<&str>,
        mac: Option<&str>,
        network: Option<&str>,
        all: bool,
    ) -> usize {
        let mut flows = self.flows.lock().unwrap();
        let mut closed = 0usize;
        let src_ip = src_ip.and_then(|source| source.parse::<IpAddr>().ok());
        for flow in flows.values_mut() {
            if let Some(net) = network
                && !flow.meta.network.eq_ignore_ascii_case(net)
            {
                continue;
            }
            let matched = if all {
                true
            } else {
                let src_ok = src_ip == Some(flow.meta.src_ip);
                let mac_ok = mac
                    .map(|m| {
                        flow.meta
                            .mac
                            .as_deref()
                            .is_some_and(|fm| fm.eq_ignore_ascii_case(m))
                    })
                    .unwrap_or(false);
                src_ok || mac_ok
            };
            if matched && let Some(cancel) = flow.cancel.take() {
                let _ = cancel.send(());
                closed += 1;
            }
        }
        closed
    }

    /// Cancel all active flows using a logical outbound target (e.g. `"Proxy"`),
    /// leaving `direct` and dedicated `G_*` per-device flows untouched.
    pub fn close_by_outbound(&self, target_outbound: &str) -> usize {
        let mut flows = self.flows.lock().unwrap();
        let mut closed = 0usize;
        for flow in flows.values_mut() {
            if flow.meta.outbound.eq_ignore_ascii_case(target_outbound)
                && let Some(cancel) = flow.cancel.take()
            {
                let _ = cancel.send(());
                closed += 1;
            }
        }
        closed
    }

    /// Re-evaluate every active TCP/UDP flow against a predicate receiving
    /// `(reconstructed_connection_info, current_outbound, current_chain)` and
    /// cancel only flows whose effective route changed.
    pub fn close_where(
        &self,
        mut should_close: impl FnMut(&ConnectionInfo, &str, &[String]) -> bool,
    ) -> usize {
        let mut flows = self.flows.lock().unwrap();
        let mut closed = 0usize;
        for flow in flows.values_mut() {
            if flow.cancel.is_none() {
                continue;
            }
            let info = ConnectionInfo {
                domain: flow.meta.domain.clone(),
                dst_ip: flow.meta.dst_ip,
                dst_port: flow.meta.dst_port,
                src_ip: flow.meta.src_ip,
                src_port: flow.meta.src_port,
                protocol: flow.meta.network,
                process_name: flow.meta.process.clone(),
                mac: flow.meta.mac.clone(),
                dscp: flow.meta.dscp,
            };
            if should_close(&info, &flow.meta.outbound, &flow.meta.chain)
                && let Some(cancel) = flow.cancel.take()
            {
                let _ = cancel.send(());
                closed += 1;
            }
        }
        closed
    }

    /// Return `(tcp, udp)` active connections sorted newest-first, capped at `limit`.
    pub fn list_active(&self, limit: usize) -> (Vec<ConnectionView>, Vec<ConnectionView>) {
        let mut all: Vec<ConnectionView> = self
            .flows
            .lock()
            .unwrap()
            .values()
            .map(|entry| entry.snapshot("active"))
            .collect();
        all.sort_unstable_by(|a, b| {
            b.opened_at_unix
                .cmp(&a.opened_at_unix)
                .then_with(|| {
                    (b.upload_bytes + b.download_bytes).cmp(&(a.upload_bytes + a.download_bytes))
                })
                .then_with(|| a.id.cmp(&b.id))
        });
        all.truncate(limit.clamp(1, 2000));
        let mut tcp = Vec::new();
        let mut udp = Vec::new();
        for c in all {
            if c.network == "udp" {
                udp.push(c);
            } else {
                tcp.push(c);
            }
        }
        (tcp, udp)
    }

    pub fn list_recent_flows_matching(
        &self,
        limit: usize,
        matches: impl Fn(&ConnectionView) -> bool,
    ) -> Vec<ConnectionView> {
        let mut out: Vec<ConnectionView> = self
            .flows
            .lock()
            .unwrap()
            .values()
            .map(|entry| entry.snapshot("active"))
            .filter(&matches)
            .collect();
        {
            let recent = self.recent.lock().unwrap();
            out.extend(recent.iter().rev().filter(|flow| matches(flow)).cloned());
        }
        out.sort_unstable_by(|a, b| {
            b.opened_at_unix
                .cmp(&a.opened_at_unix)
                .then_with(|| a.id.cmp(&b.id))
        });
        out.truncate(limit.clamp(1, 500));
        out
    }

    pub fn shrink_idle(&self) -> bool {
        if self.active.load(Ordering::Relaxed) != 0 {
            return false;
        }
        let mut flows = self.flows.lock().unwrap();
        if flows.is_empty() && flows.capacity() > 512 {
            flows.shrink_to(128);
            return true;
        }
        false
    }

    pub fn get_flow(&self, id_str: &str) -> Option<ConnectionView> {
        if let Ok(uuid) = id_str.parse::<Uuid>()
            && let Some(entry) = self.flows.lock().unwrap().get(&uuid)
        {
            return Some(entry.snapshot("active"));
        }
        self.recent
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|f| f.id == id_str)
            .cloned()
    }
}

impl Drop for ConnectionGuard<'_> {
    fn drop(&mut self) {
        if let Some(entry) = self.owner.flows.lock().unwrap().remove(&self.id) {
            let snap = entry.snapshot("closed");
            let mut recent = self.owner.recent.lock().unwrap();
            if recent.len() >= MAX_RECENT_FLOWS {
                recent.pop_front();
            }
            recent.push_back(snap);
        }
        self.owner.active.fetch_sub(1, Ordering::Relaxed);
        if self.is_direct {
            self.owner.active_direct.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::QosClass;
    use crate::datapath::qos_classifier::read_socket_cookie;
    use std::os::fd::AsRawFd;

    #[tokio::test]
    async fn proxy_guard_demotes_both_directions_and_resets_before_reuse() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let outer = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (_server, _) = listener.accept().await.unwrap();
        let probe = socket2::SockRef::from(&outer).try_clone().unwrap();
        let ps = honk_outbound::proxy::ProxyStream {
            stream: Box::new(outer),
            target_addr: addr,
            target_domain: None,
        };
        let owner = Connections::default();
        let mut flow = ConnectionInfo {
            src_ip: addr.ip(),
            src_port: 3000,
            dst_ip: addr.ip(),
            dst_port: 53,
            protocol: "tcp",
            mac: None,
            dscp: None,
            process_name: None,
            domain: None,
        };
        let cookie = read_socket_cookie(probe.as_raw_fd()).unwrap();
        let (guard, _cancel) = owner.track(
            &flow,
            "Proxy",
            vec![],
            "test",
            None,
            Binding::new(&flow, None, ps.raw_fd()),
        );
        let id = guard.id.to_string();
        let json = || serde_json::to_value(owner.get_flow(&id).unwrap()).unwrap();
        assert_eq!(json()["qos_class"], "voice");
        assert_eq!(json()["cake_tin"], "Voice");
        assert_eq!(json()["socket_cookie"], cookie);
        assert_eq!(json()["demoted_bulk"], false);
        assert_eq!(probe.tos_v4().unwrap() & 0xfc, 184);
        let limit = qos_classifier::bulk_threshold();
        guard.add_upload(limit - 1);
        assert_eq!(json()["dscp"], 46);
        guard.add_download(1);
        assert_eq!(json()["qos_class"], "bulk");
        assert_eq!(json()["cake_tin"], "Bulk");
        assert_eq!(json()["dscp"], 8);
        assert_eq!(json()["demoted_bulk"], true);
        assert_eq!(probe.tos_v4().unwrap() & 0xfc, 32);
        drop(guard);
        assert_eq!(probe.tos_v4().unwrap() & 0xfc, 0);
        assert_eq!(json()["state"], "closed");
        assert_eq!(json()["cake_tin"], "Bulk");
        flow.dst_port = 443;
        let (_guard, _cancel) = owner.track(
            &flow,
            "Proxy",
            vec![],
            "next",
            None,
            Binding::new(&flow, None, ps.raw_fd()),
        );
        let next = serde_json::to_value(&owner.list_active(1).0[0]).unwrap();
        assert_eq!(next["cake_tin"], QosClass::BestEffort.cake_tin_name());
        assert_eq!(next["demoted_bulk"], false);
        assert_eq!(probe.tos_v4().unwrap() & 0xfc, 0);
    }

    #[test]
    fn first_tcp_chunk_upgrades_fingerprint_with_tls_ja4_and_youtube() {
        let owner = Connections::default();
        let flow = ConnectionInfo {
            src_ip: "192.168.0.28".parse().unwrap(),
            src_port: 55100,
            dst_ip: "142.251.156.4".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some("c2:36:98:06:98:10".into()),
            dscp: None,
            process_name: None,
            domain: None,
        };
        let (guard, _cancel) = owner.track(
            &flow,
            "Proxy",
            vec!["Proxy".into()],
            "fallback",
            None,
            Binding::new(&flow, None, None),
        );
        let id = guard.id.to_string();

        // Build TLS ClientHello with SNI=www.youtube.com
        let sni = b"www.youtube.com";
        let sni_entry_len = 1 + 2 + sni.len();
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((2 + sni_entry_len) as u16).to_be_bytes());
        exts.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(1);
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut pkt = vec![0x16, 0x03, 0x01];
        pkt.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
        pkt.push(0x01);
        pkt.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        pkt.extend_from_slice(&body);

        guard.inspect_first_tcp_chunk(&pkt);
        let snap = owner.get_flow(&id).unwrap();
        assert_eq!(snap.domain.as_deref(), Some("www.youtube.com"));
        assert_eq!(snap.fingerprint.l7_proto, Some("tls"));
        assert!(snap.fingerprint.ja4.as_deref().is_some_and(|j| j.starts_with("t12d010100_")));
        assert_eq!(snap.fingerprint.app_id, Some("youtube"));
        assert_eq!(snap.fingerprint.app_name, Some("YouTube"));
        assert_eq!(snap.fingerprint.app_evidence, Some("sni+ja4"));

        // Second inspect call short-circuits via fp_finalized without altering fingerprint.
        guard.inspect_first_tcp_chunk(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n");
        assert_eq!(owner.get_flow(&id).unwrap().fingerprint.l7_proto, Some("tls"));
    }

    #[test]
    fn shrink_idle_reclaims_bloated_flow_map_only_when_empty() {
        let owner = Connections::default();
        assert!(!owner.shrink_idle());
        owner.flows.lock().unwrap().reserve(2048);
        assert!(owner.shrink_idle());
        assert!(owner.flows.lock().unwrap().capacity() <= 512);
    }

    #[test]
    fn client_traffic_totals_persist_monotonically_after_300_recent_flows_evict() {
        let owner = Connections::default();
        let ip: IpAddr = "192.168.0.28".parse().unwrap();
        let flow = ConnectionInfo {
            src_ip: ip,
            src_port: 40000,
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some("AA:BB:CC:DD:EE:01".into()),
            dscp: None,
            process_name: None,
            domain: None,
        };
        let (guard, _stop) =
            owner.track(&flow, "Proxy", vec![], "rule", None, Binding::new(&flow, None, None));
        guard.add_upload(10_240);
        guard.add_download(40_960);
        drop(guard);

        for i in 0..320u16 {
            let mut f = flow.clone();
            f.src_port = 41000 + i;
            f.src_ip = "192.168.0.99".parse().unwrap();
            f.mac = Some("aa:bb:cc:dd:ee:99".into());
            let (g, _s) =
                owner.track(&f, "direct", vec![], "evict", None, Binding::new(&f, None, None));
            g.add_upload(1);
            drop(g);
        }

        let snap = owner.snapshot_client_traffic();
        let by_ip = snap.by_ip.get(&ip).expect("client ip counter retained");
        assert_eq!(by_ip.upload_bytes, 10_240);
        assert_eq!(by_ip.download_bytes, 40_960);
        assert_eq!(by_ip.active_connections, 0);
        let by_mac = snap
            .by_mac
            .get("aa:bb:cc:dd:ee:01")
            .expect("client mac counter retained");
        assert_eq!(by_mac.upload_bytes, 10_240);
        assert_eq!(by_mac.download_bytes, 40_960);
    }

    #[test]
    fn client_counters_evict_oldest_past_cap_instead_of_dropping_new_devices() {
        let owner = Connections::default();
        let make_flow = |idx: u32| ConnectionInfo {
            src_ip: IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                ((idx >> 8) & 0xff) as u8,
                (idx & 0xff) as u8,
                1,
            )),
            src_port: 40000,
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some(format!("02:00:00:00:{:02x}:{:02x}", (idx >> 8) & 0xff, idx & 0xff)),
            dscp: None,
            process_name: None,
            domain: None,
        };
        for i in 0..(MAX_CLIENT_COUNTERS as u32 + 5) {
            let f = make_flow(i);
            let (g, _s) =
                owner.track(&f, "direct", vec![], "cap", None, Binding::new(&f, None, None));
            g.add_upload(123 + i as u64);
            drop(g);
        }
        let snap = owner.snapshot_client_traffic();
        assert_eq!(snap.by_ip.len(), MAX_CLIENT_COUNTERS);
        assert_eq!(snap.by_mac.len(), MAX_CLIENT_COUNTERS);
        assert_eq!(snap.ip_to_mac.len(), MAX_CLIENT_COUNTERS);
        let newest = make_flow(MAX_CLIENT_COUNTERS as u32 + 4);
        assert_eq!(
            snap.by_ip.get(&newest.src_ip).unwrap().upload_bytes,
            123 + MAX_CLIENT_COUNTERS as u64 + 4
        );
    }

    #[test]
    fn ip_reassignment_to_new_mac_resets_by_ip_counter() {
        let owner = Connections::default();
        let ip: IpAddr = "192.168.0.55".parse().unwrap();
        let flow_a = ConnectionInfo {
            src_ip: ip,
            src_port: 40001,
            dst_ip: "1.1.1.1".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some("aa:bb:cc:dd:ee:0a".into()),
            dscp: None,
            process_name: None,
            domain: None,
        };
        let (ga, _sa) =
            owner.track(&flow_a, "Proxy", vec![], "r", None, Binding::new(&flow_a, None, None));
        ga.add_upload(9999);
        ga.add_download(8888);
        drop(ga);

        let mut flow_b = flow_a.clone();
        flow_b.mac = Some("aa:bb:cc:dd:ee:0b".into());
        let (gb, _sb) =
            owner.track(&flow_b, "Proxy", vec![], "r", None, Binding::new(&flow_b, None, None));
        gb.add_upload(200);
        gb.add_download(300);
        drop(gb);

        let snap = owner.snapshot_client_traffic();
        assert_eq!(snap.by_ip.get(&ip).unwrap().upload_bytes, 200);
        assert_eq!(snap.by_ip.get(&ip).unwrap().download_bytes, 300);
        assert_eq!(snap.by_mac.get("aa:bb:cc:dd:ee:0a").unwrap().upload_bytes, 9999);
        assert_eq!(snap.by_mac.get("aa:bb:cc:dd:ee:0b").unwrap().upload_bytes, 200);
        assert_eq!(snap.ip_to_mac.get(&ip).map(String::as_str), Some("aa:bb:cc:dd:ee:0b"));
    }

    #[test]
    fn close_by_outbound_and_close_where_selectively_cancel_only_changed_flows() {
        let owner = Connections::default();
        let base_flow = ConnectionInfo {
            src_ip: "192.168.0.28".parse().unwrap(),
            src_port: 51000,
            dst_ip: "142.250.185.78".parse().unwrap(),
            dst_port: 443,
            protocol: "tcp",
            mac: Some("4e:fe:51:3e:16:95".into()),
            dscp: None,
            process_name: None,
            domain: Some("www.youtube.com".into()),
        };
        let mut x_flow = base_flow.clone();
        x_flow.src_port = 51001;
        x_flow.domain = Some("x.com".into());

        let mut proxy_flow = base_flow.clone();
        proxy_flow.src_port = 51002;
        proxy_flow.domain = Some("openai.com".into());

        let (_g_yt, mut rx_yt) = owner.track(
            &base_flow,
            "G_bwg_vless",
            vec!["G_bwg_vless".into(), "bwg_vless".into()],
            "yt",
            None,
            Binding::new(&base_flow, None, None),
        );
        let (_g_x, mut rx_x) = owner.track(
            &x_flow,
            "G_bwg_vless",
            vec!["G_bwg_vless".into(), "bwg_vless".into()],
            "x",
            None,
            Binding::new(&x_flow, None, None),
        );
        let (_g_prx, mut rx_prx) = owner.track(
            &proxy_flow,
            "Proxy",
            vec!["Proxy".into(), "bwg_vless".into()],
            "fallback",
            None,
            Binding::new(&proxy_flow, None, None),
        );

        assert_eq!(owner.close_by_outbound("Proxy"), 1);
        assert!(rx_prx.try_recv().is_ok());
        assert!(rx_yt.try_recv().is_err());
        assert!(rx_x.try_recv().is_err());

        let closed = owner.close_where(|info, old_out, _| {
            let new_out = if info.domain.as_deref() == Some("www.youtube.com") {
                "G_bwg"
            } else {
                "G_bwg_vless"
            };
            !old_out.eq_ignore_ascii_case(new_out)
        });
        assert_eq!(closed, 1);
        assert!(rx_yt.try_recv().is_ok());
        assert!(rx_x.try_recv().is_err());
    }
}

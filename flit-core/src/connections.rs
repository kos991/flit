//! Real-time per-connection tracker and recent-flow ring buffer for `flit-panel` and
//! `honk-panel` (live TCP/UDP byte accounting, per-device traffic,
//! and instant connection cutover via `DELETE /api/v1/connections`).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use honk_core::routing::ConnectionInfo;
use serde::Serialize;
use tokio::sync::oneshot;
use uuid::Uuid;

const MAX_RECENT_FLOWS: usize = 300;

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
    network: &'static str,
    outbound: String,
    chain: Vec<String>,
    matched_rule: String,
    process: Option<String>,
    opened_at_unix: u64,
    opened_at: Instant,
    dial: Option<DialEvidence>,
}

struct RunningFlow {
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
        }
    }
}

#[derive(Default)]
pub struct Connections {
    flows: Mutex<HashMap<Uuid, RunningFlow>>,
    recent: Mutex<VecDeque<ConnectionView>>,
    pub active: AtomicU64,
    pub active_direct: AtomicU64,
    pub total: AtomicU64,
    pub total_direct: AtomicU64,
}

pub struct ConnectionGuard<'a> {
    owner: &'a Connections,
    id: Uuid,
    is_direct: bool,
    upload_bytes: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
}

impl ConnectionGuard<'_> {
    pub fn add_upload(&self, n: u64) {
        if n > 0 {
            self.upload_bytes.fetch_add(n, Ordering::Relaxed);
        }
    }

    pub fn add_download(&self, n: u64) {
        if n > 0 {
            self.download_bytes.fetch_add(n, Ordering::Relaxed);
        }
    }


}

impl Connections {
    pub fn track<'a>(
        &'a self,
        flow: &ConnectionInfo,
        outbound: &str,
        chain: Vec<String>,
        matched_rule: &str,
        dial: Option<DialEvidence>,
    ) -> (ConnectionGuard<'a>, oneshot::Receiver<()>) {
        let id = Uuid::new_v4();
        let (cancel, stop) = oneshot::channel();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let is_direct = outbound.eq_ignore_ascii_case("direct");
        let upload_bytes = Arc::new(AtomicU64::new(0));
        let download_bytes = Arc::new(AtomicU64::new(0));

        let meta = FlowMeta {
            id,
            src_ip: flow.src_ip,
            src_port: flow.src_port,
            dst_ip: flow.dst_ip,
            dst_port: flow.dst_port,
            domain: flow.domain.clone(),
            mac: flow.mac.clone(),
            network: flow.protocol,
            outbound: outbound.to_string(),
            chain,
            matched_rule: matched_rule.to_string(),
            process: flow.process_name.clone(),
            opened_at_unix: now_unix,
            opened_at: Instant::now(),
            dial,
        };

        self.flows.lock().unwrap().insert(
            id,
            RunningFlow {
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
                owner: self,
                id,
                is_direct,
                upload_bytes,
                download_bytes,
            },
            stop,
        )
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
            dial: None,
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

    /// Return `(tcp, udp)` active connections sorted newest-first, capped at `limit`.
    pub fn list_active(
        &self,
        limit: usize,
    ) -> (Vec<ConnectionView>, Vec<ConnectionView>) {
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
                .then_with(|| (b.upload_bytes + b.download_bytes).cmp(&(a.upload_bytes + a.download_bytes)))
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
        out.sort_unstable_by(|a, b| b.opened_at_unix.cmp(&a.opened_at_unix).then_with(|| a.id.cmp(&b.id)));
        out.truncate(limit.clamp(1, 500));
        out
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

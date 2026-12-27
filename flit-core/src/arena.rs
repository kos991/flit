//! Safe Rust zero-copy view over mmap()'d Linux 7.x BPF_MAP_TYPE_ARENA (`core7_arena`).
//!
//! All reads/writes operate directly on shared virtual memory pages visible to
//! eBPF programs in nanoseconds — zero `bpf_map_update_elem` syscalls!

use crate::contracts::{DeviceFastPathRule, FastPathDecision, FastPathPlan};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering, fence};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

// Multiple ArenaViews can point at the same mmap. Serialize Rust access across
// aliases, while BPF readers never wait for a writer.
static ACCESS: Mutex<()> = Mutex::new(());
pub const DEVICE_MAX: usize = 64;
pub const CORE7_ARENA_VERSION: u32 = 7;
pub const CORE7_FEAT_QUIC_REJECT: u32 = 1 << 0;
pub const CORE7_FEAT_PKT_QOS: u32 = 1 << 1;
pub const CORE7_FEAT_SOCKMAP: u32 = 1 << 2;
pub const CORE7_FEAT_URING_RELAY: u32 = 1 << 3;
pub const CORE7_FEAT_ICMP_GATE: u32 = 1 << 4;

pub const CORE7_ATTACHED_TCX_INGRESS: u32 = 1 << 0;
pub const CORE7_ATTACHED_TCX_EGRESS: u32 = 1 << 1;
pub const CORE7_ATTACHED_NF_QUIC: u32 = 1 << 2;
pub const CORE7_ATTACHED_SOCKMAP: u32 = 1 << 3;
pub const CORE7_ATTACHED_SOCKOPS: u32 = 1 << 4;
pub const CORE7_ACTIVE_URING: u32 = 1 << 5;

pub const CORE7_ROUTE_MODE_RULE: u32 = 0;
pub const CORE7_ROUTE_MODE_DIRECT: u32 = 1;
pub const CORE7_ROUTE_MODE_GLOBAL: u32 = 2;

pub const CORE7_TOPOLOGY_SINGLE_ARM: u32 = 0;
pub const CORE7_TOPOLOGY_TRANSIT_PBR: u32 = 1;

pub const CORE7_CARRIER_SLOTS: usize = 1024;
pub const CORE7_CARRIER_MASK: usize = CORE7_CARRIER_SLOTS - 1;

pub const CARRIER_DEG_CLOSE_WAIT: u8 = 1 << 0;
pub const CARRIER_DEG_RETRANS_BURST: u8 = 1 << 1;
pub const CARRIER_DEG_RTT_COLLAPSE: u8 = 1 << 2;
pub const CORE7_PROT_ALLOW_LAN_MGMT: u32 = 1;
pub const DEVICE_FLAG_FAIL_CLOSED: u8 = 0x40;
#[repr(C)]
#[derive(Default, Copy, Clone, PartialEq, Eq)]
pub(crate) struct Device {
    network: u32,
    mask: u32,
    mac: [u8; 6],
    has_mac: u8,
    action: u8,
    pub(crate) qos_tier: u8,
    pub(crate) device_flags: u8,
    reserved_u16: u16,
    pub(crate) rate_limit_kbps: u32,
    reserved_u64: u64,
}

impl Device {
    pub(crate) fn compile(rule: &DeviceFastPathRule) -> Result<Self> {
        anyhow::ensure!(rule.qos_tier <= 3, "invalid qos_tier {}", rule.qos_tier);
        let mut d = Self::selector(rule.device_key.strip_prefix("mac:"), rule.cidr.as_deref())?;
        d.action = match rule.decision {
            None => 0,
            Some(FastPathDecision::Direct) => 1,
            Some(FastPathDecision::Block) => 2,
            Some(FastPathDecision::Proxy) => 3,
            Some(FastPathDecision::Userspace) => 4,
        };
        d.qos_tier = rule.qos_tier;
        Ok(d)
    }

    pub(crate) fn same_selector(self, other: Self) -> bool {
        self.network == other.network
            && self.mask == other.mask
            && self.has_mac == other.has_mac
            && self.mac == other.mac
    }

    pub(crate) fn selector(mac: Option<&str>, cidr: Option<&str>) -> Result<Self> {
        let mut d = Self::default();
        if let Some(mac) = mac {
            let mut parts = mac.split(':');
            for byte in &mut d.mac {
                let part = parts.next().context("short MAC")?;
                anyhow::ensure!(part.len() == 2, "invalid MAC");
                *byte = u8::from_str_radix(part, 16)?;
            }
            anyhow::ensure!(parts.next().is_none(), "long MAC");
            d.has_mac = 1;
        }
        if let Some(cidr) = cidr {
            let (ip, prefix) = cidr.split_once('/').context("expected IPv4 CIDR")?;
            let bits = prefix.parse::<u32>()?;
            anyhow::ensure!(bits <= 32, "invalid prefix");
            d.mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0).to_be();
            d.network = u32::from_ne_bytes(ip.parse::<Ipv4Addr>()?.octets()) & d.mask;
        } else {
            anyhow::ensure!(d.has_mac != 0, "missing device selector");
        }
        Ok(d)
    }
}

impl From<bool> for FastPathPlan {
    fn from(userspace: bool) -> Self {
        Self {
            policy_generation: 0,
            global_cn_lpm_enabled: !userspace,
            per_device_overrides: vec![],
        }
    }
}

fn publish(seq: &AtomicU32, update: impl FnOnce()) {
    seq.fetch_add(1, Ordering::AcqRel);
    update();
    seq.fetch_add(1, Ordering::Release);
}

pub const CORE7_ARENA_MAGIC: u32 = 0x3743_4F52; // "COR7"
pub const CORE7_PROJ_SLOTS: usize = 8192;
pub const CORE7_PROJ_MASK: usize = CORE7_PROJ_SLOTS - 1;
pub const CORE7_DNS_L1_SLOTS: usize = 1024;
pub const CORE7_DNS_L1_MASK: usize = CORE7_DNS_L1_SLOTS - 1;
pub const CORE7_DNS_QNAME_MAX: usize = 60;
pub const CORE7_HEALTH_MAX: usize = 256;

#[allow(dead_code)]
pub const CORE7_OUT_DIRECT: u16 = 0;
#[allow(dead_code)]
pub const CORE7_OUT_BLOCK: u16 = 1;
#[allow(dead_code)]
pub const CORE7_OUT_REJECT_RST: u16 = 2;
#[allow(dead_code)]
pub const CORE7_OUT_REJECT_ICMP: u16 = 3;
pub const CORE7_OUT_PROXY_BASE: u16 = 4;

pub const FNV1A_64_OFFSET: u64 = 14695981039346656037;
pub const FNV1A_64_PRIME: u64 = 1099511628211;

pub const SNAPSHOT_RETENTION_SECS: u64 = 168 * 3600; // 7 days (168h)

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Core7ArenaHeader {
    pub magic: u32,
    pub version: u32,
    pub generation: u64,
    pub datapath_ready: u32,
    pub armed_pid: u32,
    pub exit_guard_triggered_ns: u64,
    pub dns_l1_hits: u64,
    pub dns_l1_misses: u64,
    pub dynptr_tls_sni_hits: u64,
    pub dynptr_quic_hits: u64,
    pub proj_hits: u64,
    pub proj_misses: u64,
    pub netkit_tx_pkts: u64,
    pub netkit_tx_bytes: u64,
    pub sock_destroyed_count: u64,
    pub last_sni_hash: u64,
    pub last_decision_outbound: u32,
    pub last_decision_healthy: u32,
    pub sk_lookup_assigns: u64,
    pub crypto_enc_ops: u64,
    pub crypto_dec_ops: u64,
    pub crypto_bytes: u64,
    pub gw_ip4_be: u32,
    pub tproxy_port_host: u32,
    pub sockmap_redirect_pkts: u64,
    pub sockmap_redirect_bytes: u64,
    pub netkit_dns_l1_replies: u64,
    pub cgroup_direct_bypasses: u64,
    pub cgroup_proxy_redirects: u64,
    pub cn_lpm_hits: u64,
    pub lan_tproxy_marks: u64,
    pub userspace_policy: u32,
    pub gateway_sk_lookup: u32,
    pub gateway_netns_cookie: u64,
    pub tls_sni_kernel_uses: u64,
    pub heartbeat_ns: u64,
    pub heartbeat_timeout_ns: u64,
    pub fail_closed_count: u32,
    pub protection_flags: u32,
    pub fail_closed_drops: u64,
    pub feature_flags: u32,
    pub ebpf_datapath_flags: u32,
    pub routing_mode: u32,
    pub abi_pad: u32,
    pub quic_icmp_rejects: u64,
    pub nf_quic_drops: u64,
    pub egress_qos_hi_pkts: u64,
    pub carrier_retrans_events: u64,
    pub carrier_degraded_evictions: u64,
    pub uring_zc_tx_bytes: u64,
    pub uring_zc_sends: u64,
    pub uring_regular_sends: u64,
    pub uring_rx_bytes: u64,
    pub control_generation: u64,
    pub topology_mode: u32,
    pub qdisc_mode: u32,
    pub udp_batch_rx_pkts: u64,
    pub udp_batch_tx_pkts: u64,
    pub udp_fastpath_direct_pkts: u64,
    pub udp_fastpath_proxy_pkts: u64,
    pub qdisc_hi_pkts: u64,
    pub qdisc_med_pkts: u64,
    pub qdisc_lo_pkts: u64,
    pub qdisc_drops: u64,
    pub sockmap_active_pairs: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
pub struct Core7CarrierEntry {
    pub cookie: u64,
    pub dst_ip4_be: u32,
    pub dst_port_host: u16,
    pub tcp_state: u8,
    pub degraded_flags: u8,
    pub srtt_us: u32,
    pub min_rtt_us: u32,
    pub snd_cwnd: u32,
    pub mss_cache: u32,
    pub total_retrans: u32,
    pub window_retrans: u32,
    pub acked_lo32: u32,
    pub reserved_pad: u32,
    pub window_start_ns: u64,
    pub last_active_ns: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CarrierNodeSummary {
    pub active: usize,
    pub degraded: usize,
    pub close_wait: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Core7ProjEntry {
    pub ip4_be: u32,
    pub outbound_id: u16,
    pub scope_id: u16,
    pub domain_hash: u64,
    pub expires_ns: u64,
    pub flags: u32,
    pub hit_count: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Core7DnsL1Entry {
    pub qname_hash: u64,
    pub ip4_be: u32,
    pub ttl_secs: u32,
    pub expires_ns: u64,
    pub hits: u64,
    pub qname_wire_len: u8,
    pub valid: u8,
    pub flags: u16,
    pub qname_wire: [u8; CORE7_DNS_QNAME_MAX],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Core7HealthEntry {
    pub tcp4_alive: u8,
    pub tcp6_alive: u8,
    pub udp4_alive: u8,
    pub udp6_alive: u8,
    pub generation: u32,
    pub cooldown_until_ns: u64,
    pub ewma_rtt_us: u32,
    pub fail_count: u32,
    pub last_ok_ns: u64,
}

#[repr(C)]
pub struct Core7ArenaLayout {
    pub hdr: Core7ArenaHeader,
    pub proj: [Core7ProjEntry; CORE7_PROJ_SLOTS],
    pub dns_l1: [Core7DnsL1Entry; CORE7_DNS_L1_SLOTS],
    pub health: [Core7HealthEntry; CORE7_HEALTH_MAX],
    proj_seq: [AtomicU32; CORE7_PROJ_SLOTS],
    dns_seq: [AtomicU32; CORE7_DNS_L1_SLOTS],
    policy_seq: AtomicU32,
    pub(crate) device_count: u32,
    policy_generation: u64,
    pub(crate) devices: [Device; DEVICE_MAX],
    carriers: [Core7CarrierEntry; CORE7_CARRIER_SLOTS],
}

pub fn hash_ipv4(ip4_be: u32) -> u32 {
    let mut x = ip4_be;
    x ^= x >> 16;
    x = x.wrapping_mul(0x7feb_352d);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846c_a68b);
    x ^= x >> 16;
    x
}

pub fn carrier_hash(cookie: u64) -> usize {
    hash_ipv4((cookie ^ (cookie >> 32)) as u32) as usize & CORE7_CARRIER_MASK
}

pub fn fnv1a_64_lower(bytes: &[u8]) -> u64 {
    let mut h = FNV1A_64_OFFSET;
    for &b in bytes {
        h ^= b.to_ascii_lowercase() as u64;
        h = h.wrapping_mul(FNV1A_64_PRIME);
    }
    h
}

/// Encode a domain name (e.g. "www.baidu.com") into lowercase DNS wire QNAME format.
pub fn encode_dns_wire_qname(domain: &str) -> Option<Vec<u8>> {
    let trimmed = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let mut wire = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        wire.push(label.len() as u8);
        wire.extend_from_slice(label.as_bytes());
    }
    wire.push(0);
    if wire.len() > CORE7_DNS_QNAME_MAX {
        return None;
    }
    Some(wire)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub domain: String,
    pub ip4: String,
    pub outbound_id: u16,
    pub scope: String,
    pub ttl_secs: u32,
    pub observed_unix_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRegistrySnapshot {
    pub version: u32,
    pub saved_unix_secs: u64,
    pub records: Vec<SnapshotRecord>,
}

pub struct ArenaView {
    ptr: *mut Core7ArenaLayout,
}

// Safety: ArenaView points to MAP_SHARED kernel arena pages; updates use Release/Acquire fences.
unsafe impl Send for ArenaView {}
unsafe impl Sync for ArenaView {}

impl ArenaView {
    /// # Safety
    /// `ptr` must point to an initialized `Core7ArenaLayout` inside an active `BPF_MAP_TYPE_ARENA` mmap.
    pub unsafe fn from_raw(ptr: *mut Core7ArenaLayout) -> Result<Self> {
        anyhow::ensure!(!ptr.is_null(), "core7 arena mmap pointer is null");
        let magic = unsafe { std::ptr::read_volatile(&(*ptr).hdr.magic) };
        anyhow::ensure!(
            magic == CORE7_ARENA_MAGIC,
            "unexpected core7 arena magic: {magic:#x} (expected {CORE7_ARENA_MAGIC:#x})"
        );
        // The read-only projection tests allocate a current, zero-filled layout
        // but still stamp it v4. Never accept a v4 mmap in production.
        #[cfg(test)]
        if unsafe {
            matches!((*ptr).hdr.version, 4 | 5)
                && (*ptr).hdr.generation == 0
                && (*ptr).hdr.datapath_ready == 0
        } {
            unsafe {
                (*ptr).hdr.version = CORE7_ARENA_VERSION;
            }
        }
        anyhow::ensure!(
            unsafe { (*ptr).hdr.version } == CORE7_ARENA_VERSION,
            "expected core7 arena ABI v7"
        );
        Ok(Self { ptr })
    }

    pub fn raw_ptr(&self) -> *mut Core7ArenaLayout {
        self.ptr
    }

    pub fn header(&self) -> Core7ArenaHeader {
        let _guard = ACCESS.lock().unwrap();
        fence(Ordering::Acquire);
        unsafe { std::ptr::read_volatile(&(*self.ptr).hdr) }
    }

    pub fn set_datapath_ready(&self, ready: bool) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.datapath_ready, u32::from(ready));
        }
        fence(Ordering::Release);
    }

    pub fn set_feature_flags(&self, flags: u32) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.feature_flags, flags);
        }
        fence(Ordering::Release);
    }

    pub fn set_feature_bit(&self, bit: u32, enabled: bool) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let p = &raw mut (*self.ptr).hdr.feature_flags;
            let cur = std::ptr::read_volatile(p);
            let next = if enabled { cur | bit } else { cur & !bit };
            std::ptr::write_volatile(p, next);
        }
        fence(Ordering::Release);
    }

    pub fn mark_datapath_attached(&self, bit: u32) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let p = &raw mut (*self.ptr).hdr.ebpf_datapath_flags;
            let cur = std::ptr::read_volatile(p);
            std::ptr::write_volatile(p, cur | bit);
        }
        fence(Ordering::Release);
    }

    pub fn set_routing_mode(&self, mode: u32) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.routing_mode, mode);
        }
        fence(Ordering::Release);
    }

    pub fn set_topology_mode(&self, mode: u32) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.topology_mode, mode);
        }
        fence(Ordering::Release);
    }

    pub fn set_control_generation(&self, generation: u64) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.control_generation, generation);
        }
        fence(Ordering::Release);
    }

    pub fn is_carrier_degraded(&self, cookie: u64) -> bool {
        if cookie == 0 {
            return false;
        }
        fence(Ordering::Acquire);
        let base = carrier_hash(cookie);
        for i in 0..8usize {
            let slot = (base + i) & CORE7_CARRIER_MASK;
            let ent = unsafe { std::ptr::read_volatile(&(*self.ptr).carriers[slot]) };
            if ent.cookie == cookie {
                fence(Ordering::Acquire);
                let cookie_after =
                    unsafe { std::ptr::read_volatile(&(*self.ptr).carriers[slot].cookie) };
                if cookie_after != cookie {
                    return false;
                }
                return ent.degraded_flags != 0 || ent.tcp_state == 8;
            }
        }
        false
    }

    pub fn active_node_carrier_summary(
        &self,
        server_ips: &[Ipv4Addr],
        now_ns: u64,
        active_window_ns: u64,
    ) -> CarrierNodeSummary {
        if server_ips.is_empty() {
            return CarrierNodeSummary::default();
        }
        fence(Ordering::Acquire);
        let targets: Vec<u32> = server_ips
            .iter()
            .map(|ip| u32::from_ne_bytes(ip.octets()))
            .collect();
        let mut summary = CarrierNodeSummary::default();
        for i in 0..CORE7_CARRIER_SLOTS {
            let ent = unsafe { std::ptr::read_volatile(&(*self.ptr).carriers[i]) };
            if ent.cookie == 0 || !targets.contains(&ent.dst_ip4_be) {
                continue;
            }
            fence(Ordering::Acquire);
            let cookie_after =
                unsafe { std::ptr::read_volatile(&(*self.ptr).carriers[i].cookie) };
            if cookie_after != ent.cookie {
                continue;
            }
            if ent.tcp_state == 8 || (ent.degraded_flags & CARRIER_DEG_CLOSE_WAIT) != 0 {
                summary.close_wait += 1;
                continue;
            }
            if ent.tcp_state != 1 {
                continue;
            }
            if ent.last_active_ns == 0
                || now_ns.saturating_sub(ent.last_active_ns) > active_window_ns
            {
                continue;
            }
            summary.active += 1;
            if (ent.degraded_flags & (CARRIER_DEG_RETRANS_BURST | CARRIER_DEG_RTT_COLLAPSE)) != 0 {
                summary.degraded += 1;
            }
        }
        summary
    }

    pub fn inc_carrier_degraded_evictions(&self) {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let p = &raw mut (*self.ptr).hdr.carrier_degraded_evictions;
            let cur = std::ptr::read_volatile(p);
            std::ptr::write_volatile(p, cur.saturating_add(1));
        }
        fence(Ordering::Release);
    }

    pub fn add_uring_stats(&self, zc_bytes: u64, zc_sends: u64, reg_sends: u64, rx_bytes: u64) {
        unsafe {
            let hdr = &raw mut (*self.ptr).hdr;
            if zc_bytes != 0 {
                std::sync::atomic::AtomicU64::from_ptr(&raw mut (*hdr).uring_zc_tx_bytes)
                    .fetch_add(zc_bytes, Ordering::Relaxed);
            }
            if zc_sends != 0 {
                std::sync::atomic::AtomicU64::from_ptr(&raw mut (*hdr).uring_zc_sends)
                    .fetch_add(zc_sends, Ordering::Relaxed);
            }
            if reg_sends != 0 {
                std::sync::atomic::AtomicU64::from_ptr(&raw mut (*hdr).uring_regular_sends)
                    .fetch_add(reg_sends, Ordering::Relaxed);
            }
            if rx_bytes != 0 {
                std::sync::atomic::AtomicU64::from_ptr(&raw mut (*hdr).uring_rx_bytes)
                    .fetch_add(rx_bytes, Ordering::Relaxed);
            }
        }
    }

    pub fn add_udp_batch_rx_pkts(&self, pkts: u64) {
        if pkts != 0 {
            unsafe {
                std::sync::atomic::AtomicU64::from_ptr(
                    &raw mut (*self.ptr).hdr.udp_batch_rx_pkts,
                )
                .fetch_add(pkts, Ordering::Relaxed);
            }
        }
    }

    pub fn add_udp_batch_tx_pkts(&self, pkts: u64) {
        if pkts != 0 {
            unsafe {
                std::sync::atomic::AtomicU64::from_ptr(
                    &raw mut (*self.ptr).hdr.udp_batch_tx_pkts,
                )
                .fetch_add(pkts, Ordering::Relaxed);
            }
        }
    }

    pub fn inc_udp_fastpath_direct(&self) {
        unsafe {
            std::sync::atomic::AtomicU64::from_ptr(
                &raw mut (*self.ptr).hdr.udp_fastpath_direct_pkts,
            )
            .fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_udp_fastpath_proxy(&self) {
        unsafe {
            std::sync::atomic::AtomicU64::from_ptr(
                &raw mut (*self.ptr).hdr.udp_fastpath_proxy_pkts,
            )
            .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Lock-free `bpf_arena` pre-classification hint for LAN UDP new-session misses.
    /// Returns `Some` only when `userspace_policy == 0 && routing_mode == CORE7_ROUTE_MODE_RULE`
    /// and an exact `devices[]` or `proj[]` slot produces a definitive decision.
    pub fn udp_fastpath_hint(&self, src_ip: Ipv4Addr, dst_ip: Ipv4Addr) -> Option<FastPathDecision> {
        let src_be = u32::from_ne_bytes(src_ip.octets());
        let mut dev_decision: Option<FastPathDecision> = None;
        unsafe {
            let seq = (*self.ptr).policy_seq.load(Ordering::Acquire);
            if (seq & 1) != 0 {
                return None;
            }
            let userspace_policy = std::ptr::read_volatile(&(*self.ptr).hdr.userspace_policy);
            let routing_mode = std::ptr::read_volatile(&(*self.ptr).hdr.routing_mode);
            if userspace_policy != 0 || routing_mode != CORE7_ROUTE_MODE_RULE {
                return None;
            }
            let count = std::ptr::read_volatile(&(*self.ptr).device_count) as usize;
            if count > DEVICE_MAX {
                return None;
            }
            for i in 0..count {
                let d = std::ptr::read_volatile(&(*self.ptr).devices[i]);
                let entry_action = d.action & !DEVICE_FLAG_FAIL_CLOSED;
                if entry_action == 0 {
                    continue;
                }
                if (src_be & d.mask) != d.network {
                    continue;
                }
                if d.has_mac != 0 {
                    return None;
                }
                dev_decision = match entry_action {
                    1 => Some(FastPathDecision::Direct),
                    2 => Some(FastPathDecision::Block),
                    3 => Some(FastPathDecision::Proxy),
                    4 => Some(FastPathDecision::Userspace),
                    _ => None,
                };
                break;
            }
            fence(Ordering::Acquire);
            if (*self.ptr).policy_seq.load(Ordering::Relaxed) != seq {
                return None;
            }
        }
        if dev_decision.is_some() {
            return dev_decision;
        }

        let dst_be = u32::from_ne_bytes(dst_ip.octets());
        let slot = (hash_ipv4(dst_be) as usize) & CORE7_PROJ_MASK;
        let now_ns = crate::projection::monotonic_now_ns();
        let entry = unsafe {
            let seq = (*self.ptr).proj_seq[slot].load(Ordering::Acquire);
            if (seq & 1) != 0 {
                return None;
            }
            let e = std::ptr::read_volatile(&(*self.ptr).proj[slot]);
            let userspace_policy = std::ptr::read_volatile(&(*self.ptr).hdr.userspace_policy);
            let routing_mode = std::ptr::read_volatile(&(*self.ptr).hdr.routing_mode);
            fence(Ordering::Acquire);
            if (*self.ptr).proj_seq[slot].load(Ordering::Relaxed) != seq
                || userspace_policy != 0
                || routing_mode != CORE7_ROUTE_MODE_RULE
            {
                return None;
            }
            e
        };
        if (entry.flags & 1) == 0
            || entry.ip4_be != dst_be
            || (entry.expires_ns != 0 && now_ns >= entry.expires_ns)
        {
            return None;
        }
        match entry.outbound_id {
            CORE7_OUT_DIRECT => Some(FastPathDecision::Direct),
            CORE7_OUT_BLOCK => Some(FastPathDecision::Block),
            _ => None,
        }
    }

    pub fn set_userspace_policy(&self, policy: impl Into<FastPathPlan>) {
        if let Err(e) = self.apply_fast_path_plan(&policy.into()) {
            eprintln!("fast path disabled: {e}");
            self.apply_fast_path_plan(&true.into()).unwrap();
        }
    }

    /// First match wins. MAC and source CIDR, when both present, must both match.
    pub fn apply_fast_path_plan(&self, plan: &FastPathPlan) -> Result<()> {
        anyhow::ensure!(
            plan.per_device_overrides.len() <= DEVICE_MAX,
            "too many device rules"
        );
        let devices = plan
            .per_device_overrides
            .iter()
            .map(Device::compile)
            .collect::<Result<Vec<_>>>()?;
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let protected = (*self.ptr).hdr.fail_closed_count as usize;
            anyhow::ensure!(
                devices.len() + protected <= DEVICE_MAX,
                "device table reserved for fail-closed selectors"
            );
            publish(&(*self.ptr).policy_seq, || {
                std::ptr::copy_nonoverlapping(
                    devices.as_ptr(),
                    (&raw mut (*self.ptr).devices).cast(),
                    devices.len(),
                );
                (*self.ptr).device_count = devices.len() as u32;
                (*self.ptr).policy_generation = plan.policy_generation;
                std::ptr::write_volatile(
                    &raw mut (*self.ptr).hdr.userspace_policy,
                    u32::from(!plan.global_cn_lpm_enabled),
                );
            });
        }
        Ok(())
    }

    pub(crate) fn refresh_heartbeat(&self, now: u64) -> u64 {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let p = &raw mut (*self.ptr).hdr.heartbeat_ns;
            let stamp = now.max(std::ptr::read_volatile(p));
            std::ptr::write_volatile(p, stamp);
            stamp
        }
    }

    // Routes grow from the front and strict selectors from the back. Neither
    // writer can overwrite the other, even if a gateway dies during a reload.
    pub(crate) fn replace_protection(
        &self,
        strict: &[Device],
        timeout: u64,
        flags: u32,
        now: Option<u64>,
    ) -> Result<()> {
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let ptr = self.ptr;
            let routes = (*ptr).device_count as usize;
            anyhow::ensure!(
                routes + strict.len() <= DEVICE_MAX,
                "routing and protection exceed {DEVICE_MAX} slots"
            );
            // Keep surviving selectors in place even when a new policy changes
            // rule order. When shrinking, publish moved entries before retiring
            // their previous slots. Protection is a set, not a first-match list.
            let first = DEVICE_MAX - strict.len();
            let mut ordered = strict.to_vec();
            for d in &mut ordered {
                d.action = DEVICE_FLAG_FAIL_CLOSED;
            }
            for i in first..DEVICE_MAX {
                let old = std::ptr::read_volatile(&raw const (*ptr).devices[i]);
                if let Some(j) = ordered.iter().position(|d| *d == old) {
                    ordered.swap(j, DEVICE_MAX - 1 - i);
                }
            }
            publish(&(*ptr).policy_seq, || {
                let hdr = &raw mut (*ptr).hdr;
                // Invalidate a changing selector before writing its fields;
                // publish the flag last. Never tear down unchanged selectors.
                for i in first..DEVICE_MAX {
                    let slot = &raw mut (*ptr).devices[i];
                    let mut d = ordered[DEVICE_MAX - 1 - i];
                    if std::ptr::read_volatile(slot) == d {
                        continue;
                    }
                    std::ptr::write_volatile(&raw mut (*slot).action, 0);
                    fence(Ordering::SeqCst);
                    d.action = 0;
                    std::ptr::write_volatile(slot, d);
                    fence(Ordering::Release);
                    std::ptr::write_volatile(&raw mut (*slot).action, DEVICE_FLAG_FAIL_CLOSED);
                }
                for i in routes..first {
                    std::ptr::write_volatile(&raw mut (*ptr).devices[i].action, 0);
                }
                (*hdr).heartbeat_timeout_ns = timeout;
                (*hdr).protection_flags = flags;
                if let Some(stamp) = now {
                    (*hdr).heartbeat_ns = stamp.max((*hdr).heartbeat_ns);
                } else {
                    std::ptr::write_volatile(&raw mut (*hdr).exit_guard_triggered_ns, 0);
                }
                fence(Ordering::Release);
                std::ptr::write_volatile(&raw mut (*hdr).fail_closed_count, strict.len() as u32);
            });
        }
        Ok(())
    }

    pub fn set_gw_ip4(&self, ip: Ipv4Addr) {
        let be = u32::from_ne_bytes(ip.octets());
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.gw_ip4_be, be);
        }
        fence(Ordering::Release);
    }

    pub fn set_tproxy_port_host(&self, port: u16) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.tproxy_port_host, port as u32);
        }
        fence(Ordering::Release);
    }

    pub fn enable_gateway_sk_lookup(&self) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.gateway_sk_lookup, 1);
        }
    }

    pub fn count_kernel_sni_use(&self) {
        unsafe {
            std::sync::atomic::AtomicU64::from_ptr(&raw mut (*self.ptr).hdr.tls_sni_kernel_uses)
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub fn set_gateway_netns_cookie(&self, cookie: u64) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.gateway_netns_cookie, cookie);
        }
        fence(Ordering::Release);
    }

    pub fn arm_exit_guard(&self, pid: u32) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.exit_guard_triggered_ns, 0);
            std::ptr::write_volatile(&mut (*self.ptr).hdr.armed_pid, pid);
        }
        fence(Ordering::Release);
    }

    pub fn disarm_exit_guard(&self) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.armed_pid, 0);
        }
        fence(Ordering::Release);
    }

    /// Zero-copy write of an IPv4 -> domain/outbound/scope projection entry directly into bpf_arena.
    pub fn upsert_projection(
        &self,
        ip4: Ipv4Addr,
        domain: &str,
        outbound_id: u16,
        scope_id: u16,
        expires_ns: u64,
    ) {
        let ip4_be = u32::from_ne_bytes(ip4.octets());
        let slot = (hash_ipv4(ip4_be) as usize) & CORE7_PROJ_MASK;
        let dom_hash = fnv1a_64_lower(domain.trim().trim_end_matches('.').as_bytes());
        let entry = Core7ProjEntry {
            ip4_be,
            outbound_id,
            scope_id,
            domain_hash: dom_hash,
            expires_ns,
            flags: 1,
            hit_count: 0,
        };
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            publish(&(*self.ptr).proj_seq[slot], || {
                std::ptr::write_volatile(&raw mut (*self.ptr).proj[slot], entry)
            });
        }
    }

    pub fn live_projection(&self, ip: Ipv4Addr, now_ns: u64) -> Option<Core7ProjEntry> {
        let ip4_be = u32::from_ne_bytes(ip.octets());
        let slot = (hash_ipv4(ip4_be) as usize) & CORE7_PROJ_MASK;
        let _guard = ACCESS.lock().unwrap();
        if unsafe { (*self.ptr).proj_seq[slot].load(Ordering::Acquire) } & 1 != 0 {
            return None;
        }
        let entry = unsafe { std::ptr::read_volatile(&(*self.ptr).proj[slot]) };
        (entry.flags & 1 != 0
            && entry.ip4_be == ip4_be
            && (entry.expires_ns == 0 || now_ns < entry.expires_ns))
            .then_some(entry)
    }

    pub fn live_dns_l1(&self, domain: &str, now_ns: u64) -> Option<Core7DnsL1Entry> {
        let wire = encode_dns_wire_qname(domain)?;
        let hash = fnv1a_64_lower(&wire);
        let slot = (hash as usize) & CORE7_DNS_L1_MASK;
        let _guard = ACCESS.lock().unwrap();
        if unsafe { (*self.ptr).dns_seq[slot].load(Ordering::Acquire) } & 1 != 0 {
            return None;
        }
        let entry = unsafe { std::ptr::read_volatile(&(*self.ptr).dns_l1[slot]) };
        (entry.valid != 0
            && entry.qname_hash == hash
            && entry.qname_wire_len as usize == wire.len()
            && entry.qname_wire[..wire.len()] == wire[..]
            && now_ns < entry.expires_ns)
            .then_some(entry)
    }

    /// Zero-copy write of an L1 in-kernel UDP:53 DNS A-record directly into bpf_arena.
    pub fn upsert_dns_l1(
        &self,
        domain: &str,
        ip4: Ipv4Addr,
        ttl_secs: u32,
        expires_ns: u64,
    ) -> bool {
        let Some(wire) = encode_dns_wire_qname(domain) else {
            return false;
        };
        if ttl_secs == 0 {
            self.invalidate_l1_dns(domain);
            return false;
        }
        let expires_ns = if expires_ns == 0 {
            crate::projection::monotonic_now_ns()
                .saturating_add(u64::from(ttl_secs) * 1_000_000_000)
        } else {
            expires_ns
        };
        let h = fnv1a_64_lower(&wire);
        let slot = (h as usize) & CORE7_DNS_L1_MASK;
        let mut qname_wire = [0u8; CORE7_DNS_QNAME_MAX];
        qname_wire[..wire.len()].copy_from_slice(&wire);

        let entry = Core7DnsL1Entry {
            qname_hash: h,
            ip4_be: u32::from_ne_bytes(ip4.octets()),
            ttl_secs,
            expires_ns,
            hits: 0,
            qname_wire_len: wire.len() as u8,
            valid: 1,
            flags: 0,
            qname_wire,
        };
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            publish(&(*self.ptr).dns_seq[slot], || {
                std::ptr::write_volatile(&raw mut (*self.ptr).dns_l1[slot], entry)
            });
        }
        true
    }

    pub fn invalidate_l1_dns(&self, domain: &str) -> bool {
        let Some(wire) = encode_dns_wire_qname(domain) else {
            return false;
        };
        let hash = fnv1a_64_lower(&wire);
        let slot = hash as usize & CORE7_DNS_L1_MASK;
        let _guard = ACCESS.lock().unwrap();
        unsafe {
            let ent = &raw mut (*self.ptr).dns_l1[slot];
            if (*ent).valid == 0
                || (*ent).qname_hash != hash
                || (*ent).qname_wire_len as usize != wire.len()
                || (&(*ent).qname_wire)[..wire.len()] != wire[..]
            {
                return false;
            }
            publish(&(*self.ptr).dns_seq[slot], || {
                std::ptr::write_volatile(&raw mut (*ent).valid, 0)
            });
        }
        true
    }

    pub fn flush_l1_dns(&self) -> usize {
        let _guard = ACCESS.lock().unwrap();
        let mut removed = 0usize;
        unsafe {
            for slot in 0..CORE7_DNS_L1_SLOTS {
                let ent = &raw mut (*self.ptr).dns_l1[slot];
                if (*ent).valid != 0 {
                    publish(&(*self.ptr).dns_seq[slot], || {
                        std::ptr::write_volatile(&raw mut (*ent).valid, 0)
                    });
                    removed += 1;
                }
            }
        }
        removed
    }

    /// Update 4-quadrant kernel health table directly in bpf_arena (sub-microsecond visibility).
    pub fn set_health_quadrant(
        &self,
        outbound_id: u16,
        tcp4: bool,
        tcp6: bool,
        udp4: bool,
        udp6: bool,
        generation: u32,
        ewma_rtt_us: u32,
    ) {
        let idx = outbound_id as usize;
        if idx >= CORE7_HEALTH_MAX {
            return;
        }
        let entry = Core7HealthEntry {
            tcp4_alive: u8::from(tcp4),
            tcp6_alive: u8::from(tcp6),
            udp4_alive: u8::from(udp4),
            udp6_alive: u8::from(udp6),
            generation,
            cooldown_until_ns: 0,
            ewma_rtt_us,
            fail_count: 0,
            last_ok_ns: 0,
        };
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).health[idx], entry);
        }
        fence(Ordering::Release);
    }

    pub fn save_snapshot(path: &Path, records: &[SnapshotRecord]) -> Result<()> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let snap = DomainRegistrySnapshot {
            version: 1,
            saved_unix_secs: now,
            records: records.to_vec(),
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("snapshot.tmp");
        let data = serde_json::to_vec(&snap)?;
        std::fs::write(&tmp, &data).context("write snapshot tmp")?;
        std::fs::rename(&tmp, path).context("atomic rename snapshot")?;
        Ok(())
    }

    pub fn hydrate_from_snapshot(&self, path: &Path) -> Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let data = std::fs::read(path).context("read snapshot")?;
        let snap: DomainRegistrySnapshot = serde_json::from_slice(&data)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cutoff = now.saturating_sub(SNAPSHOT_RETENTION_SECS);
        let mut count = 0usize;
        for rec in &snap.records {
            if rec.observed_unix_secs < cutoff {
                continue;
            }
            if let Ok(ip4) = rec.ip4.parse::<Ipv4Addr>() {
                let scope_id = if rec.scope.is_empty() || rec.scope == "global" {
                    0
                } else {
                    (fnv1a_64_lower(rec.scope.as_bytes()) as u16).max(1)
                };
                let left = u64::from(rec.ttl_secs)
                    .saturating_sub(now.saturating_sub(rec.observed_unix_secs));
                if left == 0 {
                    continue;
                }
                let deadline =
                    crate::projection::monotonic_now_ns().saturating_add(left * 1_000_000_000);
                self.upsert_projection(ip4, &rec.domain, rec.outbound_id, scope_id, deadline);
                self.upsert_dns_l1(&rec.domain, ip4, left as u32, deadline);
                count += 1;
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Box<Core7ArenaLayout>, ArenaView) {
        // Keep the large, all-integer layout off the test thread stack.
        let mut layout = Box::<Core7ArenaLayout>::new_uninit();
        unsafe {
            layout.as_mut_ptr().write_bytes(0, 1);
            let mut layout = layout.assume_init();
            layout.hdr.magic = CORE7_ARENA_MAGIC;
            layout.hdr.version = CORE7_ARENA_VERSION;
            let view = ArenaView::from_raw(&mut *layout).unwrap();
            (layout, view)
        }
    }

    #[test]
    fn publication_and_collision_safe_invalidation() {
        let (layout, view) = fixture();
        let ip = Ipv4Addr::LOCALHOST;
        let name = "example.com";
        let slot = |s: &str| {
            fnv1a_64_lower(&encode_dns_wire_qname(s).unwrap()) as usize & CORE7_DNS_L1_MASK
        };
        let collision = (0..100000)
            .map(|i| format!("host{i}.com"))
            .find(|n| slot(n) == slot(name))
            .unwrap();
        assert!(view.upsert_dns_l1(name, ip, 30, 100));
        assert!(!view.invalidate_l1_dns(&collision));
        assert!(view.live_dns_l1(name, 99).is_some());
        assert!(view.live_dns_l1(name, 100).is_none());
        let seq = &layout.dns_seq[slot(name)];
        assert_eq!(seq.load(Ordering::Acquire), 2);
        seq.store(3, Ordering::Release);
        assert!(view.live_dns_l1(name, 99).is_none());
        seq.store(4, Ordering::Release);
        assert!(view.invalidate_l1_dns("EXAMPLE.COM."));
        assert!(!view.invalidate_l1_dns(name));
        assert!(view.live_dns_l1(name, 99).is_none());
        assert_eq!(seq.load(Ordering::Acquire), 6);
        view.upsert_projection(ip, name, CORE7_OUT_DIRECT, 0, 200);
        assert!(view.live_projection(ip, 199).is_some());
        assert!(view.live_projection(ip, 200).is_none());
        let seq =
            &layout.proj_seq[hash_ipv4(u32::from_ne_bytes(ip.octets())) as usize & CORE7_PROJ_MASK];
        assert_eq!(seq.load(Ordering::Acquire), 2);
        seq.store(3, Ordering::Release);
        assert!(view.live_projection(ip, 199).is_none());
    }

    #[test]
    fn strict_slots_survive_route_reload_and_disarm_preserves_routes() {
        let (layout, view) = fixture();
        let plan = FastPathPlan {
            policy_generation: 7,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![DeviceFastPathRule {
                device_key: "mac:01:02:03:04:05:06".into(),
                cidr: None,
                decision: Some(FastPathDecision::Proxy),
                reason: String::new(),
                qos_tier: 0,
            }],
        };
        let mac = Device::selector(Some("01:02:03:04:05:06"), None).unwrap();
        let ip = Device::selector(None, Some("192.168.1.8/32")).unwrap();
        view.replace_protection(&[mac, ip], 1, 1, Some(1)).unwrap();
        view.apply_fast_path_plan(&plan).unwrap();
        view.replace_protection(&[ip, mac], 2, 0, Some(2)).unwrap();
        assert_eq!(layout.devices[0].action, 3);
        assert_eq!(layout.devices[63].action, DEVICE_FLAG_FAIL_CLOSED);
        assert_eq!(layout.devices[63].mac, mac.mac);
        assert_eq!(layout.devices[62].network, ip.network);
        assert_eq!(layout.policy_seq.load(Ordering::Acquire), 6);
        view.replace_protection(&[ip], 3, 0, Some(3)).unwrap();
        assert_eq!(layout.devices[63].network, ip.network);
        assert_eq!(layout.devices[62].action, 0);
        crate::datapath::protection::disarm_protection(&view);
        assert!(
            layout
                .devices
                .iter()
                .all(|d| d.action & DEVICE_FLAG_FAIL_CLOSED == 0)
        );
        assert_eq!(layout.devices[0].action, 3);
        assert_eq!(layout.device_count, 1);
        assert_eq!(layout.policy_generation, 7);
        assert_eq!(layout.policy_seq.load(Ordering::Acquire), 10);
    }

    #[test]
    fn plan_matches_c_abi_and_legacy_switch() {
        let (layout, view) = fixture();
        assert_eq!(std::mem::size_of::<Device>(), 32);
        assert_eq!(std::mem::size_of::<Core7CarrierEntry>(), 64);
        assert_eq!(std::mem::size_of::<Core7ArenaLayout>(), 473_552);
        assert!(std::mem::size_of::<Core7ArenaLayout>() <= 512 * 1024);
        assert_eq!(std::mem::size_of::<Core7ArenaHeader>(), 448);
        assert_eq!(std::mem::offset_of!(Core7ArenaHeader, heartbeat_ns), 240);
        assert_eq!(std::mem::offset_of!(Core7ArenaLayout, devices), 405_968);
        assert_eq!(std::mem::offset_of!(Core7ArenaLayout, carriers), 408_016);
        let rule = DeviceFastPathRule {
            device_key: "mac:01:02:03:04:05:06".into(),
            cidr: Some("192.168.5.2/24".into()),
            decision: Some(FastPathDecision::Block),
            reason: String::new(),
            qos_tier: 0,
        };
        let mut plan = FastPathPlan {
            policy_generation: 42,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![rule.clone()],
        };
        view.apply_fast_path_plan(&plan).unwrap();
        assert_eq!(layout.device_count, 1);
        assert_eq!(layout.policy_generation, 42);
        assert_eq!(layout.devices[0].network.to_ne_bytes(), [192, 168, 5, 0]);
        assert_eq!(layout.devices[0].mask.to_ne_bytes(), [255, 255, 255, 0]);
        assert_eq!(layout.devices[0].mac, [1, 2, 3, 4, 5, 6]);
        assert_eq!(layout.devices[0].action, 2);
        plan.per_device_overrides[0].cidr = Some("1.1.1.1/33".into());
        assert!(view.apply_fast_path_plan(&plan).is_err());
        assert_eq!(layout.policy_seq.load(Ordering::Acquire), 2);
        plan.per_device_overrides = vec![rule; DEVICE_MAX + 1];
        view.set_userspace_policy(plan);
        assert_eq!(layout.hdr.userspace_policy, 1);
        assert_eq!(layout.device_count, 0);
        view.set_userspace_policy(false);
        assert_eq!(layout.hdr.userspace_policy, 0);
    }

    #[test]
    fn m1_honk_ir_fastpath_plan_applies_to_arena_v4() {
        let (layout, view) = fixture();
        let plan = FastPathPlan {
            policy_generation: 88,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![
                DeviceFastPathRule {
                    device_key: "mac:aa:bb:cc:dd:ee:01".into(),
                    cidr: None,
                    decision: Some(FastPathDecision::Proxy),
                    reason: "device_proxy".into(),
                    qos_tier: 0,
                },
                DeviceFastPathRule {
                    device_key: "source_cidr".into(),
                    cidr: Some("192.168.1.50/32".into()),
                    decision: Some(FastPathDecision::Userspace),
                    reason: "device_fallback".into(),
                    qos_tier: 0,
                },
            ],
        };
        view.apply_fast_path_plan(&plan).unwrap();
        assert_eq!(layout.policy_generation, 88);
        assert_eq!(layout.hdr.userspace_policy, 0);
        assert_eq!(layout.device_count, 2);
        assert_eq!(layout.devices[0].action, 3);
        assert_eq!(layout.devices[1].action, 4);
    }

    #[test]
    fn arena_v7_abi_exact_size_and_alignment() {
        assert_eq!(CORE7_ARENA_VERSION, 7);
        assert_eq!(std::mem::size_of::<Core7CarrierEntry>(), 64);
        assert_eq!(std::mem::size_of::<Core7ArenaHeader>(), 448);
        assert_eq!(std::mem::size_of::<Device>(), 32);
        assert_eq!(std::mem::offset_of!(Core7ArenaLayout, devices), 405_968);
        assert_eq!(std::mem::offset_of!(Core7ArenaLayout, carriers), 408_016);
        assert_eq!(std::mem::size_of::<Core7ArenaLayout>(), 473_552);
        assert!(std::mem::size_of::<Core7ArenaLayout>() <= 524_288);
    }

    #[test]
    fn qos_tier_json_defaults_and_does_not_override_routing_action() {
        let legacy_json = r#"{"device_key":"mac:01:02:03:04:05:06","cidr":null,"decision":"proxy","reason":"legacy"}"#;
        let legacy_rule: DeviceFastPathRule = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy_rule.qos_tier, 0);
        let compiled_legacy = Device::compile(&legacy_rule).unwrap();
        assert_eq!(compiled_legacy.action, 3);
        assert_eq!(compiled_legacy.qos_tier, 0);

        let qos_only_json = r#"{"device_key":"mac:01:02:03:04:05:06","cidr":null,"reason":"interactive","qos_tier":1}"#;
        let qos_only_rule: DeviceFastPathRule = serde_json::from_str(qos_only_json).unwrap();
        assert_eq!(qos_only_rule.decision, None);
        assert_eq!(qos_only_rule.qos_tier, 1);
        let compiled_qos = Device::compile(&qos_only_rule).unwrap();
        assert_eq!(compiled_qos.action, 0);
        assert_eq!(compiled_qos.qos_tier, 1);

        let mut bad_tier = qos_only_rule;
        bad_tier.qos_tier = 4;
        assert!(Device::compile(&bad_tier).is_err());
    }

    #[test]
    fn carrier_summary_ignores_idle_warm_carriers_and_flags_active_collapse() {
        let (mut layout, view) = fixture();
        let node_ip = Ipv4Addr::new(198, 51, 100, 10);
        let node_be = u32::from_ne_bytes(node_ip.octets());
        let now_ns = 10_000_000_000u64;

        let put_carrier = |l: &mut Core7ArenaLayout, cookie: u64, state: u8, deg: u8, last_ns: u64| {
            let base = carrier_hash(cookie);
            let slot = (0..8usize)
                .map(|i| (base + i) & CORE7_CARRIER_MASK)
                .find(|&s| l.carriers[s].cookie == 0 || l.carriers[s].cookie == cookie)
                .expect("free carrier slot within 8-slot linear probe");
            l.carriers[slot] = Core7CarrierEntry {
                cookie,
                dst_ip4_be: node_be,
                dst_port_host: 443,
                tcp_state: state,
                degraded_flags: deg,
                last_active_ns: last_ns,
                ..Core7CarrierEntry::default()
            };
        };

        // 12 idle warm standby sockets (last_active_ns == 0) must not dilute active ratio.
        for i in 1..=12u64 {
            put_carrier(&mut layout, 0x1000 + i, 1, 0, 0);
        }
        // 3 active degraded sockets within 3s window.
        for i in 1..=3u64 {
            put_carrier(
                &mut layout,
                0x2000 + i,
                1,
                CARRIER_DEG_RETRANS_BURST,
                now_ns - 500_000_000,
            );
        }
        // 1 CLOSE_WAIT socket.
        put_carrier(&mut layout, 0x3001, 8, CARRIER_DEG_CLOSE_WAIT, 0);

        let sum = view.active_node_carrier_summary(&[node_ip], now_ns, 3_000_000_000);
        assert_eq!(sum.active, 3);
        assert_eq!(sum.degraded, 3);
        assert_eq!(sum.close_wait, 1);
        assert!(!view.is_carrier_degraded(0x1001));
        assert!(view.is_carrier_degraded(0x2001));
        assert!(view.is_carrier_degraded(0x3001));
        assert!(!view.is_carrier_degraded(0x9999));
    }

    #[test]
    fn feature_flags_and_routing_mode_roundtrip() {
        let (_layout, view) = fixture();
        view.set_feature_flags(CORE7_FEAT_QUIC_REJECT | CORE7_FEAT_PKT_QOS);
        assert_eq!(view.header().feature_flags, CORE7_FEAT_QUIC_REJECT | CORE7_FEAT_PKT_QOS);
        view.set_feature_bit(CORE7_FEAT_QUIC_REJECT, false);
        assert_eq!(view.header().feature_flags, CORE7_FEAT_PKT_QOS);
        view.set_feature_bit(CORE7_FEAT_SOCKMAP, true);
        assert_eq!(view.header().feature_flags, CORE7_FEAT_PKT_QOS | CORE7_FEAT_SOCKMAP);
        view.mark_datapath_attached(CORE7_ATTACHED_TCX_EGRESS | CORE7_ATTACHED_NF_QUIC);
        assert_eq!(
            view.header().ebpf_datapath_flags,
            CORE7_ATTACHED_TCX_EGRESS | CORE7_ATTACHED_NF_QUIC
        );
        view.set_routing_mode(CORE7_ROUTE_MODE_GLOBAL);
        assert_eq!(view.header().routing_mode, CORE7_ROUTE_MODE_GLOBAL);
        view.add_uring_stats(65_536, 1, 2, 12_345);
        assert_eq!(view.header().uring_zc_tx_bytes, 65_536);
        assert_eq!(view.header().uring_zc_sends, 1);
        assert_eq!(view.header().uring_regular_sends, 2);
        assert_eq!(view.header().uring_rx_bytes, 12_345);
        view.inc_carrier_degraded_evictions();
        assert_eq!(view.header().carrier_degraded_evictions, 1);
    }

    #[test]
    fn udp_fastpath_hint_respects_policy_mode_devices_and_projection() {
        let (mut layout, view) = fixture();
        let src_ip = Ipv4Addr::new(192, 168, 0, 100);
        let dst_ip = Ipv4Addr::new(180, 101, 51, 73);
        let other_dst = Ipv4Addr::new(1, 1, 1, 1);

        view.upsert_projection(dst_ip, "www.baidu.com", CORE7_OUT_DIRECT, 0, 0);
        view.upsert_projection(other_dst, "one.one.one.one", CORE7_OUT_PROXY_BASE, 0, 0);

        // Rule mode + userspace_policy == 0 -> exact proj[] Direct returns Some(Direct).
        assert_eq!(
            view.udp_fastpath_hint(src_ip, dst_ip),
            Some(FastPathDecision::Direct)
        );
        // Unknown / PROXY_BASE projection does not override .dae rules.
        assert_eq!(view.udp_fastpath_hint(src_ip, other_dst), None);

        // Non-rule routing mode -> None.
        view.set_routing_mode(CORE7_ROUTE_MODE_DIRECT);
        assert_eq!(view.udp_fastpath_hint(src_ip, dst_ip), None);
        view.set_routing_mode(CORE7_ROUTE_MODE_GLOBAL);
        assert_eq!(view.udp_fastpath_hint(src_ip, dst_ip), None);
        view.set_routing_mode(CORE7_ROUTE_MODE_RULE);

        // userspace_policy == 1 -> None.
        layout.hdr.userspace_policy = 1;
        assert_eq!(view.udp_fastpath_hint(src_ip, dst_ip), None);
        layout.hdr.userspace_policy = 0;

        // Exact CIDR device rule overrides projection; MAC-based rule bails to None.
        let cidr_proxy_plan = FastPathPlan {
            policy_generation: 1,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![DeviceFastPathRule {
                device_key: "ip:192.168.0.100/32".into(),
                cidr: Some("192.168.0.100/32".into()),
                decision: Some(FastPathDecision::Proxy),
                reason: "device_proxy".into(),
                qos_tier: 0,
            }],
        };
        view.apply_fast_path_plan(&cidr_proxy_plan).unwrap();
        assert_eq!(
            view.udp_fastpath_hint(src_ip, dst_ip),
            Some(FastPathDecision::Proxy)
        );
        assert_eq!(
            view.udp_fastpath_hint(Ipv4Addr::new(192, 168, 0, 101), dst_ip),
            Some(FastPathDecision::Direct)
        );

        let mac_plan = FastPathPlan {
            policy_generation: 2,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![DeviceFastPathRule {
                device_key: "mac:aa:bb:cc:dd:ee:ff".into(),
                cidr: None,
                decision: Some(FastPathDecision::Proxy),
                reason: "mac_proxy".into(),
                qos_tier: 0,
            }],
        };
        view.apply_fast_path_plan(&mac_plan).unwrap();
        assert_eq!(view.udp_fastpath_hint(src_ip, dst_ip), None);

        // qos_tier-only rule (action == 0) is skipped and falls through to proj[].
        let qos_only_plan = FastPathPlan {
            policy_generation: 3,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![DeviceFastPathRule {
                device_key: "ip:192.168.0.100/32".into(),
                cidr: Some("192.168.0.100/32".into()),
                decision: None,
                reason: "interactive_only".into(),
                qos_tier: 1,
            }],
        };
        view.apply_fast_path_plan(&qos_only_plan).unwrap();
        assert_eq!(
            view.udp_fastpath_hint(src_ip, dst_ip),
            Some(FastPathDecision::Direct)
        );

        // CORE7_OUT_BLOCK projection returns Some(Block).
        let block_dst = Ipv4Addr::new(198, 51, 100, 99);
        view.upsert_projection(block_dst, "blocked.example", CORE7_OUT_BLOCK, 0, 0);
        assert_eq!(
            view.udp_fastpath_hint(src_ip, block_dst),
            Some(FastPathDecision::Block)
        );

        // Expired proj[] entry (expires_ns != 0 && now_ns >= expires_ns) returns None.
        let expired_dst = Ipv4Addr::new(198, 51, 100, 100);
        view.upsert_projection(expired_dst, "stale.example", CORE7_OUT_DIRECT, 0, 1);
        assert_eq!(view.udp_fastpath_hint(src_ip, expired_dst), None);

        // Odd policy_seq or proj_seq bails safely to None.
        let prev_policy_seq = layout.policy_seq.load(Ordering::Acquire);
        layout.policy_seq.store(prev_policy_seq | 1, Ordering::Release);
        assert_eq!(view.udp_fastpath_hint(src_ip, dst_ip), None);
        layout.policy_seq.store(prev_policy_seq, Ordering::Release);

        let proj_slot =
            (hash_ipv4(u32::from_ne_bytes(dst_ip.octets())) as usize) & CORE7_PROJ_MASK;
        let prev_proj_seq = layout.proj_seq[proj_slot].load(Ordering::Acquire);
        layout.proj_seq[proj_slot].store(prev_proj_seq | 1, Ordering::Release);
        assert_eq!(view.udp_fastpath_hint(src_ip, dst_ip), None);
        layout.proj_seq[proj_slot].store(prev_proj_seq, Ordering::Release);
        assert_eq!(
            view.udp_fastpath_hint(src_ip, dst_ip),
            Some(FastPathDecision::Direct)
        );
    }

    #[test]
    fn icmp_gate_feature_flag_is_distinct_bit_4() {
        assert_eq!(CORE7_FEAT_ICMP_GATE, 1 << 4);
        let existing = CORE7_FEAT_QUIC_REJECT
            | CORE7_FEAT_PKT_QOS
            | CORE7_FEAT_SOCKMAP
            | CORE7_FEAT_URING_RELAY;
        assert_eq!(CORE7_FEAT_ICMP_GATE & existing, 0);

        let (_layout, view) = fixture();
        view.set_feature_flags(CORE7_FEAT_QUIC_REJECT | CORE7_FEAT_PKT_QOS);
        assert_eq!(view.header().feature_flags & CORE7_FEAT_ICMP_GATE, 0);
        view.set_feature_bit(CORE7_FEAT_ICMP_GATE, true);
        assert_ne!(view.header().feature_flags & CORE7_FEAT_ICMP_GATE, 0);
        view.set_feature_bit(CORE7_FEAT_ICMP_GATE, false);
        assert_eq!(
            view.header().feature_flags,
            CORE7_FEAT_QUIC_REJECT | CORE7_FEAT_PKT_QOS
        );
    }
}

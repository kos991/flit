//! Safe Rust zero-copy view over mmap()'d Linux 7.x BPF_MAP_TYPE_ARENA (`core7_arena`).
//!
//! All reads/writes operate directly on shared virtual memory pages visible to
//! eBPF programs in nanoseconds — zero `bpf_map_update_elem` syscalls!

use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::atomic::{Ordering, fence};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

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
        Ok(Self { ptr })
    }

    pub fn raw_ptr(&self) -> *mut Core7ArenaLayout {
        self.ptr
    }

    pub fn header(&self) -> Core7ArenaHeader {
        fence(Ordering::Acquire);
        unsafe { std::ptr::read_volatile(&(*self.ptr).hdr) }
    }

    pub fn set_datapath_ready(&self, ready: bool) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.datapath_ready, u32::from(ready));
        }
        fence(Ordering::Release);
    }

    pub fn set_userspace_policy(&self, enabled: bool) {
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).hdr.userspace_policy, u32::from(enabled));
        }
        fence(Ordering::Release);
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
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).proj[slot], entry);
        }
        fence(Ordering::Release);
    }

    pub fn live_projection(&self, ip: Ipv4Addr, now_ns: u64) -> Option<Core7ProjEntry> {
        let ip4_be = u32::from_ne_bytes(ip.octets());
        let slot = (hash_ipv4(ip4_be) as usize) & CORE7_PROJ_MASK;
        let entry = unsafe { std::ptr::read_volatile(&(*self.ptr).proj[slot]) };
        (entry.flags & 1 != 0 && entry.ip4_be == ip4_be
            && (entry.expires_ns == 0 || now_ns < entry.expires_ns)).then_some(entry)
    }

    pub fn live_dns_l1(&self, domain: &str, now_ns: u64) -> Option<Core7DnsL1Entry> {
        let wire = encode_dns_wire_qname(domain)?;
        let hash = fnv1a_64_lower(&wire);
        let slot = (hash as usize) & CORE7_DNS_L1_MASK;
        let entry = unsafe { std::ptr::read_volatile(&(*self.ptr).dns_l1[slot]) };
        (entry.valid != 0 && entry.qname_hash == hash
            && entry.qname_wire_len as usize == wire.len()
            && entry.qname_wire[..wire.len()] == wire[..]
            && (entry.expires_ns == 0 || now_ns < entry.expires_ns)).then_some(entry)
    }

    /// Zero-copy write of an L1 in-kernel UDP:53 DNS A-record directly into bpf_arena.
    pub fn upsert_dns_l1(&self, domain: &str, ip4: Ipv4Addr, ttl_secs: u32, expires_ns: u64) -> bool {
        let Some(wire) = encode_dns_wire_qname(domain) else {
            return false;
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
        unsafe {
            std::ptr::write_volatile(&mut (*self.ptr).dns_l1[slot], entry);
        }
        fence(Ordering::Release);
        true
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
                self.upsert_projection(ip4, &rec.domain, rec.outbound_id, scope_id, 0);
                self.upsert_dns_l1(&rec.domain, ip4, rec.ttl_secs.max(60), 0);
                count += 1;
            }
        }
        Ok(count)
    }
}

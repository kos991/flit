//! Safe Rust RAII wrapper around csrc/core7_native.c (libbpf 1.5 + liburing 2.9).

use std::ffi::c_void;
#[cfg(target_os = "linux")]
use std::sync::Mutex;

use anyhow::{Result, bail};

use crate::arena::{ArenaView, Core7ArenaLayout};

#[cfg(target_os = "linux")]
static EMBEDDED_BPF_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core7.bpf.o"));

#[cfg(target_os = "linux")]
static EMBEDDED_QDISC_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core7_qdisc.bpf.o"));

#[cfg(not(target_os = "linux"))]
static EMBEDDED_BPF_OBJ: &[u8] = &[];

#[cfg(not(target_os = "linux"))]
static EMBEDDED_QDISC_OBJ: &[u8] = &[];

#[repr(C)]
struct Core7BpfHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct Core7QdiscHandle {
    _private: [u8; 0],
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn core7_bpf_load(obj_buf: *const c_void, obj_len: usize, verbose: i32) -> *mut Core7BpfHandle;
    fn core7_bpf_load_ex(
        obj_buf: *const c_void,
        obj_len: usize,
        verbose: i32,
        gateway_only: i32,
    ) -> *mut Core7BpfHandle;
    fn core7_bpf_arena_ptr(h: *mut Core7BpfHandle) -> *mut Core7ArenaLayout;
    fn core7_bpf_has_exit_guard(h: *mut Core7BpfHandle) -> i32;
    fn core7_bpf_test_ingress(
        h: *mut Core7BpfHandle,
        in_pkt: *const u8,
        in_len: u32,
        out_pkt: *mut u8,
        out_len_inout: *mut u32,
        repeat: u32,
        retval_out: *mut u32,
        duration_ns_out: *mut u32,
    ) -> i32;
    fn core7_bpf_attach_netkit(h: *mut Core7BpfHandle, ifindex: i32) -> i32;
    fn core7_bpf_detach_netkit(h: *mut Core7BpfHandle);
    fn core7_bpf_attach_netkit_peer(h: *mut Core7BpfHandle, ifindex: i32) -> i32;
    fn core7_bpf_detach_netkit_peer(h: *mut Core7BpfHandle);
    fn core7_bpf_attach_sockmap(h: *mut Core7BpfHandle) -> i32;
    fn core7_bpf_splice_pair(h: *mut Core7BpfHandle, fd_a: i32, fd_b: i32) -> i32;
    fn core7_bpf_unsplice_pair(h: *mut Core7BpfHandle, fd_a: i32, fd_b: i32);
    fn core7_bpf_destroy_tcp_sockets(
        h: *mut Core7BpfHandle,
        dport_host: u32,
        ip4_be: u32,
        sport_host: u32,
    ) -> i32;
    fn core7_bpf_init_crypto(
        h: *mut Core7BpfHandle,
        key32: *const u8,
        iv16: *const u8,
    ) -> i32;
    fn core7_bpf_test_crypto(
        h: *mut Core7BpfHandle,
        is_decrypt: i32,
        in_pkt: *const u8,
        in_len: u32,
        out_pkt: *mut u8,
        out_len_inout: *mut u32,
        repeat: u32,
        retval_out: *mut u32,
        duration_ns_out: *mut u32,
    ) -> i32;
    fn core7_bpf_register_listener(h: *mut Core7BpfHandle, slot: u32, sock_fd: i32) -> i32;
    fn core7_bpf_attach_sk_lookup(h: *mut Core7BpfHandle, netns_fd: i32) -> i32;
    fn core7_bpf_detach_sk_lookup(h: *mut Core7BpfHandle);
    fn core7_bpf_attach_cgroup(h: *mut Core7BpfHandle, cgroup_fd: i32) -> i32;
    fn core7_bpf_add_cn_cidr(h: *mut Core7BpfHandle, ip4_be: u32, prefixlen: u32) -> i32;
    fn core7_bpf_add_bypass_ip4(h: *mut Core7BpfHandle, ip4_be: u32) -> i32;
    fn core7_bpf_pop_orig_dst(
        h: *mut Core7BpfHandle,
        sport_host: u32,
        ip4_be_out: *mut u32,
        port_host_out: *mut u16,
    ) -> i32;
    fn core7_bpf_close(h: *mut Core7BpfHandle);
    fn core7_uring_tcp_bench(
        total_mb: u32,
        chunk_kb: u32,
        elapsed_us_out: *mut u64,
        flags_used_out: *mut u32,
    ) -> i32;
    fn core7_bench_proxy_relay(
        h: *mut Core7BpfHandle,
        mode: i32,
        total_mb: u32,
        chunk_kb: u32,
        elapsed_us_out: *mut u64,
        proxy_cpu_us_out: *mut u64,
    ) -> i32;
    fn core7_qdisc_load(
        obj_buf: *const c_void,
        obj_len: usize,
        verbose: i32,
    ) -> *mut Core7QdiscHandle;
    fn core7_qdisc_stats(
        qh: *mut Core7QdiscHandle,
        hi_enq: *mut u64,
        lo_enq: *mut u64,
        hi_drop: *mut u64,
        lo_drop: *mut u64,
    ) -> i32;
    fn core7_qdisc_close(qh: *mut Core7QdiscHandle);
}

pub struct Core7Bpf {
    #[cfg(target_os = "linux")]
    raw: *mut Core7BpfHandle,
    pub arena: ArenaView,
    #[cfg(target_os = "linux")]
    destroy_mu: Mutex<()>,
    #[cfg(target_os = "linux")]
    sockmap_mu: Mutex<()>,
}

unsafe impl Send for Core7Bpf {}
unsafe impl Sync for Core7Bpf {}

#[derive(Debug, Clone)]
pub struct IngressRunOutcome {
    pub retval: u32,
    pub duration_ns: u32,
    pub out_pkt: Vec<u8>,
}

impl Core7Bpf {
    #[cfg(target_os = "linux")]
    pub fn load(verbose: bool) -> Result<Self> {
        Self::load_with_mode(verbose, false)
    }

    #[cfg(target_os = "linux")]
    pub fn load_gateway(verbose: bool) -> Result<Self> {
        Self::load_with_mode(verbose, true)
    }

    #[cfg(target_os = "linux")]
    fn load_with_mode(verbose: bool, gateway_only: bool) -> Result<Self> {
        let raw = unsafe {
            core7_bpf_load_ex(
                EMBEDDED_BPF_OBJ.as_ptr() as *const c_void,
                EMBEDDED_BPF_OBJ.len(),
                i32::from(verbose),
                i32::from(gateway_only),
            )
        };
        if raw.is_null() {
            bail!("failed to load core7.bpf.o into Linux 7.x kernel");
        }
        let arena_ptr = unsafe { core7_bpf_arena_ptr(raw) };
        let arena = match unsafe { ArenaView::from_raw(arena_ptr) } {
            Ok(a) => a,
            Err(e) => {
                unsafe { core7_bpf_close(raw) };
                return Err(e);
            }
        };
        Ok(Self {
            raw,
            arena,
            destroy_mu: Mutex::new(()),
            sockmap_mu: Mutex::new(()),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn load(_verbose: bool) -> Result<Self> {
        bail!("core7 eBPF requires Linux 7.x")
    }

    #[cfg(target_os = "linux")]
    pub fn has_exit_guard(&self) -> bool {
        unsafe { core7_bpf_has_exit_guard(self.raw) != 0 }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn has_exit_guard(&self) -> bool {
        false
    }

    #[cfg(target_os = "linux")]
    pub fn test_ingress(&self, in_pkt: &[u8], repeat: u32) -> Result<IngressRunOutcome> {
        let mut out_pkt = vec![0u8; in_pkt.len() + 128];
        let mut out_len = out_pkt.len() as u32;
        let mut retval = 0u32;
        let mut duration_ns = 0u32;
        let err = unsafe {
            core7_bpf_test_ingress(
                self.raw,
                in_pkt.as_ptr(),
                in_pkt.len() as u32,
                out_pkt.as_mut_ptr(),
                &mut out_len,
                repeat,
                &mut retval,
                &mut duration_ns,
            )
        };
        if err != 0 {
            bail!("bpf_prog_test_run(core7_ingress_classify) failed: {err}");
        }
        out_pkt.truncate(out_len as usize);
        Ok(IngressRunOutcome {
            retval,
            duration_ns,
            out_pkt,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn init_crypto(&self, key: &[u8; 32], iv: &[u8; 16]) -> Result<()> {
        let err = unsafe { core7_bpf_init_crypto(self.raw, key.as_ptr(), iv.as_ptr()) };
        if err != 0 {
            bail!("core7_bpf_init_crypto(ctr(aes)) failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn test_crypto(
        &self,
        is_decrypt: bool,
        in_pkt: &[u8],
        repeat: u32,
    ) -> Result<IngressRunOutcome> {
        let mut out_pkt = vec![0u8; in_pkt.len() + 64];
        let mut out_len = out_pkt.len() as u32;
        let mut retval = 0u32;
        let mut duration_ns = 0u32;
        let err = unsafe {
            core7_bpf_test_crypto(
                self.raw,
                i32::from(is_decrypt),
                in_pkt.as_ptr(),
                in_pkt.len() as u32,
                out_pkt.as_mut_ptr(),
                &mut out_len,
                repeat,
                &mut retval,
                &mut duration_ns,
            )
        };
        if err != 0 {
            bail!("core7_bpf_test_crypto(decrypt={is_decrypt}) failed: {err}");
        }
        out_pkt.truncate(out_len as usize);
        Ok(IngressRunOutcome {
            retval,
            duration_ns,
            out_pkt,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn register_listener(&self, slot: u32, sock_fd: i32) -> Result<()> {
        let err = unsafe { core7_bpf_register_listener(self.raw, slot, sock_fd) };
        if err != 0 {
            bail!("core7_bpf_register_listener(slot={slot}) failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn attach_sk_lookup(&self, netns_fd: i32) -> Result<()> {
        let err = unsafe { core7_bpf_attach_sk_lookup(self.raw, netns_fd) };
        if err != 0 {
            bail!("core7_bpf_attach_sk_lookup failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn detach_sk_lookup(&self) {
        unsafe { core7_bpf_detach_sk_lookup(self.raw) };
    }

    #[cfg(target_os = "linux")]
    pub fn attach_cgroup(&self, cgroup_fd: i32) -> Result<()> {
        let err = unsafe { core7_bpf_attach_cgroup(self.raw, cgroup_fd) };
        if err != 0 {
            bail!("core7_bpf_attach_cgroup failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn add_cn_cidr(&self, ip: std::net::Ipv4Addr, prefixlen: u32) -> Result<()> {
        let ip4_be = u32::from_ne_bytes(ip.octets());
        let err = unsafe { core7_bpf_add_cn_cidr(self.raw, ip4_be, prefixlen) };
        if err != 0 {
            bail!("core7_bpf_add_cn_cidr failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn add_bypass_ip4(&self, ip: std::net::Ipv4Addr) -> Result<()> {
        let ip4_be = u32::from_ne_bytes(ip.octets());
        let err = unsafe { core7_bpf_add_bypass_ip4(self.raw, ip4_be) };
        if err != 0 {
            bail!("core7_bpf_add_bypass_ip4 failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn pop_orig_dst(&self, sport_host: u16) -> Option<(std::net::Ipv4Addr, u16)> {
        let mut ip4_be = 0u32;
        let mut port_host = 0u16;
        let err = unsafe {
            core7_bpf_pop_orig_dst(self.raw, sport_host as u32, &mut ip4_be, &mut port_host)
        };
        if err != 0 {
            return None;
        }
        Some((std::net::Ipv4Addr::from(ip4_be.to_ne_bytes()), port_host))
    }

    #[cfg(target_os = "linux")]
    pub fn attach_netkit(&self, ifindex: i32) -> Result<()> {
        let err = unsafe { core7_bpf_attach_netkit(self.raw, ifindex) };
        if err != 0 {
            bail!("bpf_program__attach_netkit(ifindex={ifindex}) failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn detach_netkit(&self) {
        unsafe { core7_bpf_detach_netkit(self.raw) };
    }

    #[cfg(target_os = "linux")]
    pub fn attach_netkit_peer(&self, ifindex: i32) -> Result<()> {
        let err = unsafe { core7_bpf_attach_netkit_peer(self.raw, ifindex) };
        if err != 0 {
            bail!("bpf_program__attach_netkit(peer, ifindex={ifindex}) failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn detach_netkit_peer(&self) {
        unsafe { core7_bpf_detach_netkit_peer(self.raw) };
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn attach_sockmap(&self) -> Result<()> {
        let _guard = self.sockmap_mu.lock().unwrap();
        let err = unsafe { core7_bpf_attach_sockmap(self.raw) };
        if err != 0 {
            bail!("core7_bpf_attach_sockmap failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(dead_code)]
    pub fn attach_sockmap(&self) -> Result<()> {
        bail!("core7 eBPF requires Linux 7.x")
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn splice_pair(&self, fd_a: i32, fd_b: i32) -> Result<()> {
        let err = unsafe { core7_bpf_splice_pair(self.raw, fd_a, fd_b) };
        if err != 0 {
            bail!("core7_bpf_splice_pair failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(dead_code)]
    pub fn splice_pair(&self, _fd_a: i32, _fd_b: i32) -> Result<()> {
        bail!("core7 eBPF requires Linux 7.x")
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn unsplice_pair(&self, fd_a: i32, fd_b: i32) {
        unsafe { core7_bpf_unsplice_pair(self.raw, fd_a, fd_b) };
    }

    #[cfg(not(target_os = "linux"))]
    #[allow(dead_code)]
    pub fn unsplice_pair(&self, _fd_a: i32, _fd_b: i32) {}

    #[cfg(target_os = "linux")]
    pub fn bench_proxy_relay(
        &self,
        mode: i32,
        total_mb: u32,
        chunk_kb: u32,
    ) -> Result<RelayBenchResult> {
        let mut elapsed_us = 0u64;
        let mut proxy_cpu_us = 0u64;
        let err = unsafe {
            core7_bench_proxy_relay(
                self.raw,
                mode,
                total_mb,
                chunk_kb,
                &mut elapsed_us,
                &mut proxy_cpu_us,
            )
        };
        if err != 0 {
            bail!("core7_bench_proxy_relay(mode={mode}) failed: {err}");
        }
        let secs = (elapsed_us as f64 / 1_000_000.0).max(1e-6);
        let bits = (total_mb as f64) * 8.0 * 1024.0 * 1024.0;
        let throughput_gbps = (bits / secs) / 1_000_000_000.0;
        let cpu_pct = (proxy_cpu_us as f64 / elapsed_us.max(1) as f64) * 100.0;
        Ok(RelayBenchResult {
            total_mb,
            elapsed_us,
            proxy_cpu_us,
            throughput_gbps,
            cpu_pct,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn destroy_tcp_sockets(
        &self,
        dport_host: u16,
        ip4_be: u32,
        sport_host: u16,
    ) -> Result<()> {
        let _guard = self.destroy_mu.lock().unwrap();
        let err = unsafe {
            core7_bpf_destroy_tcp_sockets(self.raw, dport_host as u32, ip4_be, sport_host as u32)
        };
        if err != 0 {
            bail!("bpf_iter/tcp sock_destroy failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn destroy_tcp_sockets(
        &self,
        _dport_host: u16,
        _ip4_be: u32,
        _sport_host: u16,
    ) -> Result<()> {
        bail!("core7 eBPF requires Linux 7.x")
    }

    pub fn embedded_bpf_size() -> usize {
        EMBEDDED_BPF_OBJ.len()
    }
}

#[cfg(target_os = "linux")]
impl Drop for Core7Bpf {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { core7_bpf_close(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UringBenchResult {
    #[allow(dead_code)]
    pub total_mb: u32,
    pub elapsed_us: u64,
    pub throughput_mbps: f64,
    pub flags_used: u32,
}

#[cfg(target_os = "linux")]
pub fn run_uring_tcp_bench(total_mb: u32, chunk_kb: u32) -> Result<UringBenchResult> {
    let mut elapsed_us = 0u64;
    let mut flags_used = 0u32;
    let err = unsafe { core7_uring_tcp_bench(total_mb, chunk_kb, &mut elapsed_us, &mut flags_used) };
    if err != 0 {
        bail!("core7_uring_tcp_bench failed: {err}");
    }
    let secs = (elapsed_us as f64 / 1_000_000.0).max(1e-6);
    let bits = (total_mb as f64) * 8.0 * 1024.0 * 1024.0;
    let throughput_mbps = (bits / secs) / 1_000_000.0;
    Ok(UringBenchResult {
        total_mb,
        elapsed_us,
        throughput_mbps,
        flags_used,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct RelayBenchResult {
    #[allow(dead_code)]
    pub total_mb: u32,
    pub elapsed_us: u64,
    pub proxy_cpu_us: u64,
    pub throughput_gbps: f64,
    pub cpu_pct: f64,
}

pub struct Core7Qdisc {
    #[cfg(target_os = "linux")]
    raw: *mut Core7QdiscHandle,
}

unsafe impl Send for Core7Qdisc {}
unsafe impl Sync for Core7Qdisc {}

impl Core7Qdisc {
    #[cfg(target_os = "linux")]
    pub fn load(verbose: bool) -> Result<Self> {
        let raw = unsafe {
            core7_qdisc_load(
                EMBEDDED_QDISC_OBJ.as_ptr() as *const c_void,
                EMBEDDED_QDISC_OBJ.len(),
                i32::from(verbose),
            )
        };
        if raw.is_null() {
            bail!("failed to load & attach Linux 7.x bpf_qdisc (core7_prio)");
        }
        Ok(Self { raw })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn load(_verbose: bool) -> Result<Self> {
        bail!("bpf_qdisc requires Linux 7.x")
    }

    #[cfg(target_os = "linux")]
    pub fn stats(&self) -> Result<(u64, u64, u64, u64)> {
        let mut hi_enq = 0u64;
        let mut lo_enq = 0u64;
        let mut hi_drop = 0u64;
        let mut lo_drop = 0u64;
        let err = unsafe {
            core7_qdisc_stats(self.raw, &mut hi_enq, &mut lo_enq, &mut hi_drop, &mut lo_drop)
        };
        if err != 0 {
            bail!("core7_qdisc_stats failed: {err}");
        }
        Ok((hi_enq, lo_enq, hi_drop, lo_drop))
    }
}

#[cfg(target_os = "linux")]
impl Drop for Core7Qdisc {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { core7_qdisc_close(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

//! Safe Rust RAII wrapper around csrc/core7_native.c (libbpf 1.5 + liburing 2.9).

use std::ffi::c_void;
#[cfg(target_os = "linux")]
use std::sync::Mutex;

use anyhow::{Result, bail};

use crate::arena::{ArenaView, Core7ArenaLayout};

#[cfg(target_os = "linux")]
static EMBEDDED_BPF_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core7.bpf.o"));

#[cfg(all(target_os = "linux", feature = "bpf-qdisc"))]
static EMBEDDED_QDISC_OBJ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/core7_qdisc.bpf.o"));

#[cfg(not(target_os = "linux"))]
static EMBEDDED_BPF_OBJ: &[u8] = &[];

#[repr(C)]
struct Core7BpfHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct Core7QdiscHandle {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Core7TcpTxState {
    pub bytes_enqueued_lower: u64,
    pub bytes_enqueued_upper: u64,
    pub tcp_state: u32,
    pub so_error: i32,
}

#[cfg(target_os = "linux")]
pub fn tcp_tx_state(fd: i32) -> Option<Core7TcpTxState> {
    let mut state = Core7TcpTxState::default();
    let err = unsafe { core7_tcp_tx_state(fd, &mut state) };
    (err == 0).then_some(state)
}

#[cfg(not(target_os = "linux"))]
pub fn tcp_tx_state(_fd: i32) -> Option<Core7TcpTxState> {
    None
}

#[repr(C)]
#[derive(Default)]
struct LanMetadata {
    mac: [u8; 6],
    dscp: u8,
    _pad: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LanTrafficRow {
    ip4_be: u32,
    _pad: u32,
    tx_bytes: u64,
    rx_bytes: u64,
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
    fn core7_bpf_attach_netkit_peer_pinned(
        h: *mut Core7BpfHandle,
        ifindex: i32,
        pin_path: *const std::ffi::c_char,
    ) -> i32;
    fn core7_bpf_unpin_netkit_peer(h: *mut Core7BpfHandle);
    fn core7_bpf_is_netkit_peer_pinned(h: *mut Core7BpfHandle) -> i32;
    fn core7_bpf_detach_netkit_peer(h: *mut Core7BpfHandle);
    fn core7_bpf_attach_egress_qos(h: *mut Core7BpfHandle, ifindex: i32) -> i32;
    fn core7_bpf_attach_lan_egress(h: *mut Core7BpfHandle, ifindex: i32) -> i32;
    fn core7_bpf_test_lan_egress(
        h: *mut Core7BpfHandle,
        in_pkt: *const u8,
        in_len: u32,
        retval_out: *mut u32,
    ) -> i32;
    fn core7_bpf_dump_lan_traffic(
        h: *mut Core7BpfHandle,
        out: *mut LanTrafficRow,
        max_out: u32,
    ) -> i32;
    fn core7_bpf_attach_nf_quic_guard(h: *mut Core7BpfHandle) -> i32;
    fn core7_bpf_test_netkit_peer(
        h: *mut Core7BpfHandle,
        ifindex: u32,
        in_pkt: *const u8,
        in_len: u32,
        out_pkt: *mut u8,
        out_len_inout: *mut u32,
        retval_out: *mut u32,
        duration_ns_out: *mut u32,
    ) -> i32;
    fn core7_bpf_test_egress_qos(
        h: *mut Core7BpfHandle,
        in_pkt: *const u8,
        in_len: u32,
        priority_out: *mut u32,
        retval_out: *mut u32,
    ) -> i32;
    fn core7_bpf_attach_sockmap(h: *mut Core7BpfHandle) -> i32;
    fn core7_bpf_take_lan_sni(
        h: *mut Core7BpfHandle,
        src_ip: u32,
        dst_ip: u32,
        src_port: u16,
        dst_port: u16,
        now_ns: u64,
        peek: *const u8,
        peek_len: usize,
        name: *mut u8,
    ) -> i32;
    fn core7_bpf_splice_pair(h: *mut Core7BpfHandle, fd_a: i32, fd_b: i32) -> i32;
    fn core7_bpf_socket_cookie(fd: i32, cookie_out: *mut u64) -> i32;
    fn core7_bpf_splice_bytes(h: *mut Core7BpfHandle, cookie: u64, bytes_out: *mut u64) -> i32;
    fn core7_bpf_unsplice_pair(h: *mut Core7BpfHandle, fd_a: i32, fd_b: i32);
    fn core7_tcp_tx_state(fd: i32, out: *mut Core7TcpTxState) -> i32;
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
    fn core7_bpf_del_bypass_ip4(h: *mut Core7BpfHandle, ip4_be: u32) -> i32;
    fn core7_bpf_pop_orig_dst(
        h: *mut Core7BpfHandle,
        sport_host: u32,
        ip4_be_out: *mut u32,
        port_host_out: *mut u16,
        process_out: *mut u8,
    ) -> i32;
    fn core7_bpf_lan_metadata(h: *mut Core7BpfHandle, source: *const u8, ipv6: i32, value: *mut LanMetadata) -> i32;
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
        med_enq: *mut u64,
        lo_enq: *mut u64,
        hi_drop: *mut u64,
        med_drop: *mut u64,
        lo_drop: *mut u64,
        rate_ns: *mut u64,
    ) -> i32;
    fn core7_qdisc_register_pinned(
        obj_buf: *const c_void,
        obj_len: usize,
        pin_dir: *const std::ffi::c_char,
        rate_ns: u64,
        verbose: i32,
    ) -> i32;
    fn core7_qdisc_unregister_pinned(pin_dir: *const std::ffi::c_char) -> i32;
    fn core7_qdisc_stats_pinned(
        pin_dir: *const std::ffi::c_char,
        hi_enq: *mut u64,
        med_enq: *mut u64,
        lo_enq: *mut u64,
        hi_drop: *mut u64,
        med_drop: *mut u64,
        lo_drop: *mut u64,
        rate_ns: *mut u64,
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
            bail!("failed to load core7.bpf.o into Linux kernel");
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
        bail!("core7 eBPF requires Linux")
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
    pub fn attach_egress_qos(&self, ifindex: i32) -> Result<()> {
        let err = unsafe { core7_bpf_attach_egress_qos(self.raw, ifindex) };
        if err != 0 {
            bail!("core7_bpf_attach_egress_qos(ifindex={ifindex}) failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn attach_egress_qos(&self, _ifindex: i32) -> Result<()> {
        bail!("core7 eBPF requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn attach_lan_egress(&self, ifindex: i32) -> Result<()> {
        let err = unsafe { core7_bpf_attach_lan_egress(self.raw, ifindex) };
        if err != 0 {
            bail!("core7_bpf_attach_lan_egress(ifindex={ifindex}) failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn attach_lan_egress(&self, _ifindex: i32) -> Result<()> {
        bail!("core7 eBPF requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn test_lan_egress(&self, in_pkt: &[u8]) -> Result<u32> {
        let mut retval = 0u32;
        let err = unsafe {
            core7_bpf_test_lan_egress(self.raw, in_pkt.as_ptr(), in_pkt.len() as u32, &mut retval)
        };
        if err != 0 {
            bail!("bpf_prog_test_run(core7_lan_egress) failed: {err}");
        }
        Ok(retval)
    }

    #[cfg(target_os = "linux")]
    pub fn dump_lan_traffic(&self) -> Vec<(std::net::Ipv4Addr, u64, u64)> {
        let mut rows = vec![LanTrafficRow::default(); 512];
        let n = unsafe { core7_bpf_dump_lan_traffic(self.raw, rows.as_mut_ptr(), rows.len() as u32) };
        if n <= 0 {
            return Vec::new();
        }
        rows.truncate(n as usize);
        rows.into_iter()
            .map(|r| {
                let ip = std::net::Ipv4Addr::from(r.ip4_be.to_ne_bytes());
                (ip, r.tx_bytes, r.rx_bytes)
            })
            .collect()
    }

    #[cfg(not(target_os = "linux"))]
    pub fn dump_lan_traffic(&self) -> Vec<(std::net::Ipv4Addr, u64, u64)> {
        Vec::new()
    }

    #[cfg(target_os = "linux")]
    pub fn lookup_lan_mac(&self, ip: std::net::Ipv4Addr) -> Option<[u8; 6]> {
        let mut meta = LanMetadata::default();
        let ok = unsafe { core7_bpf_lan_metadata(self.raw, ip.octets().as_ptr(), 0, &mut meta) };
        (ok == 0 && meta.mac != [0u8; 6]).then_some(meta.mac)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn lookup_lan_mac(&self, _ip: std::net::Ipv4Addr) -> Option<[u8; 6]> {
        None
    }

    #[cfg(target_os = "linux")]
    pub fn attach_nf_quic_guard(&self) -> Result<()> {
        let err = unsafe { core7_bpf_attach_nf_quic_guard(self.raw) };
        if err != 0 {
            bail!("core7_bpf_attach_nf_quic_guard failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn attach_nf_quic_guard(&self) -> Result<()> {
        bail!("core7 eBPF requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn test_netkit_peer(&self, ifindex: u32, in_pkt: &[u8]) -> Result<IngressRunOutcome> {
        let mut out_pkt = vec![0u8; in_pkt.len() + 128];
        let mut out_len = out_pkt.len() as u32;
        let mut retval = 0u32;
        let mut duration_ns = 0u32;
        let err = unsafe {
            core7_bpf_test_netkit_peer(
                self.raw,
                ifindex,
                in_pkt.as_ptr(),
                in_pkt.len() as u32,
                out_pkt.as_mut_ptr(),
                &mut out_len,
                &mut retval,
                &mut duration_ns,
            )
        };
        if err != 0 {
            bail!("bpf_prog_test_run(core7_netkit_peer) failed: {err}");
        }
        out_pkt.truncate(out_len as usize);
        Ok(IngressRunOutcome {
            retval,
            duration_ns,
            out_pkt,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn test_egress_qos(&self, in_pkt: &[u8]) -> Result<(u32, u32)> {
        let mut priority = 0u32;
        let mut retval = 0u32;
        let err = unsafe {
            core7_bpf_test_egress_qos(
                self.raw,
                in_pkt.as_ptr(),
                in_pkt.len() as u32,
                &mut priority,
                &mut retval,
            )
        };
        if err != 0 {
            bail!("bpf_prog_test_run(core7_egress_qos) failed: {err}");
        }
        Ok((priority, retval))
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
    pub fn del_bypass_ip4(&self, ip: std::net::Ipv4Addr) -> Result<()> {
        let ip4_be = u32::from_ne_bytes(ip.octets());
        let err = unsafe { core7_bpf_del_bypass_ip4(self.raw, ip4_be) };
        if err != 0 {
            bail!("core7_bpf_del_bypass_ip4 failed: {err}");
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub fn pop_orig_dst(&self, sport_host: u16) -> Option<(std::net::Ipv4Addr, u16, Option<String>)> {
        let mut ip4_be = 0u32;
        let mut port_host = 0u16;
        let mut process = [0u8; 16];
        let err = unsafe {
            core7_bpf_pop_orig_dst(self.raw, sport_host as u32, &mut ip4_be, &mut port_host, process.as_mut_ptr())
        };
        if err != 0 {
            return None;
        }
        let end = process.iter().position(|&byte| byte == 0).unwrap_or(process.len());
        let process = (end > 0).then(|| String::from_utf8_lossy(&process[..end]).into_owned());
        Some((std::net::Ipv4Addr::from(ip4_be.to_ne_bytes()), port_host, process))
    }

    #[cfg(target_os = "linux")]
    pub fn lan_metadata(&self, source: std::net::IpAddr) -> Option<(String, u8)> {
        let mut value = LanMetadata::default();
        let result = unsafe {
            match source {
                std::net::IpAddr::V4(ip) => core7_bpf_lan_metadata(self.raw, ip.octets().as_ptr(), 0, &mut value),
                std::net::IpAddr::V6(ip) => core7_bpf_lan_metadata(self.raw, ip.octets().as_ptr(), 1, &mut value),
            }
        };
        if result != 0 {
            return None;
        }
        let [a, b, c, d, e, f] = value.mac;
        if a == 0 && b == 0 && c == 0 && d == 0 && e == 0 && f == 0 {
            return None;
        }
        Some((format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"), value.dscp))
    }

    #[cfg(not(target_os = "linux"))]
    pub fn lan_metadata(&self, _source: std::net::IpAddr) -> Option<(String, u8)> {
        None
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
    pub fn attach_netkit_peer_pinned(&self, ifindex: i32, pin_path: &std::path::Path) -> Result<bool> {
        let c_pin = std::ffi::CString::new(pin_path.as_os_str().to_string_lossy().as_bytes())?;
        let err = unsafe { core7_bpf_attach_netkit_peer_pinned(self.raw, ifindex, c_pin.as_ptr()) };
        if err != 0 {
            bail!(
                "bpf_program__attach_netkit_pinned(peer, ifindex={ifindex}, pin={}) failed: {err}",
                pin_path.display()
            );
        }
        Ok(self.is_netkit_peer_pinned())
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn unpin_netkit_peer(&self) {
        unsafe { core7_bpf_unpin_netkit_peer(self.raw) };
    }

    #[cfg(target_os = "linux")]
    pub fn is_netkit_peer_pinned(&self) -> bool {
        unsafe { core7_bpf_is_netkit_peer_pinned(self.raw) != 0 }
    }

    #[cfg(not(target_os = "linux"))]
    pub fn is_netkit_peer_pinned(&self) -> bool {
        false
    }

    #[cfg(target_os = "linux")]
    #[allow(dead_code)]
    pub fn detach_netkit_peer(&self) {
        unsafe { core7_bpf_detach_netkit_peer(self.raw) };
    }

    #[cfg(target_os = "linux")]
    pub fn take_lan_sni(
        &self,
        src: std::net::SocketAddr,
        dst: std::net::SocketAddr,
        peek: &[u8],
    ) -> Option<String> {
        let (std::net::SocketAddr::V4(src), std::net::SocketAddr::V4(dst)) = (src, dst) else {
            return None;
        };
        let mut name = [0u8; 63];
        let len = unsafe {
            core7_bpf_take_lan_sni(
                self.raw,
                u32::from_ne_bytes(src.ip().octets()),
                u32::from_ne_bytes(dst.ip().octets()),
                src.port().to_be(),
                dst.port().to_be(),
                crate::projection::monotonic_now_ns(),
                peek.as_ptr(),
                peek.len(),
                name.as_mut_ptr(),
            )
        };
        let text = std::str::from_utf8(name.get(..usize::try_from(len).ok()?)?).ok()?;
        if text.is_empty() {
            return None;
        }
        self.arena.count_kernel_sni_use();
        Some(text.to_owned())
    }

    #[cfg(target_os = "linux")]
    pub fn attach_sockmap(&self) -> Result<()> {
        let _guard = self.sockmap_mu.lock().unwrap();
        let err = unsafe { core7_bpf_attach_sockmap(self.raw) };
        if err != 0 {
            bail!("core7_bpf_attach_sockmap failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn attach_sockmap(&self) -> Result<()> {
        bail!("core7 eBPF requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn splice_pair(&self, fd_a: i32, fd_b: i32) -> Result<()> {
        let _guard = self.sockmap_mu.lock().unwrap();
        let err = unsafe { core7_bpf_splice_pair(self.raw, fd_a, fd_b) };
        if err != 0 {
            bail!("core7_bpf_splice_pair failed: {err}");
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn splice_pair(&self, _fd_a: i32, _fd_b: i32) -> Result<()> {
        bail!("core7 eBPF requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn socket_cookie(&self, fd: i32) -> Option<u64> {
        let mut cookie = 0u64;
        let err = unsafe { core7_bpf_socket_cookie(fd, &mut cookie) };
        (err == 0 && cookie != 0).then_some(cookie)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn socket_cookie(&self, _fd: i32) -> Option<u64> {
        None
    }

    #[cfg(target_os = "linux")]
    pub fn splice_bytes(&self, cookie: u64) -> Option<u64> {
        let mut bytes = 0u64;
        let err = unsafe { core7_bpf_splice_bytes(self.raw, cookie, &mut bytes) };
        (err == 0).then_some(bytes)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn splice_bytes(&self, _cookie: u64) -> Option<u64> {
        None
    }

    #[cfg(target_os = "linux")]
    pub fn unsplice_pair(&self, fd_a: i32, fd_b: i32) {
        unsafe { core7_bpf_unsplice_pair(self.raw, fd_a, fd_b) };
    }

    #[cfg(not(target_os = "linux"))]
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
        bail!("core7 eBPF requires Linux")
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

#[derive(Debug, Clone, Copy, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct QdiscStats {
    pub hi_enqueued: u64,
    pub med_enqueued: u64,
    pub lo_enqueued: u64,
    pub hi_dropped: u64,
    pub med_dropped: u64,
    pub lo_dropped: u64,
    pub rate_ns_per_byte: u64,
}

pub struct Core7Qdisc {
    #[cfg(target_os = "linux")]
    raw: *mut Core7QdiscHandle,
}

unsafe impl Send for Core7Qdisc {}
unsafe impl Sync for Core7Qdisc {}

impl Core7Qdisc {
    #[cfg(all(target_os = "linux", feature = "bpf-qdisc"))]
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

    #[cfg(not(all(target_os = "linux", feature = "bpf-qdisc")))]
    pub fn load(_verbose: bool) -> Result<Self> {
        bail!("Flit was built without the optional BPF qdisc object")
    }

    #[cfg(all(target_os = "linux", feature = "bpf-qdisc"))]
    pub fn register_pinned(pin_dir: &std::path::Path, rate_ns: u64, verbose: bool) -> Result<()> {
        let c_pin = std::ffi::CString::new(pin_dir.as_os_str().to_string_lossy().as_bytes())?;
        let err = unsafe {
            core7_qdisc_register_pinned(
                EMBEDDED_QDISC_OBJ.as_ptr() as *const c_void,
                EMBEDDED_QDISC_OBJ.len(),
                c_pin.as_ptr(),
                rate_ns,
                i32::from(verbose),
            )
        };
        if err != 0 {
            bail!(
                "core7_qdisc_register_pinned(pin_dir={}, rate_ns={rate_ns}) failed: {err}",
                pin_dir.display()
            );
        }
        Ok(())
    }

    #[cfg(not(all(target_os = "linux", feature = "bpf-qdisc")))]
    pub fn register_pinned(_pin_dir: &std::path::Path, _rate_ns: u64, _verbose: bool) -> Result<()> {
        bail!("Flit was built without the optional BPF qdisc object")
    }

    #[cfg(target_os = "linux")]
    pub fn unregister_pinned(pin_dir: &std::path::Path) -> Result<()> {
        let c_pin = std::ffi::CString::new(pin_dir.as_os_str().to_string_lossy().as_bytes())?;
        let err = unsafe { core7_qdisc_unregister_pinned(c_pin.as_ptr()) };
        if err != 0 {
            bail!(
                "core7_qdisc_unregister_pinned(pin_dir={}) failed: {err}",
                pin_dir.display()
            );
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    pub fn unregister_pinned(_pin_dir: &std::path::Path) -> Result<()> {
        bail!("core7_qdisc requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn stats_pinned(pin_dir: &std::path::Path) -> Result<QdiscStats> {
        let c_pin = std::ffi::CString::new(pin_dir.as_os_str().to_string_lossy().as_bytes())?;
        let mut st = QdiscStats::default();
        let err = unsafe {
            core7_qdisc_stats_pinned(
                c_pin.as_ptr(),
                &mut st.hi_enqueued,
                &mut st.med_enqueued,
                &mut st.lo_enqueued,
                &mut st.hi_dropped,
                &mut st.med_dropped,
                &mut st.lo_dropped,
                &mut st.rate_ns_per_byte,
            )
        };
        if err != 0 {
            bail!(
                "core7_qdisc_stats_pinned(pin_dir={}) failed: {err}",
                pin_dir.display()
            );
        }
        Ok(st)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn stats_pinned(_pin_dir: &std::path::Path) -> Result<QdiscStats> {
        bail!("core7_qdisc requires Linux")
    }

    #[cfg(target_os = "linux")]
    pub fn stats(&self) -> Result<QdiscStats> {
        let mut st = QdiscStats::default();
        let err = unsafe {
            core7_qdisc_stats(
                self.raw,
                &mut st.hi_enqueued,
                &mut st.med_enqueued,
                &mut st.lo_enqueued,
                &mut st.hi_dropped,
                &mut st.med_dropped,
                &mut st.lo_dropped,
                &mut st.rate_ns_per_byte,
            )
        };
        if err != 0 {
            bail!("core7_qdisc_stats failed: {err}");
        }
        Ok(st)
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn ipv4_csum(hdr: &[u8]) -> u16 {
        let mut sum = 0u32;
        for (i, chunk) in hdr.chunks_exact(2).enumerate() {
            if i == 5 {
                continue;
            }
            sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn ones_complement_csum(bytes: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = bytes.chunks_exact(2);
        for c in &mut chunks {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let [last] = chunks.remainder() {
            sum += (*last as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_eth_ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
        let tot_len = (20 + l4.len()) as u16;
        let mut pkt = Vec::with_capacity(14 + tot_len as usize);
        pkt.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]); // dst mac
        pkt.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]); // src mac
        pkt.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&tot_len.to_be_bytes());
        ip[8] = 64;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src.octets());
        ip[16..20].copy_from_slice(&dst.octets());
        let c = ipv4_csum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(l4);
        pkt
    }

    fn build_udp_pkt(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut l4 = Vec::with_capacity(8 + payload.len());
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        l4.extend_from_slice(&0u16.to_be_bytes());
        l4.extend_from_slice(payload);
        build_eth_ipv4(17, src, dst, &l4)
    }

    fn build_tcp_pkt(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut l4 = Vec::with_capacity(20 + payload.len());
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&[0; 8]); // seq + ack
        l4.push(0x50); // doff = 5 (20 bytes)
        l4.push(flags);
        l4.extend_from_slice(&65535u16.to_be_bytes());
        l4.extend_from_slice(&[0; 4]); // csum + urg
        l4.extend_from_slice(payload);
        build_eth_ipv4(6, src, dst, &l4)
    }

    fn default_route_ifindex() -> u32 {
        let text = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        for line in text.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let Some(iface) = cols.next() else { continue };
            let Some(dest) = cols.next() else { continue };
            if dest == "00000000" {
                if let Ok(c) = std::ffi::CString::new(iface) {
                    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
                    if idx > 0 {
                        return idx;
                    }
                }
            }
        }
        1
    }

    #[test]
    fn tcx_egress_qos_priority_7_classification() {
        if unsafe { libc::geteuid() } != 0 || !crate::kernel7::probe().bpf_arena {
            eprintln!("skipping tcx_egress_qos test: requires root + Linux 7.x bpf_arena");
            return;
        }
        let bpf = Core7Bpf::load_gateway(false).expect("load gateway bpf");
        bpf.arena.set_datapath_ready(true);
        bpf.arena
            .set_feature_flags(crate::arena::CORE7_FEAT_PKT_QOS);
        let src = Ipv4Addr::new(192, 168, 0, 50);
        let dst = Ipv4Addr::new(1, 1, 1, 1);

        // ICMP -> priority 7
        let icmp_pkt = build_eth_ipv4(1, src, dst, &[8, 0, 0, 0, 0, 1, 0, 1]);
        assert_eq!(bpf.test_egress_qos(&icmp_pkt).unwrap().0, 7);

        // DNS UDP:53 -> priority 7
        let dns_pkt = build_udp_pkt(src, dst, 54321, 53, &[0u8; 32]);
        assert_eq!(bpf.test_egress_qos(&dns_pkt).unwrap().0, 7);

        // TCP SYN -> priority 7
        let syn_pkt = build_tcp_pkt(src, dst, 54321, 80, 0x02, &[]);
        assert_eq!(bpf.test_egress_qos(&syn_pkt).unwrap().0, 7);

        // TCP pure ACK (L3 len 40 <= 128) -> priority 7
        let ack_pkt = build_tcp_pkt(src, dst, 54321, 80, 0x10, &[]);
        assert_eq!(bpf.test_egress_qos(&ack_pkt).unwrap().0, 7);

        // TCP TLS ClientHello (<= 512, first byte 0x16) -> priority 7
        let mut tls = vec![0u8; 200];
        tls[0] = 0x16;
        let tls_pkt = build_tcp_pkt(src, dst, 54321, 8443, 0x18, &tls);
        assert_eq!(bpf.test_egress_qos(&tls_pkt).unwrap().0, 7);

        // Small UDP <= 256B -> priority 7 (Band 0)
        let small_udp = build_udp_pkt(src, dst, 50000, 3074, &[0u8; 100]);
        assert_eq!(bpf.test_egress_qos(&small_udp).unwrap().0, 7);

        // Large UDP > 256B -> priority 5 (Band 1 default)
        let large_udp = build_udp_pkt(src, dst, 50000, 443, &[0x42u8; 1200]);
        assert_eq!(bpf.test_egress_qos(&large_udp).unwrap().0, 5);

        // Bulk TCP 1400B ACK (default qos_tier=0) -> priority 5 (Band 1)
        let bulk_pkt = build_tcp_pkt(src, dst, 54321, 8080, 0x10, &[0x41u8; 1360]);
        assert_eq!(bpf.test_egress_qos(&bulk_pkt).unwrap().0, 5);

        // Per-device qos_tier rules for direct-forwarded LAN src IP/MAC (Q1-A)
        let set_tier = |tier: u8| {
            let plan = crate::contracts::FastPathPlan {
                policy_generation: u64::from(tier) + 1,
                global_cn_lpm_enabled: true,
                per_device_overrides: vec![crate::contracts::DeviceFastPathRule {
                    device_key: "ip:192.168.0.50/32".to_string(),
                    cidr: Some("192.168.0.50/32".to_string()),
                    decision: None,
                    reason: "test qos tier".to_string(),
                    qos_tier: tier,
                }],
            };
            bpf.arena.apply_fast_path_plan(&plan).unwrap();
        };
        set_tier(1);
        assert_eq!(bpf.test_egress_qos(&bulk_pkt).unwrap().0, 7);
        set_tier(2);
        assert_eq!(bpf.test_egress_qos(&bulk_pkt).unwrap().0, 5);
        set_tier(3);
        assert_eq!(bpf.test_egress_qos(&bulk_pkt).unwrap().0, 3);
        assert_eq!(bpf.test_egress_qos(&icmp_pkt).unwrap().0, 7);
        assert_eq!(bpf.test_egress_qos(&syn_pkt).unwrap().0, 7);

        // Feature flag disabled -> priority 0 even for DNS
        bpf.arena.set_feature_flags(0);
        assert_eq!(bpf.test_egress_qos(&dns_pkt).unwrap().0, 0);
        assert!(bpf.arena.header().egress_qos_hi_pkts >= 9);
    }

    #[test]
    fn tcx_lan_traffic_accounts_bidirectional_bytes_without_double_count() {
        if unsafe { libc::geteuid() } != 0 || !crate::kernel7::probe().bpf_arena {
            eprintln!("skipping tcx_lan_traffic test: requires root + Linux 7.x bpf_arena");
            return;
        }
        let bpf = Core7Bpf::load_gateway(false).expect("load gateway bpf");
        bpf.arena.set_gw_ip4(Ipv4Addr::new(192, 168, 0, 128));
        bpf.arena.set_datapath_ready(true);
        // Feature flag 0 verifies accounting works even when PKT_QOS is off.
        bpf.arena.set_feature_flags(0);
        let ifidx = default_route_ifindex();
        let lan = Ipv4Addr::new(192, 168, 0, 88);
        let wan = Ipv4Addr::new(114, 114, 114, 114);

        let up_pkt = build_tcp_pkt(lan, wan, 44444, 443, 0x18, &[0x41u8; 1000]);
        let down_pkt = build_tcp_pkt(wan, lan, 443, 44444, 0x18, &[0x42u8; 1200]);
        let lan_to_lan = build_tcp_pkt(lan, Ipv4Addr::new(192, 168, 0, 99), 1234, 80, 0x10, &[0x43u8; 200]);

        let _ = bpf.test_netkit_peer(ifidx, &up_pkt).unwrap();
        let _ = bpf.test_netkit_peer(ifidx, &lan_to_lan).unwrap();
        assert_eq!(bpf.test_egress_qos(&down_pkt).unwrap().0, 0);
        let _ = bpf.test_lan_egress(&down_pkt).unwrap();

        let rows = bpf.dump_lan_traffic();
        let hit = rows.into_iter().find(|(ip, _, _)| *ip == lan).expect("lan row missing");
        let up_l3 = (up_pkt.len() - 14) as u64;
        let down_l3 = (down_pkt.len() - 14) as u64;
        assert_eq!(hit.1, up_l3, "upload bytes should exclude LAN->LAN traffic");
        assert_eq!(hit.2, down_l3 * 2, "each egress hook counts WAN->LAN once");
    }

    #[test]
    fn tcx_quic_icmp_reply_and_routing_mode_matrix() {
        if unsafe { libc::geteuid() } != 0 || !crate::kernel7::probe().bpf_arena {
            eprintln!("skipping tcx_quic test: requires root + Linux 7.x bpf_arena");
            return;
        }
        if std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
        {
            eprintln!("skipping tcx_quic test: requires net.ipv4.ip_forward=1 (run in forwarding netns or gateway)");
            return;
        }
        let bpf = Core7Bpf::load_gateway(false).expect("load gateway bpf");
        bpf.arena.set_gw_ip4(Ipv4Addr::new(192, 168, 0, 128));
        bpf.arena.set_tproxy_port_host(12345);
        bpf.arena.set_datapath_ready(true);
        bpf.arena
            .set_feature_flags(crate::arena::CORE7_FEAT_QUIC_REJECT);
        bpf.arena.set_routing_mode(crate::arena::CORE7_ROUTE_MODE_RULE);
        let ifidx = default_route_ifindex();
        let src = Ipv4Addr::new(192, 168, 0, 50);
        let overseas = Ipv4Addr::new(8, 8, 8, 8);
        let cn_ip = Ipv4Addr::new(114, 114, 114, 114);
        let mut quic_init = vec![0u8; 1200];
        quic_init[0] = 0xC0;
        quic_init[1..5].copy_from_slice(&1u32.to_be_bytes());
        quic_init[5] = 8;

        // 1. Rule mode + userspace_policy=1: overseas UDP:443 -> ICMP Type 3 Code 3
        bpf.arena.set_userspace_policy(true);
        let pkt = build_udp_pkt(src, overseas, 55000, 443, &quic_init);
        let out = bpf.test_netkit_peer(ifidx, &pkt).expect("test netkit peer");
        assert!(
            out.retval == 0 || out.retval == 7,
            "expected TCX_OK/TC_ACT_REDIRECT, got {}",
            out.retval
        );
        assert_eq!(out.out_pkt.len(), 14 + 20 + 8 + 20 + 8);
        assert_eq!(&out.out_pkt[0..6], &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert_eq!(&out.out_pkt[6..12], &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert_eq!(out.out_pkt[14 + 9], 1); // IPPROTO_ICMP
        assert_eq!(ipv4_csum(&out.out_pkt[14..34]), u16::from_be_bytes([out.out_pkt[24], out.out_pkt[25]]));
        assert_eq!(out.out_pkt[34], 3); // ICMP_DEST_UNREACH
        assert_eq!(out.out_pkt[35], 3); // ICMP_PORT_UNREACH
        assert_eq!(ones_complement_csum(&out.out_pkt[34..]), 0);
        assert_eq!(bpf.arena.header().quic_icmp_rejects, 1);

        // 2. Rule mode + userspace_policy=1: CN LPM IP is EXEMPT (TCX_NEXT = -1 as u32)
        bpf.add_cn_cidr(cn_ip, 32).unwrap();
        let cn_pkt = build_udp_pkt(src, cn_ip, 55001, 443, &quic_init);
        let cn_out = bpf.test_netkit_peer(ifidx, &cn_pkt).expect("cn rule mode");
        assert_eq!(cn_out.retval, (-1i32) as u32, "CN IP must bypass QUIC reject in Rule mode even with userspace_policy=1");

        // 3. Global proxy mode: CN IP IS REJECTED!
        bpf.arena.set_routing_mode(crate::arena::CORE7_ROUTE_MODE_GLOBAL);
        let cn_glob = bpf.test_netkit_peer(ifidx, &cn_pkt).expect("cn global mode");
        assert!(cn_glob.retval == 0 || cn_glob.retval == 7);
        assert_eq!(cn_glob.out_pkt[34], 3);
        assert_eq!(cn_glob.out_pkt[35], 3);
        assert_eq!(bpf.arena.header().quic_icmp_rejects, 2);

        // 4. Direct mode: overseas UDP:443 is ALLOWED
        bpf.arena.set_routing_mode(crate::arena::CORE7_ROUTE_MODE_DIRECT);
        let dir_out = bpf.test_netkit_peer(ifidx, &pkt).expect("direct mode");
        assert_eq!(dir_out.retval, (-1i32) as u32);
        assert_eq!(bpf.arena.header().quic_icmp_rejects, 2);
    }

    #[test]
    fn qdisc_priority_mapping_and_drr_fairness() {
        let src = r#"
#include <assert.h>
#include <stddef.h>
#include "ebpf/core7_shared.h"

_Static_assert(CORE7_Q_HI_RING_SIZE == 512U, "hi ring 512");
_Static_assert(CORE7_Q_MED_RING_SIZE == 1024U, "med ring 1024");
_Static_assert(CORE7_Q_LO_RING_SIZE == 1024U, "lo ring 1024");
_Static_assert(sizeof(struct core7_q_state) == 120U, "qdisc state ABI");

int main(void) {
    /* 0:7 -> Band 0, 0:5 -> Band 1, 0:3 -> Band 2, unset(0) -> Band 1 */
    assert(core7_qdisc_prio_to_band(7U) == 0);
    assert(core7_qdisc_prio_to_band(5U) == 1);
    assert(core7_qdisc_prio_to_band(3U) == 2);
    assert(core7_qdisc_prio_to_band(0U) == 1);

    /* Continuous Band 1 + Band 2 load (1500B pkts): exact 4:1 DRR ratio, Band 2 never starves */
    unsigned int hi_burst = 0, turn = 0;
    int mdef = 0, ldef = 0;
    int med_cnt = 0, lo_cnt = 0;
    for (int i = 0; i < 50; i++) {
        int b = core7_qdisc_pick_band(0, 100, 100, 1500, 1500, &hi_burst, &turn, &mdef, &ldef);
        assert(b == 1 || b == 2);
        if (b == 1) med_cnt++; else lo_cnt++;
    }
    assert(med_cnt == 40);
    assert(lo_cnt == 10);

    /* Continuous Band 0 + Band 1 + Band 2 load: Band 0 burst cap prevents starvation of Band 1 & 2 */
    hi_burst = 0; turn = 0; mdef = 0; ldef = 0;
    int hi_cnt = 0; med_cnt = 0; lo_cnt = 0;
    int consec_hi = 0, max_consec_hi = 0;
    for (int i = 0; i < 90; i++) {
        int b = core7_qdisc_pick_band(100, 100, 100, 1500, 1500, &hi_burst, &turn, &mdef, &ldef);
        assert(b >= 0 && b <= 2);
        if (b == 0) {
            hi_cnt++;
            consec_hi++;
            if (consec_hi > max_consec_hi) max_consec_hi = consec_hi;
        } else {
            consec_hi = 0;
            if (b == 1) med_cnt++; else lo_cnt++;
        }
    }
    assert(max_consec_hi <= (int)CORE7_Q_HI_BURST_CAP);
    assert(hi_cnt == 80);
    assert(med_cnt == 8);
    assert(lo_cnt == 2);

    /* Empty queue resets state and returns -1 */
    assert(core7_qdisc_pick_band(0, 0, 0, 0, 0, &hi_burst, &turn, &mdef, &ldef) == -1);
    assert(hi_burst == 0 && turn == 0 && mdef == 0 && ldef == 0);
    return 0;
}
"#;
        let dir = tempfile::tempdir().unwrap();
        let c_path = dir.path().join("qdisc_sched_test.c");
        let exe_path = dir.path().join("qdisc_sched_test");
        std::fs::write(&c_path, src).unwrap();
        let compile = std::process::Command::new("cc")
            .args(["-O2", "-Wall", "-Werror", "-I."])
            .arg(&c_path)
            .arg("-o")
            .arg(&exe_path)
            .status()
            .expect("invoke cc");
        assert!(compile.success(), "failed to compile qdisc helper test");
        assert!(
            std::process::Command::new(&exe_path)
                .status()
                .expect("run qdisc helper test")
                .success()
        );
    }

    #[test]
    fn qdisc_stats_serializes_expected_json_fields() {
        let stats = QdiscStats {
            hi_enqueued: 11,
            med_enqueued: 22,
            lo_enqueued: 33,
            hi_dropped: 1,
            med_dropped: 2,
            lo_dropped: 3,
            rate_ns_per_byte: 80,
        };
        let v = serde_json::to_value(stats).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "hi_enqueued": 11,
                "med_enqueued": 22,
                "lo_enqueued": 33,
                "hi_dropped": 1,
                "med_dropped": 2,
                "lo_dropped": 3,
                "rate_ns_per_byte": 80
            })
        );
    }
}

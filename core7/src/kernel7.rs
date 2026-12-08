//! Linux 7.x kernel capability detector for core7.

use std::fs;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Kernel7Capabilities {
    pub release: String,
    pub major: u32,
    pub minor: u32,
    pub is_linux_7: bool,
    pub btf_vmlinux: bool,
    pub bpf_arena: bool,
    pub bpf_arena_non_sleepable: bool,
    pub bpf_global_percpu: bool,
    pub bpf_dynptr_from_skb: bool,
    pub bpf_crypto: bool,
    pub bpf_sock_destroy: bool,
    pub bpf_wq: bool,
    pub bpf_qdisc: bool,
    pub netkit: bool,
    pub io_uring: bool,
    pub io_uring_zcrx: bool,
    pub io_uring_bpf_ops: bool,
    pub netfilter_bpf_link: bool,
    pub sched_ext: bool,
    pub tcp_congestion: String,
    pub default_qdisc: String,
}

fn parse_release() -> (String, u32, u32) {
    let raw = fs::read_to_string("/proc/sys/kernel/osrelease")
        .unwrap_or_else(|_| "unknown".to_string());
    let release = raw.trim().to_string();
    let mut parts = release.split('.');
    let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    (release, major, minor)
}

pub fn probe() -> Kernel7Capabilities {
    let (release, major, minor) = parse_release();
    let kallsyms = fs::read_to_string("/proc/kallsyms").unwrap_or_default();
    let config = fs::read_to_string(format!("/boot/config-{release}")).unwrap_or_default();

    let has_sym = |needle: &str| kallsyms.contains(needle);
    let has_cfg = |needle: &str| config.contains(needle);

    let tcp_congestion = fs::read_to_string("/proc/sys/net/ipv4/tcp_congestion_control")
        .unwrap_or_default()
        .trim()
        .to_string();
    let default_qdisc = fs::read_to_string("/proc/sys/net/core/default_qdisc")
        .unwrap_or_default()
        .trim()
        .to_string();

    Kernel7Capabilities {
        release,
        major,
        minor,
        is_linux_7: major >= 7,
        btf_vmlinux: std::path::Path::new("/sys/kernel/btf/vmlinux").exists(),
        bpf_arena: has_sym("bpf_arena_alloc_pages"),
        bpf_arena_non_sleepable: has_sym("bpf_arena_alloc_pages_non_sleepable"),
        bpf_global_percpu: has_sym("bpf_global_percpu_ma"),
        bpf_dynptr_from_skb: has_sym("bpf_dynptr_from_skb"),
        bpf_crypto: has_sym("bpf_crypto_encrypt") && has_sym("bpf_crypto_decrypt"),
        bpf_sock_destroy: has_sym("bpf_sock_destroy"),
        bpf_wq: has_sym("bpf_wq_init"),
        bpf_qdisc: has_sym("bpf_qdisc_bstats_update") || has_cfg("CONFIG_NET_SCH_BPF=y"),
        netkit: has_sym("netkit_xmit") || has_cfg("CONFIG_NETKIT=y"),
        io_uring: has_cfg("CONFIG_IO_URING=y") || has_sym("io_uring_setup"),
        io_uring_zcrx: has_cfg("CONFIG_IO_URING_ZCRX=y"),
        io_uring_bpf_ops: has_cfg("CONFIG_IO_URING_BPF_OPS=y") || has_sym("bpf_io_uring_submit_sqes"),
        netfilter_bpf_link: has_cfg("CONFIG_NETFILTER_BPF_LINK=y") || has_sym("bpf_nf_link_attach"),
        sched_ext: has_cfg("CONFIG_SCHED_EXT=y") || has_sym("scx_bpf_"),
        tcp_congestion,
        default_qdisc,
    }
}

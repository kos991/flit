mod api;
mod arena;
mod bpf_ffi;
mod connections;
#[allow(dead_code)]
mod contracts;
#[allow(dead_code)]
mod datapath;
#[allow(dead_code)]
mod diagnostics;
mod fingerprint;
mod gateway_route;
mod geodata;
#[allow(dead_code)]
mod health;
mod kernel7;
mod outbound;
#[allow(dead_code)]
mod policy;
mod projection;
mod transparent;
mod providers;

use std::ffi::CString;
use std::io::Write;
use std::net::{
    Ipv4Addr, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream,
};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};

use crate::arena::{
    ArenaView, CORE7_OUT_DIRECT, CORE7_OUT_PROXY_BASE, SnapshotRecord, encode_dns_wire_qname,
    fnv1a_64_lower,
};
use crate::bpf_ffi::{Core7Bpf, Core7Qdisc, run_uring_tcp_bench};

fn build_eth_ipv4_udp_pkt(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 8 + payload.len());
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let tot_len = (20 + 8 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&tot_len.to_be_bytes());
    pkt.extend_from_slice(&0x1234u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(17); // UDP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    let udp_len = (8 + payload.len()) as u16;
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn build_eth_ipv4_tcp_pkt(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(14 + 20 + 20 + payload.len());
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let tot_len = (20 + 20 + payload.len()) as u16;
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&tot_len.to_be_bytes());
    pkt.extend_from_slice(&0x2345u16.to_be_bytes());
    pkt.extend_from_slice(&0x4000u16.to_be_bytes());
    pkt.push(64);
    pkt.push(6); // TCP
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&src_ip.octets());
    pkt.extend_from_slice(&dst_ip.octets());
    pkt.extend_from_slice(&sport.to_be_bytes());
    pkt.extend_from_slice(&dport.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.extend_from_slice(&1u32.to_be_bytes());
    pkt.push(0x50);
    pkt.push(0x18);
    pkt.extend_from_slice(&65535u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

fn build_dns_a_query(domain: &str, txid: u16) -> Vec<u8> {
    let mut msg = Vec::new();
    msg.extend_from_slice(&txid.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00]);
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
    msg.extend_from_slice(&encode_dns_wire_qname(domain).unwrap());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg.extend_from_slice(&1u16.to_be_bytes());
    msg
}

fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let sni_bytes = sni.as_bytes();
    let sni_entry_len = 1 + 2 + sni_bytes.len();
    let sni_ext_data_len = 2 + sni_entry_len;
    let exts_len = 4 + sni_ext_data_len;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0xAA; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts_len as u16).to_be_bytes());
    body.extend_from_slice(&0x0000u16.to_be_bytes());
    body.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    body.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    body.push(0x00);
    body.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    body.extend_from_slice(sni_bytes);

    let hs_len = body.len();
    let mut rec = Vec::with_capacity(5 + 4 + hs_len);
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    rec.push(0x01);
    rec.push(((hs_len >> 16) & 0xff) as u8);
    rec.push(((hs_len >> 8) & 0xff) as u8);
    rec.push((hs_len & 0xff) as u8);
    rec.extend_from_slice(&body);
    rec
}

fn run_selftest() -> Result<()> {
    println!("============================================================");
    println!(" core7 M2 — Linux 7.x Native Gateway Kernel Verification");
    println!("============================================================");

    let caps = kernel7::probe();
    println!(
        "[0] Kernel: {} (7.x={}, BTF={}, arena={}, dynptr={}, crypto={}, sock_destroy={}, netkit={}, qdisc={}, uring_zcrx={}, uring_bpf_ops={}, sched_ext={})",
        caps.release,
        caps.is_linux_7,
        caps.btf_vmlinux,
        caps.bpf_arena,
        caps.bpf_dynptr_from_skb,
        caps.bpf_crypto,
        caps.bpf_sock_destroy,
        caps.netkit,
        caps.bpf_qdisc,
        caps.io_uring_zcrx,
        caps.io_uring_bpf_ops,
        caps.sched_ext
    );

    // 1. Load C-eBPF 7.x object & initialize BPF_MAP_TYPE_ARENA
    let t0 = Instant::now();
    let bpf = Core7Bpf::load(false)?;
    let load_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let hdr = bpf.arena.header();
    println!(
        "[1] eBPF load + BPF_MAP_TYPE_ARENA mmap: OK ({:.2} ms, obj={} bytes, magic={:#x}, exit_guard={})",
        load_ms,
        Core7Bpf::embedded_bpf_size(),
        hdr.magic,
        bpf.has_exit_guard()
    );

    // 2. Benchmark bpf_arena zero-copy bulk write
    let t_arena = Instant::now();
    for i in 0..8192u32 {
        let ip = Ipv4Addr::new(10, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8, 1);
        bpf.arena
            .upsert_projection(ip, "hot.example.com", CORE7_OUT_PROXY_BASE, 0, 0);
    }
    for i in 0..1024u32 {
        let ip = Ipv4Addr::new(180, 101, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        let dom = format!("d{i}.cn-edge.test");
        bpf.arena.upsert_dns_l1(&dom, ip, 300, 0);
    }
    for out_id in 0..256u16 {
        bpf.arena
            .set_health_quadrant(out_id, true, true, true, true, 1, 165_000);
    }
    let arena_us = t_arena.elapsed().as_micros();
    println!(
        "[2] bpf_arena zero-copy bulk populate (8,192 proj + 1,024 L1 DNS + 256 4Q-health): {} us ({:.3} ms, 0 syscalls!)",
        arena_us,
        arena_us as f64 / 1000.0
    );

    // 3. L1 In-Kernel UDP:53 DNS Fast-Cache Responder
    let baidu_ip = Ipv4Addr::new(180, 101, 51, 73);
    assert!(bpf.arena.upsert_dns_l1("www.baidu.com", baidu_ip, 600, 0));
    let dns_query_pkt = build_eth_ipv4_udp_pkt(
        Ipv4Addr::new(192, 168, 0, 100),
        Ipv4Addr::new(192, 168, 0, 142),
        54321,
        53,
        &build_dns_a_query("www.baidu.com", 0xBEEF),
    );
    let dns_out = bpf.test_ingress(&dns_query_pkt, 1)?;
    let mut total_dns_ns = 0u64;
    for _ in 0..200 {
        total_dns_ns += bpf.test_ingress(&dns_query_pkt, 1)?.duration_ns as u64;
    }
    let avg_dns_ns = total_dns_ns / 200;
    let hdr_dns = bpf.arena.header();
    let ans_tail = if dns_out.out_pkt.len() >= 4 {
        let n = dns_out.out_pkt.len();
        Ipv4Addr::new(
            dns_out.out_pkt[n - 4],
            dns_out.out_pkt[n - 3],
            dns_out.out_pkt[n - 2],
            dns_out.out_pkt[n - 1],
        )
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    anyhow::ensure!(
        ans_tail == baidu_ip && hdr_dns.dns_l1_hits >= 201,
        "L1 DNS kernel reply mismatch: got {ans_tail}, hits={}",
        hdr_dns.dns_l1_hits
    );
    println!(
        "[3] L1 In-Kernel UDP:53 DNS Fast-Reply: OK (answer={}, len {}->{}B, avg={} ns/pkt [{:.3} us], hits={})",
        ans_tail,
        dns_query_pkt.len(),
        dns_out.out_pkt.len(),
        avg_dns_ns,
        avg_dns_ns as f64 / 1000.0,
        hdr_dns.dns_l1_hits
    );

    // 4. bpf_dynptr_from_skb in-kernel TLS SNI & QUIC Initial (ZERO NFQUEUE)
    let yt_ip = Ipv4Addr::new(142, 251, 150, 119);
    bpf.arena
        .upsert_projection(yt_ip, "www.youtube.com", CORE7_OUT_PROXY_BASE, 0, 0);
    let tls_pkt = build_eth_ipv4_tcp_pkt(
        Ipv4Addr::new(192, 168, 0, 100),
        yt_ip,
        49152,
        443,
        &build_tls_client_hello("www.youtube.com"),
    );
    let tls_res = bpf.test_ingress(&tls_pkt, 1000)?;

    let mut quic_initial = vec![0u8; 64];
    quic_initial[0] = 0xC3;
    quic_initial[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    let quic_pkt = build_eth_ipv4_udp_pkt(
        Ipv4Addr::new(192, 168, 0, 100),
        yt_ip,
        49153,
        443,
        &quic_initial,
    );
    let quic_res = bpf.test_ingress(&quic_pkt, 1000)?;
    let hdr_sni = bpf.arena.header();
    anyhow::ensure!(
        hdr_sni.last_sni_hash == fnv1a_64_lower(b"www.youtube.com")
            && hdr_sni.dynptr_tls_sni_hits >= 1000
            && hdr_sni.dynptr_quic_hits >= 1000,
        "bpf_dynptr SNI/QUIC check failed"
    );
    println!(
        "[4] bpf_dynptr_from_skb In-Kernel SNI & QUIC (ZERO NFQUEUE): OK (TLS SNI avg={} ns, QUIC avg={} ns, proj_hits={})",
        tls_res.duration_ns, quic_res.duration_ns, hdr_sni.proj_hits
    );

    // 5. Linux 7.x netkit (mode l2 scrub none)
    let _ = Command::new("ip").args(["link", "del", "c7nk0"]).output();
    let nk_add = Command::new("ip")
        .args([
            "link", "add", "c7nk0", "type", "netkit", "mode", "l2", "scrub", "none", "peer",
            "name", "c7nk1",
        ])
        .output()
        .context("ip link add netkit")?;
    anyhow::ensure!(
        nk_add.status.success(),
        "netkit create failed: {}",
        String::from_utf8_lossy(&nk_add.stderr)
    );
    let ifidx: i32 = std::fs::read_to_string("/sys/class/net/c7nk0/ifindex")?
        .trim()
        .parse()?;
    let attach_res = bpf.attach_netkit(ifidx);
    bpf.detach_netkit();
    let _ = Command::new("ip").args(["link", "del", "c7nk0"]).output();
    attach_res?;
    println!("[5] Linux 7.x netkit (mode l2 scrub none) + BPF_NETKIT_PRIMARY attach: OK (ifindex={ifidx})");

    // 6. SIGKILL sched_process_exit bypass failsafe
    let mut child = Command::new("sleep").arg("30").spawn()?;
    let child_pid = child.id();
    bpf.arena.set_datapath_ready(true);
    bpf.arena.arm_exit_guard(child_pid);
    let t_kill = Instant::now();
    unsafe {
        libc::kill(child_pid as i32, libc::SIGKILL);
    }
    let _ = child.wait();
    let mut triggered_us = 0u128;
    for _ in 0..1000 {
        let h = bpf.arena.header();
        if h.datapath_ready == 0 && h.exit_guard_triggered_ns != 0 {
            triggered_us = t_kill.elapsed().as_micros();
            break;
        }
        std::thread::sleep(Duration::from_micros(50));
    }
    let h_after = bpf.arena.header();
    bpf.arena.disarm_exit_guard();
    bpf.arena.set_datapath_ready(true);
    anyhow::ensure!(h_after.datapath_ready == 0 && h_after.exit_guard_triggered_ns != 0);
    println!(
        "[6] SIGKILL sched_process_exit Bypass Failsafe: OK (datapath_ready=0 in {} us [{:.3} ms])",
        triggered_us,
        triggered_us as f64 / 1000.0
    );

    // 7. iter/tcp + bpf_sock_destroy
    let listener = StdTcpListener::bind("127.0.0.1:0")?;
    let srv_port = listener.local_addr()?.port();
    let mut cli = StdTcpStream::connect(("127.0.0.1", srv_port))?;
    let (_srv_conn, cli_addr) = listener.accept()?;
    cli.set_read_timeout(Some(Duration::from_secs(2)))?;
    let ip4_loopback_be = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let t_dest = Instant::now();
    bpf.destroy_tcp_sockets(srv_port, ip4_loopback_be, cli_addr.port())?;
    let mut tmp = [0u8; 8];
    let read_res = std::io::Read::read(&mut cli, &mut tmp);
    let dest_us = t_dest.elapsed().as_micros();
    anyhow::ensure!(read_res.is_err());
    println!(
        "[7] iter/tcp + bpf_sock_destroy Surgical Reset: OK (peer err={:?} in {} us)",
        read_res.unwrap_err().kind(),
        dest_us
    );

    // 8. io_uring (DEFER_TASKRUN + SEND_ZC)
    let ub = run_uring_tcp_bench(256, 64)?;
    println!(
        "[8] Linux 7.x io_uring (DEFER_TASKRUN + SEND_ZC) 256 MiB TCP Relay: OK ({:.1} ms, {:.1} Gbps, flags={:#x})",
        ub.elapsed_us as f64 / 1000.0,
        ub.throughput_mbps / 1000.0,
        ub.flags_used
    );

    // 9. 168h DomainRegistry snapshot hydration
    let snap_path = PathBuf::from("/tmp/core7-selftest-168h.snapshot");
    let now_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let recs: Vec<SnapshotRecord> = (0..2000u32)
        .map(|i| SnapshotRecord {
            domain: format!("hot{i}.example.com"),
            ip4: format!("100.64.{}.{}", (i >> 8) & 0xff, i & 0xff),
            outbound_id: if i % 2 == 0 {
                CORE7_OUT_DIRECT
            } else {
                CORE7_OUT_PROXY_BASE
            },
            scope: if i % 5 == 0 {
                "G_tw_media".to_string()
            } else {
                "global".to_string()
            },
            ttl_secs: 7200,
            observed_unix_secs: now_unix,
        })
        .collect();
    let t_save = Instant::now();
    ArenaView::save_snapshot(&snap_path, &recs)?;
    let save_ms = t_save.elapsed().as_secs_f64() * 1000.0;
    let t_hyd = Instant::now();
    let hydrated = bpf.arena.hydrate_from_snapshot(&snap_path)?;
    let hyd_ms = t_hyd.elapsed().as_secs_f64() * 1000.0;
    let _ = std::fs::remove_file(&snap_path);
    println!(
        "[9] 168h Snapshot -> bpf_arena Hydration (2,000 domains): OK (save={:.2} ms, hydrate={} in {:.2} ms)",
        save_ms, hydrated, hyd_ms
    );

    // 10. Linux 7.x BPF_CRYPTO In-Kernel AES-256-CBC (lskcipher) Encrypt + Decrypt Offload!
    let key32 = [0x42u8; 32];
    let iv16 = [0x11u8; 16];
    bpf.init_crypto(&key32, &iv16)?;
    let plain_payload = vec![0x6Au8; 1280]; // 1280B MTU-sized tunnel payload (80 * 16B)
    let plain_pkt = build_eth_ipv4_udp_pkt(
        Ipv4Addr::new(192, 168, 0, 100),
        Ipv4Addr::new(8, 8, 8, 8),
        50000,
        443,
        &plain_payload,
    );
    let enc_out = bpf.test_crypto(false, &plain_pkt, 1)?;
    anyhow::ensure!(
        enc_out.retval == 0 && &enc_out.out_pkt[42..] != plain_payload.as_slice(),
        "bpf_crypto_encrypt did not encrypt payload (retval={})",
        enc_out.retval
    );
    let dec_out = bpf.test_crypto(true, &enc_out.out_pkt, 1)?;
    anyhow::ensure!(
        dec_out.retval == 0 && &dec_out.out_pkt[42..] == plain_payload.as_slice(),
        "bpf_crypto_decrypt round-trip mismatch! (retval={})",
        dec_out.retval
    );
    let enc_bench = bpf.test_crypto(false, &plain_pkt, 1000)?;
    let dec_bench = bpf.test_crypto(true, &enc_out.out_pkt, 1000)?;
    let enc_gbps = (1280.0 * 8.0) / (enc_bench.duration_ns.max(1) as f64); // bits / ns = Gbps
    let dec_gbps = (1280.0 * 8.0) / (dec_bench.duration_ns.max(1) as f64);
    let hdr_c = bpf.arena.header();
    println!(
        "[10] Linux 7.x bpf_crypto In-Kernel AES-256-CBC (1280B payload): OK (round-trip verified, enc={} ns [{:.1} Gbps/core], dec={} ns [{:.1} Gbps/core], ops={}/{})",
        enc_bench.duration_ns,
        enc_gbps,
        dec_bench.duration_ns,
        dec_gbps,
        hdr_c.crypto_enc_ops,
        hdr_c.crypto_dec_ops
    );

    // 11. sk_lookup + BPF_MAP_TYPE_SOCKMAP transparent listener registration (isolated netns)
    let _ = Command::new("ip").args(["netns", "del", "core7testns"]).output();
    let ns_add = Command::new("ip")
        .args(["netns", "add", "core7testns"])
        .output()?;
    anyhow::ensure!(ns_add.status.success(), "ip netns add core7testns failed");
    let ns_file = std::fs::File::open("/var/run/netns/core7testns")?;
    let tproxy_lis = StdTcpListener::bind("127.0.0.1:0")?;
    bpf.register_listener(0, tproxy_lis.as_raw_fd())?;
    let sk_res = bpf.attach_sk_lookup(ns_file.as_raw_fd());
    bpf.detach_sk_lookup();
    drop(ns_file);
    let _ = Command::new("ip").args(["netns", "del", "core7testns"]).output();
    sk_res?;
    println!("[11] sk_lookup + BPF_MAP_TYPE_SOCKMAP + bpf_sk_assign (isolated netns): OK");

    println!("============================================================");
    println!(" ALL 11 LINUX 7.x NATIVE KERNEL CHECKS PASSED!");
    println!("============================================================");
    Ok(())
}

fn read_mem_total_mb() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.split_whitespace().next()?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

fn compute_worker_threads(
    cpus: usize,
    mem_total_mb: Option<u64>,
    env_override: Option<&str>,
) -> usize {
    if let Some(n) = env_override
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
    {
        return n.clamp(1, 32);
    }
    let cpus = cpus.max(1);
    match mem_total_mb {
        Some(mb) if mb < 1024 => cpus.min(2).max(1),
        Some(mb) if mb < 4096 => cpus.clamp(1, 4),
        _ => {
            if cpus <= 4 {
                cpus
            } else {
                (cpus / 2).clamp(4, 8)
            }
        }
    }
}

fn resolve_worker_threads() -> (usize, usize, Option<u64>) {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2);
    let mem_mb = read_mem_total_mb();
    let env_override = std::env::var("FLIT_WORKER_THREADS").ok();
    let workers = compute_worker_threads(cpus, mem_mb, env_override.as_deref());
    (workers, cpus, mem_mb)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn trim_glibc_heap() {
    unsafe extern "C" {
        fn malloc_trim(pad: usize) -> libc::c_int;
    }
    unsafe {
        let _ = malloc_trim(0);
    }
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn trim_glibc_heap() {}

#[cfg(unix)]
fn raise_nofile_rlimit(target: u64) {
    unsafe {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur) != 0 {
            return;
        }
        let target_rlim = target as libc::rlim_t;
        let desired_max = cur.rlim_max.max(target_rlim);
        if cur.rlim_cur < desired_max {
            let raised = libc::rlimit {
                rlim_cur: desired_max,
                rlim_max: desired_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &raised) == 0 {
                return;
            }
        }
        if cur.rlim_cur < cur.rlim_max {
            let fallback = libc::rlimit {
                rlim_cur: cur.rlim_max,
                rlim_max: cur.rlim_max,
            };
            let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &fallback);
        }
    }
}

#[cfg(not(unix))]
fn raise_nofile_rlimit(_target: u64) {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptErrorAction {
    RetryImmediate,
    Backoff(Duration),
    Fatal,
}

pub(crate) fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    #[cfg(unix)]
    if matches!(err.raw_os_error(), Some(libc::EBADF | libc::EINVAL)) {
        return AcceptErrorAction::Fatal;
    }
    match err.kind() {
        std::io::ErrorKind::Interrupted
        | std::io::ErrorKind::WouldBlock
        | std::io::ErrorKind::ConnectionAborted
        | std::io::ErrorKind::ConnectionReset
        | std::io::ErrorKind::TimedOut => AcceptErrorAction::RetryImmediate,
        std::io::ErrorKind::InvalidInput => AcceptErrorAction::Fatal,
        _ => AcceptErrorAction::Backoff(Duration::from_millis(50)),
    }
}

pub(crate) async fn accept_tcp_resilient(
    listener: &tokio::net::TcpListener,
    label: &str,
    last_warn: &mut Option<Instant>,
) -> std::io::Result<(tokio::net::TcpStream, SocketAddr)> {
    loop {
        match listener.accept().await {
            Ok(pair) => return Ok(pair),
            Err(err) => match classify_accept_error(&err) {
                AcceptErrorAction::RetryImmediate => continue,
                AcceptErrorAction::Backoff(delay) => {
                    let now = Instant::now();
                    if last_warn.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5)) {
                        eprintln!(
                            "flit-core {label} transient accept err (backoff {}ms): {err}",
                            delay.as_millis()
                        );
                        *last_warn = Some(now);
                    }
                    tokio::time::sleep(delay).await;
                }
                AcceptErrorAction::Fatal => return Err(err),
            },
        }
    }
}

fn main() -> Result<()> {
    raise_nofile_rlimit(1_048_576);
    let (workers, cpus, mem_mb) = resolve_worker_threads();
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .context("build flit-core tokio runtime")?
        .block_on(async_main(workers, cpus, mem_mb))
}

async fn async_main(workers: usize, cpus: usize, mem_mb: Option<u64>) -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("probe");

    match cmd {
        "check-config" => {
            let path = args.get(2).map(String::as_str).unwrap_or("/etc/flit/config.dae");
            honk_config::parser::parse_dae_config_file(path)
                .with_context(|| format!("parse {path}"))?;
            read_link_profile(PathBuf::from(path).as_path())?;
            println!("Flit configuration is valid");
            Ok(())
        }
        "export-cn-ip" => {
            let geoip_path = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("/var/lib/flit/geoip.dat");
            let out_path = args
                .get(3)
                .map(String::as_str)
                .context("export-cn-ip requires <geoip.dat> <out.txt>")?;
            let cidrs = geodata::load_geoip_v4_cidrs(PathBuf::from(geoip_path).as_path(), "cn")
                .with_context(|| format!("load geoip:cn from {geoip_path}"))?;
            let text = format_cn_cidrs(&cidrs);
            let target = PathBuf::from(out_path);
            if let Some(parent) = target.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = target.with_extension("txt.tmp");
            std::fs::write(&tmp, text.as_bytes())?;
            std::fs::rename(&tmp, &target)?;
            println!("Exported {} CN IPv4 CIDRs to {}", cidrs.len(), target.display());
            Ok(())
        }
        "probe" => {
            let caps = kernel7::probe();
            println!("{}", serde_json::to_string_pretty(&caps)?);
            Ok(())
        }
        "check-gateway-load" => {
            let _bpf = Core7Bpf::load_gateway(true)?;
            anyhow::ensure!(_bpf.has_exit_guard(), "Flit exit guard needs sched_process_exit in tracefs");
            println!("Flit gateway BPF object loaded successfully");
            Ok(())
        }
        "check-qdisc-load" => {
            let _qdisc = Core7Qdisc::load(true)?;
            println!("Flit qdisc registered successfully");
            Ok(())
        }
        "qdisc" => {
            match parse_qdisc_cli_args(&args[2..])? {
                QdiscCliCmd::Register { pin_dir, rate_ns } => {
                    Core7Qdisc::register_pinned(&pin_dir, rate_ns, true)?;
                    println!(
                        "Flit qdisc registered and pinned to {} (rate_ns_per_byte={rate_ns})",
                        pin_dir.display()
                    );
                }
                QdiscCliCmd::Unregister { pin_dir } => {
                    Core7Qdisc::unregister_pinned(&pin_dir)?;
                    println!("Flit qdisc unpinned from {}", pin_dir.display());
                }
                QdiscCliCmd::Stats { pin_dir } => {
                    let stats = Core7Qdisc::stats_pinned(&pin_dir)?;
                    println!("{}", serde_json::to_string(&stats)?);
                }
            }
            Ok(())
        }
        "selftest" => run_selftest(),
        "serve" => {
            let listen: SocketAddr = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("127.0.0.1:19526")
                .parse()?;
            let snap_path = PathBuf::from(
                args.get(3)
                    .map(String::as_str)
                    .unwrap_or("/var/lib/flit/state/core7_domain_registry.snapshot"),
            );
            let bpf = Arc::new(Core7Bpf::load(false)?);
            bpf.arena.arm_exit_guard(std::process::id());
            let arena_arc = Arc::new(unsafe { ArenaView::from_raw(bpf.arena.raw_ptr())? });
            let bridge = Arc::new(projection::ProjectionBridge::new(arena_arc, snap_path));
            let hydrated = bridge.hydrate();
            println!(
                "core7 projection bridge listening on {listen} (hydrated={hydrated}, exit_guard_pid={})",
                std::process::id()
            );
            let res = projection::serve(listen, bridge).await;
            drop(bpf);
            res
        }
        "proxy-socks" => {
            let listen: SocketAddr = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("127.0.0.1:19530")
                .parse()?;
            let cfg_path = PathBuf::from(
                args.get(3)
                    .map(String::as_str)
                    .unwrap_or("/etc/flit/config.dae"),
            );
            let preferred_node = args.get(4).map(String::as_str);
            activate_link_profile(&cfg_path)?;

            let bpf = Arc::new(Core7Bpf::load(false)?);
            bpf.arena.arm_exit_guard(std::process::id());
            let arena_arc = Arc::new(unsafe { ArenaView::from_raw(bpf.arena.raw_ptr())? });
            let ob = Arc::new(outbound::Core7Outbound::load_from_dae(
                &cfg_path,
                preferred_node,
            )?);
            let (_, aname, aproto) = ob.active_node();
            println!(
                "core7 proxy-socks listening on {listen} | node={} ({:?}) | mux_warm_carriers={} | total_nodes={} | bpf_arena=ACTIVE",
                aname, aproto, ob.mux_warm_carriers, ob.total_nodes()
            );
            let _ = ob.warm_carriers().await;
            println!("core7 Mux.Cool warm carriers ready");
            let _ = std::io::stdout().flush();
            let res = outbound::serve_socks5(listen, arena_arc, ob).await;
            drop(bpf);
            res
        }
        "bench-relay" => {
            let total_mb: u32 = args
                .get(2)
                .and_then(|s| s.parse().ok())
                .unwrap_or(1024);
            let chunk_kb: u32 = args
                .get(3)
                .and_then(|s| s.parse().ok())
                .unwrap_or(64);
            let bpf = Core7Bpf::load(false)?;
            bpf.arena.set_datapath_ready(true);
            sd_notify("READY=1");

            println!("============================================================");
            println!(" core7 M3 — 3-Way {} MiB TCP Proxy Relay Head-to-Head", total_mb);
            println!("   (client -> PROXY -> upstream, chunk={} KiB)", chunk_kb);
            println!("============================================================");

            // Warmup + Mode 0: Traditional epoll/poll + recv/send
            let ep = bpf.bench_proxy_relay(0, total_mb, chunk_kb)?;
            println!(
                "[M3-1a] Baseline poll/epoll userspace copy : {:.2} Gbps | wall={:.1} ms | proxy_CPU={:.1} ms ({:.1}%)",
                ep.throughput_gbps,
                ep.elapsed_us as f64 / 1000.0,
                ep.proxy_cpu_us as f64 / 1000.0,
                ep.cpu_pct
            );

            // Mode 1: Linux 7.x io_uring (SINGLE_ISSUER + DEFER_TASKRUN + SEND_ZC)
            let ur = bpf.bench_proxy_relay(1, total_mb, chunk_kb)?;
            let ur_cpu_delta = if ep.proxy_cpu_us > 0 {
                (1.0 - (ur.proxy_cpu_us as f64 / ep.proxy_cpu_us as f64)) * 100.0
            } else {
                0.0
            };
            println!(
                "[M3-1b] core7 io_uring (DEFER+SEND_ZC)     : {:.2} Gbps | wall={:.1} ms | proxy_CPU={:.1} ms ({:.1}%, CPU {:+.1}%)",
                ur.throughput_gbps,
                ur.elapsed_us as f64 / 1000.0,
                ur.proxy_cpu_us as f64 / 1000.0,
                ur.cpu_pct,
                -ur_cpu_delta
            );

            // Mode 2: Linux 7.x BPF_MAP_TYPE_SOCKHASH (sk_skb/stream_verdict) zero-userspace splice
            let sm = bpf.bench_proxy_relay(2, total_mb, chunk_kb)?;
            let sm_cpu_save = if ep.proxy_cpu_us > 0 {
                (1.0 - (sm.proxy_cpu_us as f64 / ep.proxy_cpu_us as f64)) * 100.0
            } else {
                0.0
            };
            let hdr = bpf.arena.header();
            println!(
                "[M3-1c] core7 BPF SOCKHASH kernel splice   : {:.2} Gbps | wall={:.1} ms | proxy_CPU={:.2} ms ({:.2}%, CPU saved={:.1}%) | bpf_pkts={} bpf_MiB={:.1}",
                sm.throughput_gbps,
                sm.elapsed_us as f64 / 1000.0,
                sm.proxy_cpu_us as f64 / 1000.0,
                sm.cpu_pct,
                sm_cpu_save,
                hdr.sockmap_redirect_pkts,
                hdr.sockmap_redirect_bytes as f64 / (1024.0 * 1024.0)
            );

            // Also smoke-verify Linux 7.x bpf_qdisc struct_ops registration
            let qdisc = Core7Qdisc::load(true)?;
            let qs = qdisc.stats()?;
            println!(
                "[M3-Q]  Linux 7.x bpf_qdisc (core7_prio struct_ops) register: OK (hi={}, med={}, lo={}, drop={}/{}/{})",
                qs.hi_enqueued, qs.med_enqueued, qs.lo_enqueued,
                qs.hi_dropped, qs.med_dropped, qs.lo_dropped
            );
            drop(qdisc);
            drop(bpf);
            Ok(())
        }
        "tproxy-gw" => {
            let gw_ns_name = args
                .get(2)
                .map(String::as_str)
                .unwrap_or("core7gw");
            let nk_ifname = args
                .get(3)
                .map(String::as_str)
                .unwrap_or("nk0_gw");
            let gw_ip: Ipv4Addr = args
                .get(4)
                .map(String::as_str)
                .unwrap_or("10.77.0.1")
                .parse()?;
            let cfg_path = PathBuf::from(
                args.get(5)
                    .map(String::as_str)
                    .unwrap_or("/etc/flit/config.dae"),
            );
            let preferred_node = args.get(6).map(String::as_str);

            let bpf = Arc::new(Core7Bpf::load(false)?);
            let qdisc = Arc::new(Core7Qdisc::load(false)?);
            bpf.arena.arm_exit_guard(std::process::id());
            bpf.arena.set_gw_ip4(gw_ip);
            bpf.arena.set_datapath_ready(true);
            sd_notify("READY=1");

            // Pre-populate L1 in-kernel UDP:53 DNS cache in bpf_arena (100% zero-copy!)
            let yt_ip = Ipv4Addr::new(142, 250, 72, 206);
            bpf.arena.upsert_dns_l1("www.youtube.com", yt_ip, 300, 0);
            bpf.arena.upsert_dns_l1("www.baidu.com", Ipv4Addr::new(180, 101, 51, 73), 300, 0);
            bpf.arena.upsert_dns_l1("www.google.com", Ipv4Addr::new(142, 250, 190, 68), 300, 0);
            bpf.arena.upsert_dns_l1("api.github.com", Ipv4Addr::new(140, 82, 114, 6), 300, 0);
            bpf.arena.upsert_projection(yt_ip, "www.youtube.com", CORE7_OUT_PROXY_BASE, 0, 0);

            // Enter isolated gateway netns briefly to create IP_TRANSPARENT listener,
            // attach SEC("sk_lookup") ONLY to gw_ns, and attach SEC("netkit/peer") to nk_ifname,
            // then return to host netns so outbound proxy dials go straight out WAN!
            let host_ns = std::fs::File::open("/proc/self/ns/net")?;
            let gw_ns_path = format!("/var/run/netns/{gw_ns_name}");
            let gw_ns = std::fs::File::open(&gw_ns_path)
                .with_context(|| format!("open {gw_ns_path}"))?;

            let tproxy_lis = unsafe {
                if libc::setns(gw_ns.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                    bail!("setns({gw_ns_path}) failed: {}", std::io::Error::last_os_error());
                }
                let res = (|| -> Result<StdTcpListener> {
                    let c_if = CString::new(nk_ifname)?;
                    let ifidx = libc::if_nametoindex(c_if.as_ptr()) as i32;
                    anyhow::ensure!(ifidx > 0, "if_nametoindex({nk_ifname}) failed in {gw_ns_name}");
                    bpf.attach_netkit_peer(ifidx)?;

                    let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                    anyhow::ensure!(fd >= 0, "socket() failed");
                    let one: libc::c_int = 1;
                    libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_REUSEADDR,
                        &one as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                    libc::setsockopt(
                        fd,
                        libc::SOL_IP,
                        libc::IP_TRANSPARENT,
                        &one as *const _ as *const libc::c_void,
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                    let mut sa: libc::sockaddr_in = std::mem::zeroed();
                    sa.sin_family = libc::AF_INET as u16;
                    sa.sin_addr.s_addr = 0; // INADDR_ANY
                    sa.sin_port = 19443u16.to_be();
                    if libc::bind(
                        fd,
                        &sa as *const _ as *const libc::sockaddr,
                        std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                    ) != 0
                    {
                        let e = std::io::Error::last_os_error();
                        libc::close(fd);
                        bail!("bind(0.0.0.0:19443) failed: {e}");
                    }
                    if libc::listen(fd, 1024) != 0 {
                        let e = std::io::Error::last_os_error();
                        libc::close(fd);
                        bail!("listen() failed: {e}");
                    }
                    bpf.register_listener(0, fd)?;
                    bpf.attach_sk_lookup(gw_ns.as_raw_fd())?;
                    Ok(StdTcpListener::from_raw_fd(fd))
                })();
                let _ = libc::setns(host_ns.as_raw_fd(), libc::CLONE_NEWNET);
                res?
            };

            let arena_arc = Arc::new(unsafe { ArenaView::from_raw(bpf.arena.raw_ptr())? });
            let ob = Arc::new(outbound::Core7Outbound::load_from_dae(
                &cfg_path,
                preferred_node,
            )?);
            let _ = ob.warm_carriers().await;

            // Spawn lightweight stats HTTP server on 127.0.0.1:19529 (host netns)
            let stats_arena = Arc::clone(&arena_arc);
            let stats_qdisc = Arc::clone(&qdisc);
            tokio::spawn(async move {
                if let Ok(slis) = tokio::net::TcpListener::bind("127.0.0.1:19529").await {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut last_warn = None;
                    while let Ok((mut s, _)) = accept_tcp_resilient(&slis, ":19529 stats", &mut last_warn).await {
                        let mut req_buf = [0u8; 2048];
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(250),
                            s.read(&mut req_buf),
                        )
                        .await;
                        let h = stats_arena.header();
                        let qs = stats_qdisc.stats().unwrap_or_default();
                        let body = format!(
                            "{{\"netkit_dns_l1_replies\":{},\"dns_l1_hits\":{},\"sk_lookup_assigns\":{},\"netkit_tx_pkts\":{},\"qdisc_hi_enq\":{},\"qdisc_med_enq\":{},\"qdisc_lo_enq\":{},\"qdisc_hi_drop\":{},\"qdisc_med_drop\":{},\"qdisc_lo_drop\":{}}}\n",
                            h.netkit_dns_l1_replies,
                            h.dns_l1_hits,
                            h.sk_lookup_assigns,
                            h.netkit_tx_pkts,
                            qs.hi_enqueued,
                            qs.med_enqueued,
                            qs.lo_enqueued,
                            qs.hi_dropped,
                            qs.med_dropped,
                            qs.lo_dropped
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.shutdown().await;
                    }
                }
            });

            let (_, aname, aproto) = ob.active_node();
            println!(
                "core7 tproxy-gw READY | gw_ns={gw_ns_name} if={nk_ifname} gw_ip={gw_ip} | node={} ({:?}) | L1_DNS=ON | sk_lookup=ON | core7_prio_qdisc=ON",
                aname, aproto
            );
            let _ = std::io::stdout().flush();

            let res = outbound::serve_transparent_sk_lookup(tproxy_lis, arena_arc, ob).await;
            drop(qdisc);
            drop(bpf);
            res
        }
        "cleanup-gateway-route" => gateway_route::GatewayRoute::cleanup_service(),
        "gateway" => {
            // Production Linux 7.x transparent gateway takeover:
            //   flit-core gateway <ingress_if> <ingress_ip> <config.dae> [preferred_node] [--egress-if <if>] [--egress-ip <ip>]
            let t_boot = Instant::now();
            let gw = parse_gateway_cli_args(&args[2..])?;
            let ingress_c = CString::new(gw.ingress_if.as_str())?;
            let ingress_ifidx = unsafe { libc::if_nametoindex(ingress_c.as_ptr()) as i32 };
            anyhow::ensure!(
                ingress_ifidx > 0,
                "ingress interface {} does not exist",
                gw.ingress_if
            );
            let egress_ifidx = if gw.egress_if == gw.ingress_if {
                ingress_ifidx
            } else {
                let egress_c = CString::new(gw.egress_if.as_str())?;
                let idx = unsafe { libc::if_nametoindex(egress_c.as_ptr()) as i32 };
                anyhow::ensure!(idx > 0, "egress interface {} does not exist", gw.egress_if);
                idx
            };
            let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
            let cfg_path = gw.config_path.clone();
            let preferred_node = gw.preferred_node.as_deref();
            eprintln!("Flit runtime workers: {workers} (cpus={cpus}, mem_mb={mem_mb:?})");
            activate_link_profile(&cfg_path)?;

            let t_bpf = Instant::now();
            let bpf = Arc::new(Core7Bpf::load_gateway(false)?);
            anyhow::ensure!(bpf.has_exit_guard(), "Flit exit guard needs sched_process_exit in tracefs");
            let bpf_ms = t_bpf.elapsed().as_secs_f64() * 1000.0;
            // 1. Arm 0.118ms SIGKILL bypass failsafe BEFORE touching any hook!
            bpf.arena.arm_exit_guard(std::process::id());
            bpf.arena.set_gw_ip4(gw.ingress_ip);
            bpf.arena.set_topology_mode(if gw.is_dual_interface() {
                arena::CORE7_TOPOLOGY_TRANSIT_PBR
            } else {
                arena::CORE7_TOPOLOGY_SINGLE_ARM
            });
            bpf.arena.set_tproxy_port_host(12345);
            bpf.add_bypass_ip4(gw.ingress_ip)?;
            if gw.egress_ip != gw.ingress_ip {
                bpf.add_bypass_ip4(gw.egress_ip)?;
            }
            for cn_dns_ip in outbound::BUILTIN_CN_DNS_IPS {
                let _ = bpf.add_bypass_ip4(cn_dns_ip);
            }
            let mut initial_features = arena::CORE7_FEAT_QUIC_REJECT | arena::CORE7_FEAT_PKT_QOS;
            let extras_path = cfg_path
                .parent()
                .map(|p| p.join("extras.json"))
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from("/run/flit/runtime/extras.json"));
            if let Ok(text) = std::fs::read_to_string(&extras_path)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&text)
            {
                if val.get("quic_reject").and_then(|v| v.as_bool()) == Some(false) {
                    initial_features &= !arena::CORE7_FEAT_QUIC_REJECT;
                }
                if val.get("pkt_qos").and_then(|v| v.as_bool()) == Some(false) {
                    initial_features &= !arena::CORE7_FEAT_PKT_QOS;
                }
            }
            let topology_path = cfg_path
                .parent()
                .map(|p| p.join("topology.json"))
                .filter(|p| p.exists())
                .unwrap_or_else(|| PathBuf::from("/run/flit/runtime/topology.json"));
            if let Ok(text) = std::fs::read_to_string(&topology_path)
                && topology_icmp_gate_enabled(&text)
            {
                initial_features |= arena::CORE7_FEAT_ICMP_GATE;
            }
            if outbound::sockmap_enabled() {
                bpf.attach_sockmap()?;
                initial_features |= arena::CORE7_FEAT_SOCKMAP;
            }
            bpf.arena.set_feature_flags(initial_features);

            // 2. Load geoip:cn into kernel BPF_MAP_TYPE_LPM_TRIE (~20ns direct bypass) & geosite:cn
            let t_geo = Instant::now();
            let cn_cidrs = Arc::new(
                geodata::load_geoip_v4_cidrs(
                    PathBuf::from("/var/lib/flit/geoip.dat").as_path(),
                    "cn",
                )
                .unwrap_or_default(),
            );
            let mut cn_loaded = 0usize;
            for c in cn_cidrs.iter() {
                if bpf.add_cn_cidr(c.ip, c.prefix).is_ok() {
                    cn_loaded += 1;
                }
            }
            // OxiDNS owns domain-based split routing; core7 classifies by geoip:cn CIDRs.
            let cn_domains = Arc::new(geodata::CnDomainMatcher::default());
            let geo_ms = t_geo.elapsed().as_secs_f64() * 1000.0;

            // 3. Load outbound config, bypass all literal proxy server IPs in kernel, apply persisted selection
            let mut ob_raw = outbound::Core7Outbound::load_gateway_config(&cfg_path, preferred_node).await?;
            for ip in ob_raw.proxy_server_ips_snapshot() {
                let _ = bpf.add_bypass_ip4(ip);
            }
            api::apply_persisted_proxy_selection(&ob_raw);
            ob_raw.auto_select_alive().await;
            let ob = Arc::new(ob_raw);
            bpf.arena.set_userspace_policy(ob.userspace_policy());
            trim_glibc_heap();

            // 3b. Asynchronously resolve domain-based proxy node hosts (e.g. node-a.example.com, node-b.example.org)
            // and add their IPv4s to core7_bypass_ip4_map + outbound resolved IP table so OxiDNS DoH is
            // 100% decoupled from proxy tunnel and bpf_sock_destroy always knows every node's IP!
            // Retry with short backoff when boot collides with OxiDNS startup instead of waiting 600s.
            let bypass_bpf = Arc::clone(&bpf);
            let bypass_ob = Arc::clone(&ob);
            tokio::spawn(async move {
                let mut retry_delay_s = 2u64;
                loop {
                    let bypass_hosts: Vec<_> = bypass_ob
                        .candidate_nodes_snapshot()
                        .into_iter()
                        .filter(|(_, _, _, h, _)| h.parse::<Ipv4Addr>().is_err())
                        .map(|(id, _, _, host, _)| (id, host))
                        .collect();
                    let mut unresolved = 0usize;
                    for (node_id, host) in &bypass_hosts {
                        let mut found = false;
                        if let Ok(Ok(addrs)) = tokio::time::timeout(
                            Duration::from_secs(3),
                            tokio::net::lookup_host((host.trim_matches(['[', ']']), 0)),
                        )
                        .await
                        {
                            for addr in addrs {
                                if let std::net::IpAddr::V4(v4) = addr.ip() {
                                    let _ = bypass_bpf.add_bypass_ip4(v4);
                                    bypass_ob.record_resolved_ip(*node_id, v4);
                                    found = true;
                                }
                            }
                        }
                        if !found {
                            unresolved += 1;
                        }
                    }
                    if unresolved > 0 {
                        tokio::time::sleep(Duration::from_secs(retry_delay_s)).await;
                        retry_delay_s = (retry_delay_s * 2).min(15);
                    } else {
                        retry_delay_s = 2;
                        tokio::time::sleep(Duration::from_secs(600)).await;
                    }
                }
            });

            // 4. Hydrate 168h DomainRegistry snapshot into bpf_arena + start live OxiDNS :9526 bridge
            let arena_arc = Arc::new(unsafe { ArenaView::from_raw(bpf.arena.raw_ptr())? });
            bpf.arena.set_routing_mode(crate::arena::CORE7_ROUTE_MODE_RULE);
            if datapath::uring_relay::Core7UringPool::enabled() {
                eprintln!("flit-core: io_uring relay: enabled (FLIT_ENABLE_URING=1)");
                match datapath::uring_relay::Core7UringPool::new(
                    workers,
                    mem_mb,
                    Some(Arc::clone(&arena_arc)),
                ) {
                    Ok(pool) => {
                        eprintln!(
                            "flit-core io_uring pool ACTIVE: shards={} flags={:#x} registered={} pbuf={}",
                            pool.shard_count(),
                            pool.flags_used(),
                            pool.bufs_registered(),
                            pool.pbuf_enabled()
                        );
                        ob.set_uring_pool(pool);
                        bpf.arena.set_feature_bit(arena::CORE7_FEAT_URING_RELAY, true);
                        bpf.arena.mark_datapath_attached(arena::CORE7_ACTIVE_URING);
                    }
                    Err(err) => {
                        eprintln!(
                            "flit-core: warn: Core7UringPool init failed, falling back to Tokio copy: {err:#}"
                        );
                    }
                }
            } else if std::env::var("FLIT_DISABLE_URING").as_deref() == Ok("1") {
                eprintln!("flit-core: io_uring relay: disabled (FLIT_DISABLE_URING=1)");
            } else {
                eprintln!("flit-core: io_uring relay: disabled (default)");
            }
            let snap_path = PathBuf::from("/var/lib/flit/state/core7_domain_registry.snapshot");
            let hint_ob = Arc::clone(&ob);
            let bridge = Arc::new(
                projection::ProjectionBridge::new(Arc::clone(&arena_arc), snap_path)
                    .with_cn_cidrs(Arc::clone(&cn_cidrs))
                    .with_on_overseas_projection(move || hint_ob.hint_overseas_activity()),
            );
            let hydrated = bridge.hydrate();
            let bridge_srv = Arc::clone(&bridge);
            tokio::spawn(async move {
                if let Err(e) =
                    projection::serve("127.0.0.1:9526".parse().unwrap(), bridge_srv).await
                {
                    eprintln!("core7 :9526 projection err: {e:#}");
                }
            });
            let uds_bridge = Arc::clone(&bridge);
            let uds_path = std::env::var_os("FLIT_PROJECTION_UDS")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(contracts::PROJECTION_UDS_DEFAULT_PATH));
            tokio::spawn(async move {
                if let Err(e) = projection::serve_uds(uds_path.clone(), uds_bridge).await {
                    eprintln!("core7 UDS projection ({}) err: {e:#}", uds_path.display());
                }
            });

            let initial_policy = api::load_persisted_protection_policy();
            if let Err(err) = datapath::protection::apply_protection_policy(&bpf.arena, &initial_policy) {
                eprintln!("core7 protection policy apply warning: {err:#}");
            }
            match datapath::protection::merge_protection_qos_tiers(
                ob.userspace_policy(),
                &initial_policy,
            ) {
                Ok(merged) => {
                    if let Err(err) = bpf.arena.apply_fast_path_plan(&merged) {
                        eprintln!("core7 protection qos_tier apply warning: {err:#}");
                    }
                }
                Err(err) => eprintln!("core7 protection qos_tier merge warning: {err:#}"),
            }
            bridge.set_strict_dns_scopes(api::strict_dns_scopes_from_policy(&initial_policy));
            let diagnostics = Arc::new(diagnostics::SharedDiagnosticsEngine::new());

            // 5. Start honkd / flit-panel wire-compatible Control Plane API on 127.0.0.1:9527
            let mut cfg_files = flit_config::ConfigFiles::open(&cfg_path)?;
            if flit_config::supervisor::is_available() {
                let sock = flit_config::supervisor::socket_path();
                cfg_files = cfg_files.with_seal_hook(Arc::new(move || {
                    flit_config::supervisor::call(&sock, "vault.seal", serde_json::json!({}))
                        .map(|_| ())
                        .map_err(|_| flit_config::EditError::Storage)
                }));
            }
            let cp = api::ControlPlane::new(
                Arc::clone(&ob),
                Some(Arc::clone(&bpf)),
                Arc::clone(&arena_arc),
                Arc::new(cfg_files),
                Arc::clone(&bridge),
                Arc::clone(&diagnostics),
                initial_policy,
            );
            cp.start_health_prober();
            let cp_srv = Arc::clone(&cp);
            tokio::spawn(async move {
                if let Err(e) = api::serve("127.0.0.1:9527".parse().unwrap(), cp_srv).await {
                    eprintln!("core7 :9527 api err: {e:#}");
                }
            });

            // 5a. Monotonic protection heartbeat (500ms) + DNS temporary override eviction (5s) + idle heap trim (30s).
            let hb_arena = Arc::clone(&arena_arc);
            let hb_bridge = Arc::clone(&bridge);
            let hb_ob = Arc::clone(&ob);
            let hb_task = tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_millis(500));
                let mut n = 0u64;
                let mut saw_peak = false;
                let mut last_trimmed_total = 0u64;
                let mut degraded_ticks = 0u8;
                loop {
                    tick.tick().await;
                    datapath::protection::touch_heartbeat(&hb_arena);
                    if !hb_ob.is_manual_pinned() {
                        let (active_id, server_ips) = hb_ob.active_node_server_ips();
                        let summary = hb_arena.active_node_carrier_summary(
                            &server_ips,
                            projection::monotonic_now_ns(),
                            3_000_000_000,
                        );
                        if summary.active >= 2
                            && summary.degraded >= 2
                            && summary.degraded * 4 >= summary.active * 3
                        {
                            degraded_ticks = degraded_ticks.saturating_add(1);
                            if degraded_ticks >= 3 {
                                if hb_ob.failover_from_degraded(active_id).is_some() {
                                    hb_arena.inc_carrier_degraded_evictions();
                                }
                                degraded_ticks = 0;
                            }
                        } else {
                            degraded_ticks = 0;
                        }
                    } else {
                        degraded_ticks = 0;
                    }
                    let (_, _, active, total) = hb_ob.traffic_snapshot();
                    if active >= 64 {
                        saw_peak = true;
                    }
                    n += 1;
                    if n % 10 == 0 {
                        sd_notify("WATCHDOG=1");
                        hb_bridge.evict_expired_overrides();
                    }
                    if n % 60 == 0 {
                        hb_ob.current_generation().reap_idle_resources();
                        if active <= 4
                            && (saw_peak || total.saturating_sub(last_trimmed_total) >= 500)
                        {
                            hb_ob.connections.shrink_idle();
                            trim_glibc_heap();
                            saw_peak = false;
                            last_trimmed_total = total;
                        }
                    }
                }
            });

            // 6. Start live stats endpoint on 127.0.0.1:19529/stats
            let stats_arena = Arc::clone(&arena_arc);
            let stats_ob = Arc::clone(&ob);
            tokio::spawn(async move {
                if let Ok(slis) = tokio::net::TcpListener::bind("127.0.0.1:19529").await {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut last_warn = None;
                    while let Ok((mut s, _)) = accept_tcp_resilient(&slis, ":19529 stats", &mut last_warn).await {
                        let mut req_buf = [0u8; 2048];
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(250),
                            s.read(&mut req_buf),
                        )
                        .await;
                        let h = stats_arena.header();
                        let (_, aname, _) = stats_ob.active_node();
                        let (tx, rx, ac, tc) = stats_ob.traffic_snapshot();
                        let (wp_floor, wp_live, wp_idle, wp_busy, wp_rotations, wp_mode, wp_rtt_ms) =
                            stats_ob.warm_pool_snapshot();
                        let wp_rtt_json = match wp_rtt_ms {
                            Some(ms) => ms.to_string(),
                            None => "null".to_string(),
                        };
                        let uring_pool = stats_ob.uring_pool();
                        let (uring_enabled, uring_shards, uring_snap) = match uring_pool.as_ref() {
                            Some(p) if p.is_available() => {
                                (true, p.shard_count(), Some(p.metrics_snapshot()))
                            }
                            _ => (false, 0, None),
                        };
                        let (
                            uring_pbuf_total,
                            uring_pbuf_inflight,
                            uring_pbuf_enobufs,
                            uring_fallback_sends,
                            uring_active_conns_json,
                        ) = match uring_snap {
                            Some(m) => {
                                let arr = m
                                    .active_conns_per_shard
                                    .iter()
                                    .map(|v| v.to_string())
                                    .collect::<Vec<_>>()
                                    .join(",");
                                (
                                    m.pbuf_bufs_total,
                                    m.pbuf_bufs_inflight,
                                    m.pbuf_enobufs,
                                    m.fallback_sends,
                                    format!("[{arr}]"),
                                )
                            }
                            None => (0, 0, 0, 0, "[]".to_string()),
                        };
                        let body = format!(
                            "{{\"active_node\":\"{}\",\"datapath_ready\":{},\"tx_bytes\":{},\"rx_bytes\":{},\"active_conns\":{},\"total_conns\":{},\"warm_pool\":{{\"floor\":{},\"live\":{},\"idle\":{},\"busy\":{},\"rotations\":{},\"ewma_rtt_ms\":{},\"mode\":\"{}\"}},\"cgroup_direct_bypasses\":{},\"cgroup_proxy_redirects\":{},\"cn_lpm_hits\":{},\"proj_hits\":{},\"dns_l1_hits\":{},\"netkit_dns_l1_replies\":{},\"lan_tproxy_marks\":{},\"sk_lookup_assigns\":{},\"sockmap_redirect_pkts\":{},\"sockmap_redirect_bytes\":{},\"sock_destroyed_count\":{},\"feature_flags\":{},\"ebpf_datapath_flags\":{},\"routing_mode\":{},\"quic_icmp_rejects\":{},\"nf_quic_drops\":{},\"egress_qos_hi_pkts\":{},\"carrier_retrans_events\":{},\"carrier_degraded_evictions\":{},\"uring_zc_tx_bytes\":{},\"uring_zc_sends\":{},\"uring_regular_sends\":{},\"uring_rx_bytes\":{},\"uring_enabled\":{},\"uring_shards\":{},\"uring_pbuf_bufs_total\":{},\"uring_pbuf_bufs_inflight\":{},\"uring_pbuf_enobufs\":{},\"uring_fallback_sends\":{},\"uring_active_conns_per_shard\":{},\"control_generation\":{},\"topology_mode\":{},\"qdisc_mode\":{},\"udp_batch_rx_pkts\":{},\"udp_batch_tx_pkts\":{},\"udp_fastpath_direct_pkts\":{},\"udp_fastpath_proxy_pkts\":{},\"udp_trunc_drops\":{}}}\n",
                            aname,
                            h.datapath_ready,
                            tx,
                            rx,
                            ac,
                            tc,
                            wp_floor,
                            wp_live,
                            wp_idle,
                            wp_busy,
                            wp_rotations,
                            wp_rtt_json,
                            wp_mode,
                            h.cgroup_direct_bypasses,
                            h.cgroup_proxy_redirects,
                            h.cn_lpm_hits,
                            h.proj_hits,
                            h.dns_l1_hits,
                            h.netkit_dns_l1_replies,
                            h.lan_tproxy_marks,
                            h.sk_lookup_assigns,
                            h.sockmap_redirect_pkts,
                            h.sockmap_redirect_bytes,
                            h.sock_destroyed_count,
                            h.feature_flags,
                            h.ebpf_datapath_flags,
                            h.routing_mode,
                            h.quic_icmp_rejects,
                            h.nf_quic_drops,
                            h.egress_qos_hi_pkts,
                            h.carrier_retrans_events,
                            h.carrier_degraded_evictions,
                            h.uring_zc_tx_bytes,
                            h.uring_zc_sends,
                            h.uring_regular_sends,
                            h.uring_rx_bytes,
                            uring_enabled,
                            uring_shards,
                            uring_pbuf_total,
                            uring_pbuf_inflight,
                            uring_pbuf_enobufs,
                            uring_fallback_sends,
                            uring_active_conns_json,
                            h.control_generation,
                            h.topology_mode,
                            h.qdisc_mode,
                            h.udp_batch_rx_pkts,
                            h.udp_batch_tx_pkts,
                            h.udp_fastpath_direct_pkts,
                            h.udp_fastpath_proxy_pkts,
                            crate::datapath::udp_batch::total_trunc_drops()
                        );
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes()).await;
                        let _ = s.shutdown().await;
                    }
                }
            });

            let lan_v4 = (
                transparent::tcp_listener("0.0.0.0:12346".parse()?)?,
                transparent::udp_listener("0.0.0.0:12346".parse()?)?,
            );
            bpf.arena.set_gateway_netns_cookie(transparent::netns_cookie(&lan_v4.0)?);
            let lan_v6 = match transparent::tcp_listener("[::]:12346".parse()?) {
                Ok(tcp) => Some((tcp, transparent::udp_listener("[::]:12346".parse()?)?)),
                Err(err) if matches!(err.raw_os_error(), Some(libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)) => None,
                Err(err) => return Err(err).context("bind IPv6 gateway TCP listener"),
            };
            bpf.register_listener(0, lan_v4.0.as_raw_fd())?;
            bpf.register_listener(1, lan_v4.1.as_raw_fd())?;
            if let Some((tcp, udp)) = &lan_v6 {
                bpf.register_listener(2, tcp.as_raw_fd())?;
                bpf.register_listener(3, udp.as_raw_fd())?;
            }

            let routes = gateway_route::GatewayRoute::install("-4")?;
            let routes_v6 = lan_v6.as_ref().map(|_| gateway_route::GatewayRoute::install("-6")).transpose()?;

            let lan_bpf = Arc::clone(&bpf);
            let lan_ob = Arc::clone(&ob);
            let lan_cn = Arc::clone(&cn_domains);
            let lan_proj = Arc::clone(&bridge);
            let mut lan_task = tokio::spawn(async move {
                let serve = |(tcp, udp)| {
                    let tcp = outbound::serve_lan_transparent(tcp, lan_bpf.clone(), lan_ob.clone(), lan_cn.clone(), lan_proj.clone());
                    let udp = outbound::serve_lan_udp_transparent(udp, lan_bpf.clone(), lan_ob.clone(), lan_proj.clone());
                    async move { tokio::select! { result = tcp => result, result = udp => result } }
                };
                let v4 = serve(lan_v4);
                if let Some(v6) = lan_v6 {
                    tokio::select! { result = v4 => result, result = serve(v6) => result }
                } else {
                    v4.await
                }
            });

            // 8. Bind host transparent listener BEFORE attaching cgroup/connect4!
            let host_bpf = Arc::clone(&bpf);
            let host_ob = Arc::clone(&ob);
            let host_cn = Arc::clone(&cn_domains);
            let host_proj = Arc::clone(&bridge);
            let mut host_task = tokio::spawn(async move {
                outbound::serve_host_cgroup_tproxy(
                    "127.0.0.1:12345".parse().unwrap(),
                    host_bpf,
                    host_ob,
                    host_cn,
                    host_proj,
                )
                .await
            });
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Only LAN SYNs admitted by TCX enter the gateway socket lookup hook.
            let gateway_ns = std::fs::File::open("/proc/self/ns/net")?;
            match bpf.attach_sk_lookup(gateway_ns.as_raw_fd()) {
                Ok(()) => bpf.arena.enable_gateway_sk_lookup(),
                Err(err) => eprintln!("flit-core: scoped sk_lookup unavailable; TCX will assign LAN sockets: {err:#}"),
            }

            // TCX ingress attaches on ingress_if; TCX egress QoS attaches on egress_if.
            let tcx_pin_path = std::env::var_os("FLIT_BPF_TCX_PIN_PATH")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(contracts::BPF_TCX_PIN_DEFAULT_PATH));
            let tcx_pinned = bpf.attach_netkit_peer_pinned(ingress_ifidx, &tcx_pin_path)?;
            bpf.attach_egress_qos(egress_ifidx)?;
            if ingress_ifidx != egress_ifidx {
                bpf.attach_lan_egress(ingress_ifidx)?;
            }
            if let Err(err) = bpf.attach_nf_quic_guard() {
                eprintln!("flit-core: warn: attach_nf_quic_guard skipped/failed: {err:#}");
            }
            let cg_file = std::fs::File::open("/sys/fs/cgroup")?;
            bpf.attach_cgroup(cg_file.as_raw_fd())?;
            bpf.arena.set_datapath_ready(true);
            sd_notify("READY=1");

            // Warm carriers AFTER cgroup sockops + datapath_ready are active so every
            // prewarmed carrier socket is tracked in bpf_arena->carriers[].
            let warm_ob = Arc::clone(&ob);
            tokio::spawn(async move {
                warm_ob.warm_carriers_with_retry().await;
            });

            let (_, aname, aproto) = ob.active_node();
            println!(
                "flit-core GATEWAY ACTIVE in {:.1} ms (bpf={:.1}ms, geo={:.1}ms) | if={}(idx={}) gw={} egress={}(idx={}) egress_ip={} | node={} ({:?}, warm={}) | geoip_cn={} CIDRs geosite_cn={} | hydrated={} | :9526=ON :9527=ON | LAN TCX=TCP+UDP(pinned={tcx_pinned}) | exit_guard=ARMED",
                t_boot.elapsed().as_secs_f64() * 1000.0,
                bpf_ms,
                geo_ms,
                gw.ingress_if,
                ingress_ifidx,
                gw.ingress_ip,
                gw.egress_if,
                egress_ifidx,
                gw.egress_ip,
                aname,
                aproto,
                ob.mux_warm_carriers,
                cn_loaded,
                cn_domains.len(),
                hydrated
            );
            let _ = std::io::stdout().flush();

            let outcome = tokio::select! {
                _ = terminate.recv() => Ok(()),
                result = tokio::signal::ctrl_c() => result.context("wait for interrupt"),
                result = &mut lan_task => result.context("LAN listener task").and_then(|result| result),
                result = &mut host_task => result.context("local listener task").and_then(|result| result),
            };
            bpf.arena.set_datapath_ready(false);
            sd_notify("STOPPING=1");
            hb_task.abort();
            lan_task.abort();
            host_task.abort();
            drop(routes_v6);
            drop(routes);
            outcome
        }
        other => {
            eprintln!(
                "Usage: flit-core probe | selftest | check-gateway-load | check-qdisc-load | qdisc <register|unregister|stats> --pin-dir <dir> [--rate-ns <u64>] | check-config [config.dae] | gateway <ingress-if> <ingress-ipv4> [config.dae] [node] [--egress-if <if>] [--egress-ip <ip>] | serve [addr] [snapshot] | proxy-socks [addr] [config.dae] [node]"
            );
            bail!("unknown subcommand: {other}");
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GatewayCliArgs {
    ingress_if: String,
    ingress_ip: Ipv4Addr,
    config_path: PathBuf,
    preferred_node: Option<String>,
    egress_if: String,
    egress_ip: Ipv4Addr,
}

impl GatewayCliArgs {
    fn is_dual_interface(&self) -> bool {
        self.egress_if != self.ingress_if || self.egress_ip != self.ingress_ip
    }
}

fn topology_icmp_gate_enabled(raw: &str) -> bool {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    val.get("mode").and_then(|v| v.as_str()) == Some("transit_pbr")
        && val.get("icmp_gate_on_unhealthy").and_then(|v| v.as_bool()) == Some(true)
}

fn parse_gateway_cli_args(args: &[String]) -> Result<GatewayCliArgs> {
    let ingress_if = args
        .first()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && !s.starts_with('-'))
        .context("gateway requires an ingress interface")?
        .to_string();
    let ingress_ip: Ipv4Addr = args
        .get(1)
        .map(String::as_str)
        .context("gateway requires the ingress gateway IPv4 address")?
        .parse()
        .context("invalid ingress gateway IPv4 address")?;

    let mut config_path: Option<PathBuf> = None;
    let mut preferred_node: Option<String> = None;
    let mut egress_if: Option<String> = None;
    let mut egress_ip: Option<Ipv4Addr> = None;

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--egress-if" => {
                if egress_if.is_some() {
                    bail!("duplicate --egress-if flag");
                }
                let val = args
                    .get(i + 1)
                    .map(String::as_str)
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .context("--egress-if requires an interface name")?;
                egress_if = Some(val.to_string());
                i += 2;
            }
            "--egress-ip" => {
                if egress_ip.is_some() {
                    bail!("duplicate --egress-ip flag");
                }
                let val = args
                    .get(i + 1)
                    .map(String::as_str)
                    .filter(|s| !s.is_empty() && !s.starts_with('-'))
                    .context("--egress-ip requires an IPv4 address")?;
                let ip: Ipv4Addr = val
                    .parse()
                    .with_context(|| format!("invalid --egress-ip value: {val}"))?;
                egress_ip = Some(ip);
                i += 2;
            }
            flag if flag.starts_with('-') => {
                bail!("unknown gateway flag: {flag}");
            }
            pos => {
                if config_path.is_none() {
                    if pos.is_empty() {
                        bail!("gateway config path must not be empty");
                    }
                    config_path = Some(PathBuf::from(pos));
                } else if preferred_node.is_none() {
                    if !pos.is_empty() {
                        preferred_node = Some(pos.to_string());
                    }
                } else {
                    bail!("unexpected gateway argument: {pos}");
                }
                i += 1;
            }
        }
    }

    Ok(GatewayCliArgs {
        egress_if: egress_if.unwrap_or_else(|| ingress_if.clone()),
        egress_ip: egress_ip.unwrap_or(ingress_ip),
        ingress_if,
        ingress_ip,
        config_path: config_path.unwrap_or_else(|| PathBuf::from("/etc/flit/config.dae")),
        preferred_node,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum QdiscCliCmd {
    Register { pin_dir: PathBuf, rate_ns: u64 },
    Unregister { pin_dir: PathBuf },
    Stats { pin_dir: PathBuf },
}

fn parse_qdisc_cli_args(args: &[String]) -> Result<QdiscCliCmd> {
    let sub = args
        .first()
        .map(String::as_str)
        .context("qdisc requires subcommand: register | unregister | stats")?;
    if !matches!(sub, "register" | "unregister" | "stats") {
        bail!("unknown qdisc subcommand: {sub}");
    }

    let mut pin_dir: Option<PathBuf> = None;
    let mut rate_ns: Option<u64> = None;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--pin-dir" => {
                if pin_dir.is_some() {
                    bail!("duplicate --pin-dir flag");
                }
                let val = args.get(i + 1).context("--pin-dir requires a path")?;
                if !val.starts_with('/') {
                    bail!("--pin-dir must be an absolute path");
                }
                let trimmed = val.trim_end_matches('/');
                if trimmed.is_empty() {
                    bail!("--pin-dir must not be /");
                }
                if trimmed.split('/').any(|comp| comp == "..") {
                    bail!("--pin-dir must not contain '..' traversal segments");
                }
                pin_dir = Some(PathBuf::from(val));
                i += 2;
            }
            "--rate-ns" => {
                if sub != "register" {
                    bail!("--rate-ns is only valid for qdisc register");
                }
                if rate_ns.is_some() {
                    bail!("duplicate --rate-ns flag");
                }
                let val = args.get(i + 1).context("--rate-ns requires a u64 value")?;
                rate_ns = Some(
                    val.parse::<u64>()
                        .with_context(|| format!("invalid --rate-ns value: {val}"))?,
                );
                i += 2;
            }
            other => bail!("unexpected qdisc argument: {other}"),
        }
    }

    let pin_dir = pin_dir.context("qdisc command requires --pin-dir <dir>")?;
    match sub {
        "register" => Ok(QdiscCliCmd::Register {
            pin_dir,
            rate_ns: rate_ns.unwrap_or(0),
        }),
        "unregister" => Ok(QdiscCliCmd::Unregister { pin_dir }),
        "stats" => Ok(QdiscCliCmd::Stats { pin_dir }),
        _ => unreachable!(),
    }
}

fn read_link_profile(config: &std::path::Path) -> Result<crate::outbound::ProxyTcpProfile> {
    use crate::outbound::ProxyTcpProfile;

    let path = config.with_file_name("link-profile");
    match std::fs::read_to_string(&path) {
        Ok(contents) => match contents.trim() {
            "" | "de-gwd" => Ok(ProxyTcpProfile::LossTolerant),
            "configured" => Ok(ProxyTcpProfile::Configured),
            _ => bail!("{} must contain configured or de-gwd", path.display()),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(ProxyTcpProfile::LossTolerant),
        Err(err) => Err(err).with_context(|| format!("read {}", path.display())),
    }
}

fn format_cn_cidrs(cidrs: &[geodata::Ipv4Cidr]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(cidrs.len() * 18);
    for c in cidrs {
        let _ = writeln!(out, "{}/{}", c.ip, c.prefix);
    }
    out
}

fn activate_link_profile(config: &std::path::Path) -> Result<()> {
    let profile = read_link_profile(config)?;
    crate::outbound::init_proxy_tcp_profile(profile)?;
    println!("Flit proxy TCP profile: {profile:?}");
    Ok(())
}

fn sd_notify(state: &str) -> bool {
    let Some(socket_path) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    sd_notify_to(&socket_path, state)
}

fn sd_notify_to(socket_path: &std::ffi::OsStr, state: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;

    let bytes = socket_path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    let _ = sock.set_nonblocking(true);
    #[cfg(target_os = "linux")]
    if bytes[0] == b'@' {
        use std::os::linux::net::SocketAddrExt;
        let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(&bytes[1..]) else {
            return false;
        };
        return sock.send_to_addr(state.as_bytes(), &addr).is_ok();
    }
    sock.send_to(state.as_bytes(), std::path::Path::new(socket_path))
        .is_ok()
}

#[cfg(test)]
mod link_profile_tests {
    use super::read_link_profile;
    use crate::outbound::ProxyTcpProfile;

    #[test]
    fn read_link_profile_defaults_to_loss_tolerant_and_honors_explicit_values() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config.dae");
        let lp = dir.path().join("link-profile");

        assert_eq!(read_link_profile(&cfg).unwrap(), ProxyTcpProfile::LossTolerant);

        std::fs::write(&lp, "\n").unwrap();
        assert_eq!(read_link_profile(&cfg).unwrap(), ProxyTcpProfile::LossTolerant);

        std::fs::write(&lp, "de-gwd\n").unwrap();
        assert_eq!(read_link_profile(&cfg).unwrap(), ProxyTcpProfile::LossTolerant);

        std::fs::write(&lp, "configured\n").unwrap();
        assert_eq!(read_link_profile(&cfg).unwrap(), ProxyTcpProfile::Configured);

        std::fs::write(&lp, "unknown-mode\n").unwrap();
        assert!(read_link_profile(&cfg).is_err());
    }
}

#[cfg(test)]
mod runtime_tuning_tests {
    use super::compute_worker_threads;

    #[test]
    fn scales_worker_threads_by_hardware_and_honors_override() {
        assert_eq!(compute_worker_threads(4, Some(512), None), 2);
        assert_eq!(compute_worker_threads(1, Some(512), None), 1);
        assert_eq!(compute_worker_threads(8, Some(2048), None), 4);
        assert_eq!(compute_worker_threads(12, Some(16384), None), 6);
        assert_eq!(compute_worker_threads(4, Some(16384), None), 4);
        assert_eq!(compute_worker_threads(32, Some(65536), None), 8);
        assert_eq!(compute_worker_threads(12, Some(16384), Some("3")), 3);
        assert_eq!(compute_worker_threads(12, Some(16384), Some("0")), 6);
        assert_eq!(compute_worker_threads(12, Some(16384), Some("abc")), 6);
    }

    #[test]
    fn formats_cn_cidrs_for_oxidns_ip_set() {
        let cidrs = [
            super::geodata::Ipv4Cidr {
                ip: std::net::Ipv4Addr::new(1, 0, 1, 0),
                prefix: 24,
            },
            super::geodata::Ipv4Cidr {
                ip: std::net::Ipv4Addr::new(223, 5, 5, 0),
                prefix: 24,
            },
        ];
        assert_eq!(super::format_cn_cidrs(&cidrs), "1.0.1.0/24\n223.5.5.0/24\n");
    }
}

#[cfg(test)]
mod sd_notify_tests {
    use super::sd_notify_to;
    use std::ffi::OsStr;
    use std::os::unix::net::UnixDatagram;

    #[test]
    fn delivers_ready_watchdog_stopping_and_handles_missing_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("notify.sock");
        let rx = UnixDatagram::bind(&sock_path).unwrap();
        rx.set_nonblocking(false).unwrap();

        for msg in ["READY=1", "WATCHDOG=1", "STOPPING=1"] {
            assert!(sd_notify_to(sock_path.as_os_str(), msg));
            let mut buf = [0u8; 64];
            let len = rx.recv(&mut buf).unwrap();
            assert_eq!(std::str::from_utf8(&buf[..len]).unwrap(), msg);
        }

        assert!(!sd_notify_to(OsStr::new(""), "READY=1"));
        assert!(!sd_notify_to(
            dir.path().join("missing.sock").as_os_str(),
            "READY=1"
        ));
    }
}

#[cfg(test)]
mod qdisc_cli_tests {
    use super::{QdiscCliCmd, parse_qdisc_cli_args};
    use std::path::PathBuf;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn qdisc_cli_parses_register_unregister_and_stats() {
        assert_eq!(
            parse_qdisc_cli_args(&args(&[
                "register",
                "--pin-dir",
                "/sys/fs/bpf/flit_qdisc",
                "--rate-ns",
                "80",
            ]))
            .unwrap(),
            QdiscCliCmd::Register {
                pin_dir: PathBuf::from("/sys/fs/bpf/flit_qdisc"),
                rate_ns: 80,
            }
        );
        assert_eq!(
            parse_qdisc_cli_args(&args(&["register", "--pin-dir", "/sys/fs/bpf/flit_qdisc"]))
                .unwrap(),
            QdiscCliCmd::Register {
                pin_dir: PathBuf::from("/sys/fs/bpf/flit_qdisc"),
                rate_ns: 0,
            }
        );
        assert_eq!(
            parse_qdisc_cli_args(&args(&[
                "register",
                "--rate-ns",
                "120",
                "--pin-dir",
                "/sys/fs/bpf/flit_qdisc",
            ]))
            .unwrap(),
            QdiscCliCmd::Register {
                pin_dir: PathBuf::from("/sys/fs/bpf/flit_qdisc"),
                rate_ns: 120,
            }
        );
        assert_eq!(
            parse_qdisc_cli_args(&args(&["unregister", "--pin-dir", "/sys/fs/bpf/flit_qdisc"]))
                .unwrap(),
            QdiscCliCmd::Unregister {
                pin_dir: PathBuf::from("/sys/fs/bpf/flit_qdisc"),
            }
        );
        assert_eq!(
            parse_qdisc_cli_args(&args(&["stats", "--pin-dir", "/sys/fs/bpf/flit_qdisc"]))
                .unwrap(),
            QdiscCliCmd::Stats {
                pin_dir: PathBuf::from("/sys/fs/bpf/flit_qdisc"),
            }
        );
    }

    #[test]
    fn qdisc_cli_rejects_invalid_flags_and_missing_pin_dir() {
        for bad in [
            &[][..],
            &["bogus"],
            &["register"],
            &["register", "--rate-ns", "80"],
            &["register", "--pin-dir"],
            &["register", "--pin-dir", ""],
            &["register", "--pin-dir", "flit_qdisc"],
            &["register", "--pin-dir", "sys/fs/bpf/flit_qdisc"],
            &["register", "--pin-dir", "/"],
            &["register", "--pin-dir", "///"],
            &["register", "--pin-dir", "/sys/fs/bpf/../tmp"],
            &["unregister", "--pin-dir", "/sys/fs/bpf/.."],
            &["stats", "--pin-dir", "/sys/fs/bpf/../../tmp/x"],
            &["register", "--pin-dir", "/sys/fs/bpf/q", "--rate-ns"],
            &["register", "--pin-dir", "/sys/fs/bpf/q", "--rate-ns", "abc"],
            &["register", "--pin-dir", "/sys/fs/bpf/q", "--unknown", "1"],
            &["register", "--pin-dir", "/a", "--pin-dir", "/b"],
            &["register", "--pin-dir", "/a", "--rate-ns", "1", "--rate-ns", "2"],
            &["unregister"],
            &["unregister", "--pin-dir", "/sys/fs/bpf/q", "--rate-ns", "1"],
            &["stats"],
            &["stats", "--pin-dir", "/sys/fs/bpf/q", "--rate-ns", "1"],
            &["stats", "--pin-dir", "/sys/fs/bpf/q", "extra"],
        ] {
            assert!(
                parse_qdisc_cli_args(&args(bad)).is_err(),
                "expected error for args {bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod gateway_cli_tests {
    use super::{GatewayCliArgs, parse_gateway_cli_args};
    use std::net::Ipv4Addr;
    use std::path::PathBuf;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn gateway_cli_parses_legacy_and_dual_interface_forms() {
        assert_eq!(
            parse_gateway_cli_args(&args(&["eth0", "192.168.0.128", "/etc/flit/config.dae"]))
                .unwrap(),
            GatewayCliArgs {
                ingress_if: "eth0".to_string(),
                ingress_ip: Ipv4Addr::new(192, 168, 0, 128),
                config_path: PathBuf::from("/etc/flit/config.dae"),
                preferred_node: None,
                egress_if: "eth0".to_string(),
                egress_ip: Ipv4Addr::new(192, 168, 0, 128),
            }
        );

        assert_eq!(
            parse_gateway_cli_args(&args(&["eth0", "192.168.0.128"])).unwrap(),
            GatewayCliArgs {
                ingress_if: "eth0".to_string(),
                ingress_ip: Ipv4Addr::new(192, 168, 0, 128),
                config_path: PathBuf::from("/etc/flit/config.dae"),
                preferred_node: None,
                egress_if: "eth0".to_string(),
                egress_ip: Ipv4Addr::new(192, 168, 0, 128),
            }
        );

        assert_eq!(
            parse_gateway_cli_args(&args(&[
                "eth0",
                "192.168.0.128",
                "/run/flit/runtime/config.dae",
                "hk-edge",
            ]))
            .unwrap(),
            GatewayCliArgs {
                ingress_if: "eth0".to_string(),
                ingress_ip: Ipv4Addr::new(192, 168, 0, 128),
                config_path: PathBuf::from("/run/flit/runtime/config.dae"),
                preferred_node: Some("hk-edge".to_string()),
                egress_if: "eth0".to_string(),
                egress_ip: Ipv4Addr::new(192, 168, 0, 128),
            }
        );

        assert_eq!(
            parse_gateway_cli_args(&args(&[
                "eth0",
                "192.168.0.128",
                "/run/flit/runtime/config.dae",
                "--egress-if",
                "eth1",
                "--egress-ip",
                "10.10.0.2",
            ]))
            .unwrap(),
            GatewayCliArgs {
                ingress_if: "eth0".to_string(),
                ingress_ip: Ipv4Addr::new(192, 168, 0, 128),
                config_path: PathBuf::from("/run/flit/runtime/config.dae"),
                preferred_node: None,
                egress_if: "eth1".to_string(),
                egress_ip: Ipv4Addr::new(10, 10, 0, 2),
            }
        );

        assert_eq!(
            parse_gateway_cli_args(&args(&[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "--egress-if",
                "eth1",
            ]))
            .unwrap(),
            GatewayCliArgs {
                ingress_if: "eth0".to_string(),
                ingress_ip: Ipv4Addr::new(192, 168, 0, 128),
                config_path: PathBuf::from("/etc/flit/config.dae"),
                preferred_node: None,
                egress_if: "eth1".to_string(),
                egress_ip: Ipv4Addr::new(192, 168, 0, 128),
            }
        );

        assert_eq!(
            parse_gateway_cli_args(&args(&[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "--egress-ip",
                "10.10.0.2",
            ]))
            .unwrap(),
            GatewayCliArgs {
                ingress_if: "eth0".to_string(),
                ingress_ip: Ipv4Addr::new(192, 168, 0, 128),
                config_path: PathBuf::from("/etc/flit/config.dae"),
                preferred_node: None,
                egress_if: "eth0".to_string(),
                egress_ip: Ipv4Addr::new(10, 10, 0, 2),
            }
        );
    }

    #[test]
    fn gateway_cli_rejects_missing_or_invalid_args() {
        for bad in [
            &[][..],
            &["eth0"],
            &["", "192.168.0.128"],
            &["eth0", "not-an-ip"],
            &["eth0", "192.168.0.128", "/etc/flit/config.dae", "--egress-if"],
            &["eth0", "192.168.0.128", "/etc/flit/config.dae", "--egress-if", ""],
            &[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "--egress-if",
                "--egress-ip",
                "10.10.0.2",
            ],
            &["eth0", "192.168.0.128", "/etc/flit/config.dae", "--egress-ip"],
            &[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "--egress-ip",
                "999.0.0.1",
            ],
            &[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "--egress-if",
                "eth1",
                "--egress-if",
                "eth2",
            ],
            &[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "--egress-ip",
                "10.10.0.2",
                "--egress-ip",
                "10.10.0.3",
            ],
            &["eth0", "192.168.0.128", "/etc/flit/config.dae", "--unknown", "x"],
            &[
                "eth0",
                "192.168.0.128",
                "/etc/flit/config.dae",
                "hk-edge",
                "extra",
            ],
        ] {
            assert!(
                parse_gateway_cli_args(&args(bad)).is_err(),
                "expected error for args {bad:?}"
            );
        }
    }
}

#[cfg(test)]
mod topology_icmp_gate_tests {
    use super::topology_icmp_gate_enabled;

    #[test]
    fn enables_icmp_gate_only_for_transit_pbr_with_explicit_true() {
        assert!(!topology_icmp_gate_enabled(""));
        assert!(!topology_icmp_gate_enabled("{malformed"));
        assert!(!topology_icmp_gate_enabled("{}"));
        assert!(!topology_icmp_gate_enabled(
            r#"{"mode":"single_arm","icmp_gate_on_unhealthy":true}"#
        ));
        assert!(!topology_icmp_gate_enabled(r#"{"mode":"transit_pbr"}"#));
        assert!(!topology_icmp_gate_enabled(
            r#"{"mode":"transit_pbr","icmp_gate_on_unhealthy":false}"#
        ));
        assert!(topology_icmp_gate_enabled(
            r#"{"mode":"transit_pbr","icmp_gate_on_unhealthy":true}"#
        ));
    }

    #[cfg(unix)]
    #[test]
    fn classify_accept_error_treats_emfile_and_enfile_as_backoff_and_ebadf_as_fatal() {
        use crate::{AcceptErrorAction, classify_accept_error, raise_nofile_rlimit};
        use std::time::Duration;

        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::EMFILE)),
            AcceptErrorAction::Backoff(Duration::from_millis(50))
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::ENFILE)),
            AcceptErrorAction::Backoff(Duration::from_millis(50))
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::ECONNABORTED)),
            AcceptErrorAction::RetryImmediate
        );
        assert_eq!(
            classify_accept_error(&std::io::Error::from_raw_os_error(libc::EBADF)),
            AcceptErrorAction::Fatal
        );

        raise_nofile_rlimit(65_536);
        unsafe {
            let mut cur = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut cur), 0);
            assert!(cur.rlim_cur >= cur.rlim_max.min(65_536));
        }
    }
}

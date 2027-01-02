use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use tokio::sync::watch;

use flit_lane::sockopt::bind_dual_stack_tcp_listener;
use flit_lane::{
    FlitLaneNodeConfig, KeygenOptions, LanePoolOptions, NodeLanePool, ServerConfig,
    generate_server_bundle, serve_with_shutdown_and_reload,
};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

fn usage() -> &'static str {
    "Usage:
  flit-lane-server keygen --host <HOST_OR_IP> [--port 443] [--sni <SNI>] [--name <NODE_NAME>] [--lanes 8] [--hop LO-HI] [--hop-interval 60] [--fallback 127.0.0.1:8080] [--out-dir /etc/flit-lane]
  flit-lane-server run --config /etc/flit-lane/server.json
  flit-lane-server probe-udp --link <flit://...> --target <ip:port> [--mode quic|tcp] [--count 100] [--size 64] [--interval-ms 20] [--hop LO-HI] [--hop-secs 3] [--timeout-ms 1500]
  flit-lane-server probe-stun --link <flit://...> --target <ip:port> [--mode quic|tcp]"
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("{}", usage());
        std::process::exit(2);
    }
    let sub = args.remove(0);
    match sub.as_str() {
        "keygen" => cmd_keygen(&args),
        "run" => cmd_run(&args).await,
        "probe-udp" => cmd_probe_udp(&args).await,
        "probe-stun" => cmd_probe_stun(&args).await,
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => bail!("unknown subcommand '{other}'\n{}", usage()),
    }
}

fn cmd_keygen(args: &[String]) -> Result<()> {
    let mut host: Option<String> = None;
    let mut port: u16 = 443;
    let mut sni: Option<String> = None;
    let mut name: String = "flit_vps".to_string();
    let mut lanes: u8 = 8;
    let mut hop: Option<(u16, u16)> = None;
    let mut hop_interval: Option<u64> = None;
    let mut fallback: Option<SocketAddr> = None;
    let mut out_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].clone();
        let mut val = || -> Result<&str> {
            i += 1;
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--host" => host = Some(val()?.to_string()),
            "--port" => port = val()?.parse().context("invalid --port")?,
            "--sni" => sni = Some(val()?.to_string()),
            "--name" => name = val()?.to_string(),
            "--lanes" => lanes = val()?.parse().context("invalid --lanes")?,
            "--hop" => {
                let raw = val()?;
                let (a, b) = raw
                    .split_once('-')
                    .ok_or_else(|| anyhow::anyhow!("--hop expects LO-HI"))?;
                let lo: u16 = a.trim().parse().context("invalid --hop low port")?;
                let hi: u16 = b.trim().parse().context("invalid --hop high port")?;
                anyhow::ensure!(lo > 0 && lo <= hi, "invalid --hop range {lo}-{hi}");
                hop = Some((lo, hi));
            }
            "--hop-interval" => {
                let secs: u64 = val()?.parse().context("invalid --hop-interval")?;
                anyhow::ensure!((1..=3600).contains(&secs), "--hop-interval must be 1..=3600");
                hop_interval = Some(secs);
            }
            "--fallback" => fallback = Some(val()?.parse().context("invalid --fallback addr")?),
            "--out-dir" => out_dir = Some(PathBuf::from(val()?)),
            other => bail!("unknown flag '{other}'\n{}", usage()),
        }
        i += 1;
    }

    let host = host.ok_or_else(|| anyhow::anyhow!("--host is required\n{}", usage()))?;
    let sni = sni.unwrap_or_else(|| host.clone());
    let mut bundle = generate_server_bundle(&KeygenOptions {
        host,
        port,
        sni,
        node_name: name,
        lanes,
    })?
    .with_hop(hop, hop_interval);
    bundle.server_config.fallback_addr = fallback;

    if let Some(dir) = out_dir {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create dir {}", dir.display()))?;
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        let cfg_path = dir.join("server.json");
        std::fs::write(&cert_path, &bundle.server_config.cert_pem)?;
        std::fs::write(&key_path, &bundle.server_config.key_pem)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
        }
        let disk_cfg = ServerConfig {
            listen_addr: bundle.server_config.listen_addr,
            cert_pem: String::new(),
            key_pem: String::new(),
            cert_file: Some(cert_path.to_string_lossy().into_owned()),
            key_file: Some(key_path.to_string_lossy().into_owned()),
            tokens_hex: bundle.server_config.tokens_hex,
            fallback_addr: bundle.server_config.fallback_addr,
            max_skew_secs: bundle.server_config.max_skew_secs,
            enable_quic_udp: bundle.server_config.enable_quic_udp,
            quic_udp_addr: bundle.server_config.quic_udp_addr,
            enable_dscp_ef: bundle.server_config.enable_dscp_ef,
        };
        std::fs::write(&cfg_path, serde_json::to_string_pretty(&disk_cfg)? + "\n")?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
        }
        println!("WROTE_CONFIG={}", cfg_path.display());
    }
    println!("SHARE_LINK={}", bundle.share_link);
    Ok(())
}

async fn cmd_run(args: &[String]) -> Result<()> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                let p = args
                    .get(i)
                    .ok_or_else(|| anyhow::anyhow!("missing value for --config"))?;
                cfg_path = Some(PathBuf::from(p));
            }
            other => bail!("unknown flag '{other}'\n{}", usage()),
        }
        i += 1;
    }
    let cfg_path = cfg_path.ok_or_else(|| anyhow::anyhow!("--config is required\n{}", usage()))?;
    let cfg = ServerConfig::load_file(&cfg_path)?;
    let listener = bind_dual_stack_tcp_listener(cfg.listen_addr)
        .with_context(|| format!("bind {}", cfg.listen_addr))?;
    let local = listener.local_addr()?;
    eprintln!(
        "flit-lane-server listening on {local} (fallback={:?})",
        cfg.fallback_addr
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = watch::channel(0u64);
    #[cfg(unix)]
    {
        let reload_tx_sig = reload_tx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    reload_tx_sig.send_modify(|n| *n = n.wrapping_add(1));
                }
            }
        });
    }
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = sigterm.recv() => {}
                }
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
    });
    let _keep_reload_tx = reload_tx;
    serve_with_shutdown_and_reload(listener, cfg, shutdown_rx, reload_rx).await
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn cmd_probe_udp(args: &[String]) -> Result<()> {
    let mut link: Option<String> = None;
    let mut target: Option<SocketAddr> = None;
    let mut mode = "quic".to_string();
    let mut count: usize = 100;
    let mut size: usize = 64;
    let mut interval_ms: u64 = 20;
    let mut hop: Option<(u16, u16)> = None;
    let mut hop_secs: u64 = 5;
    let mut timeout_ms: u64 = 1500;

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].clone();
        let mut val = || -> Result<&str> {
            i += 1;
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--link" => link = Some(val()?.to_string()),
            "--target" => target = Some(val()?.parse().context("invalid --target")?),
            "--mode" => mode = val()?.to_ascii_lowercase(),
            "--count" => count = val()?.parse().context("invalid --count")?,
            "--size" => size = val()?.parse().context("invalid --size")?,
            "--interval-ms" => interval_ms = val()?.parse().context("invalid --interval-ms")?,
            "--hop" => {
                let s = val()?;
                let (a, b) = s
                    .split_once('-')
                    .ok_or_else(|| anyhow::anyhow!("--hop expects LO-HI"))?;
                hop = Some((a.parse()?, b.parse()?));
            }
            "--hop-secs" => hop_secs = val()?.parse().context("invalid --hop-secs")?,
            "--timeout-ms" => timeout_ms = val()?.parse().context("invalid --timeout-ms")?,
            other => bail!("unknown flag '{other}'\n{}", usage()),
        }
        i += 1;
    }

    let mut cfg = FlitLaneNodeConfig::parse_share_link(
        link.as_deref().ok_or_else(|| anyhow::anyhow!("--link required"))?,
    )?;
    let target = target.ok_or_else(|| anyhow::anyhow!("--target required"))?;
    cfg.udp_quic_enabled = mode != "tcp";
    cfg.udp_hop_ports = hop;
    cfg.udp_hop_interval_secs = hop_secs;

    let pool = NodeLanePool::new(cfg, LanePoolOptions::default());
    let t_dial = Instant::now();
    let sess = pool
        .dial_udp(target, None, Duration::from_secs(6))
        .await?;
    let dial_ms = t_dial.elapsed().as_secs_f64() * 1000.0;
    let transport = sess.transport_kind().to_string();
    let mut hop_ports_seen = BTreeSet::new();
    if let Some(p) = sess.current_hop_port() {
        hop_ports_seen.insert(p);
    }

    let size = size.clamp(8, 16000);
    let mut rtts = Vec::with_capacity(count);
    let mut lost = 0usize;
    let mut rbuf = vec![0u8; 16384];
    for seq in 0..count {
        if let Some(p) = sess.current_hop_port() {
            hop_ports_seen.insert(p);
        }
        let mut pkt = vec![0xA5u8; size];
        pkt[0..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let t0 = Instant::now();
        if sess.send_packet(&pkt).await.is_err() {
            lost += 1;
            continue;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
        let mut got = false;
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, sess.recv_packet(&mut rbuf)).await {
                Ok(Ok((n, _))) if n == size && rbuf[0..8] == pkt[0..8] => {
                    rtts.push(t0.elapsed().as_secs_f64() * 1000.0);
                    got = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        if !got {
            lost += 1;
        }
        if interval_ms > 0 {
            tokio::time::sleep(Duration::from_millis(interval_ms)).await;
        }
    }
    if let Some(p) = sess.current_hop_port() {
        hop_ports_seen.insert(p);
    }

    let mut jitter_sum = 0.0f64;
    for w in rtts.windows(2) {
        jitter_sum += (w[1] - w[0]).abs();
    }
    let jitter_ms = if rtts.len() > 1 {
        jitter_sum / ((rtts.len() - 1) as f64)
    } else {
        0.0
    };
    let mut sorted = rtts.clone();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let stats = pool.stats();
    let out = serde_json::json!({
        "mode_requested": mode,
        "transport_used": transport,
        "dial_ms": (dial_ms * 100.0).round() / 100.0,
        "sent": count,
        "recv": rtts.len(),
        "lost": lost,
        "loss_pct": if count > 0 { ((lost as f64 / count as f64) * 10000.0).round() / 100.0 } else { 0.0 },
        "size": size,
        "min_ms": sorted.first().copied().map(|v| (v * 100.0).round() / 100.0),
        "p50_ms": (!sorted.is_empty()).then(|| (percentile(&sorted, 0.50) * 100.0).round() / 100.0),
        "p95_ms": (!sorted.is_empty()).then(|| (percentile(&sorted, 0.95) * 100.0).round() / 100.0),
        "p99_ms": (!sorted.is_empty()).then(|| (percentile(&sorted, 0.99) * 100.0).round() / 100.0),
        "jitter_ms": (jitter_ms * 100.0).round() / 100.0,
        "hop_ports_seen": hop_ports_seen,
        "quic_udp_fallbacks": stats.quic_udp_fallbacks,
    });
    println!("{}", serde_json::to_string(&out)?);
    pool.release_warm().await;
    Ok(())
}

async fn cmd_probe_stun(args: &[String]) -> Result<()> {
    let mut link: Option<String> = None;
    let mut target: Option<SocketAddr> = None;
    let mut mode = "quic".to_string();
    let mut i = 0;
    while i < args.len() {
        let flag = args[i].clone();
        let mut val = || -> Result<&str> {
            i += 1;
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--link" => link = Some(val()?.to_string()),
            "--target" => target = Some(val()?.parse().context("invalid --target")?),
            "--mode" => mode = val()?.to_ascii_lowercase(),
            other => bail!("unknown flag '{other}'\n{}", usage()),
        }
        i += 1;
    }
    let mut cfg = FlitLaneNodeConfig::parse_share_link(
        link.as_deref().ok_or_else(|| anyhow::anyhow!("--link required"))?,
    )?;
    let target = target.ok_or_else(|| anyhow::anyhow!("--target required"))?;
    cfg.udp_quic_enabled = mode != "tcp";

    let pool = NodeLanePool::new(cfg, LanePoolOptions::default());
    let sess = pool.dial_udp(target, None, Duration::from_secs(6)).await?;
    let mut req = [0u8; 20];
    req[0..2].copy_from_slice(&0x0001u16.to_be_bytes()); // Binding Request
    req[4..8].copy_from_slice(&0x2112a442u32.to_be_bytes()); // Magic cookie
    req[8..20].copy_from_slice(b"flitstun0001");
    sess.send_packet(&req).await?;
    let mut rbuf = vec![0u8; 1024];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), sess.recv_packet(&mut rbuf)).await??;
    let mut mapped: Option<String> = None;
    let mut off = 20usize;
    while off + 4 <= n {
        let atype = u16::from_be_bytes([rbuf[off], rbuf[off + 1]]);
        let alen = u16::from_be_bytes([rbuf[off + 2], rbuf[off + 3]]) as usize;
        off += 4;
        if off + alen > n {
            break;
        }
        if atype == 0x0020 && alen >= 8 && rbuf[off + 1] == 0x01 {
            let port = u16::from_be_bytes([rbuf[off + 2], rbuf[off + 3]]) ^ 0x2112;
            let ip = std::net::Ipv4Addr::new(
                rbuf[off + 4] ^ 0x21,
                rbuf[off + 5] ^ 0x12,
                rbuf[off + 6] ^ 0xa4,
                rbuf[off + 7] ^ 0x42,
            );
            mapped = Some(format!("{ip}:{port}"));
            break;
        } else if atype == 0x0001 && alen >= 8 && rbuf[off + 1] == 0x01 {
            let port = u16::from_be_bytes([rbuf[off + 2], rbuf[off + 3]]);
            let ip = std::net::Ipv4Addr::new(
                rbuf[off + 4],
                rbuf[off + 5],
                rbuf[off + 6],
                rbuf[off + 7],
            );
            mapped = Some(format!("{ip}:{port}"));
            break;
        }
        off += (alen + 3) & !3;
    }
    println!(
        "{}",
        serde_json::to_string(&serde_json::json!({
            "transport_used": sess.transport_kind(),
            "target": target.to_string(),
            "mapped_addr": mapped,
        }))?
    );
    pool.release_warm().await;
    Ok(())
}

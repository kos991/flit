use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval};

use super::control::HealthzState;

#[derive(Debug, Clone, Default)]
pub struct ProbeResult {
    pub dns_cn_ok: bool,
    pub dns_gl_ok: bool,
    pub captive_ok: bool,
    pub proxy_ok: bool,
    pub core_stats_json: String,
    pub default_route_ok: bool,
    pub children_ok: bool,
}

fn parse_core_stats_health(raw: &str) -> (bool, bool) {
    serde_json::from_str::<serde_json::Value>(raw)
        .ok()
        .map(|v| {
            let ready = match v.get("datapath_ready") {
                Some(serde_json::Value::Number(n)) => n.as_i64() == Some(1),
                Some(serde_json::Value::Bool(b)) => *b,
                _ => false,
            };
            let node_ok = v
                .get("active_node")
                .and_then(|n| n.as_str())
                .is_some_and(|s| !s.is_empty());
            (ready, node_ok)
        })
        .unwrap_or((false, false))
}

pub fn update_healthz_from_probe(state: &HealthzState, res: &ProbeResult) {
    let (datapath_ready, has_active_node) = parse_core_stats_health(&res.core_stats_json);
    state.datapath_ready.store(datapath_ready, Ordering::Release);
    state
        .active_node_l7_healthy
        .store(has_active_node && res.proxy_ok, Ordering::Release);
    state
        .dns_ok
        .store(res.dns_cn_ok && res.dns_gl_ok, Ordering::Release);
}

pub fn evaluate_health(res: &ProbeResult) -> Vec<&'static str> {
    let mut issues = Vec::new();
    if !res.dns_cn_ok {
        issues.push("dns_cn");
    }
    if !res.dns_gl_ok {
        issues.push("dns_global");
    }
    if !res.captive_ok {
        issues.push("captive");
    }
    if !res.proxy_ok {
        issues.push("proxy");
    }
    let (ready, node_ok) = parse_core_stats_health(&res.core_stats_json);
    if !(ready && node_ok) {
        issues.push("core_stats");
    }
    if !res.default_route_ok {
        issues.push("default_route");
    }
    if !res.children_ok {
        issues.push("services");
    }
    issues
}

fn build_dns_query(name: &str) -> Vec<u8> {
    let mut q = Vec::with_capacity(64);
    q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in name.split('.') {
        let bytes = label.as_bytes();
        if !bytes.is_empty() && bytes.len() <= 63 {
            q.push(bytes.len() as u8);
            q.extend_from_slice(bytes);
        }
    }
    q.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    q
}

pub async fn dns_probe(server: SocketAddr, name: &str) -> bool {
    let Ok(sock) = UdpSocket::bind("127.0.0.1:0").await else {
        return false;
    };
    let query = build_dns_query(name);
    if sock.send_to(&query, server).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => n >= 12 && (buf[3] & 0x0f) == 0,
        _ => false,
    }
}

async fn http_expect_status(client: &reqwest::Client, url: &str, expected: u16, timeout_s: u64) -> bool {
    match client
        .get(url)
        .timeout(Duration::from_secs(timeout_s))
        .send()
        .await
    {
        Ok(resp) => resp.status().as_u16() == expected,
        Err(_) => false,
    }
}

async fn fetch_stats(client: &reqwest::Client, url: &str) -> String {
    match client
        .get(url)
        .timeout(Duration::from_secs(2))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp.text().await.unwrap_or_default(),
        _ => String::new(),
    }
}

async fn default_route_ok() -> bool {
    match tokio::process::Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .output()
        .await
    {
        Ok(o) if o.status.success() => !String::from_utf8_lossy(&o.stdout).trim().is_empty(),
        _ => false,
    }
}

fn rotate_log(path: &Path, max_bytes: u64, keep: usize) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() < max_bytes {
        return;
    }
    for i in (1..=keep).rev() {
        let src = if i == 1 {
            path.to_path_buf()
        } else {
            path.with_extension(format!("log.{}", i - 1))
        };
        let dst = path.with_extension(format!("log.{i}"));
        if src.exists() {
            let _ = std::fs::rename(&src, &dst);
        }
    }
}

fn append_log(path: &Path, line: &str) {
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(f, "{line}");
    }
}

fn prune_snapshots(dir: &Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            let m = e.metadata().ok()?;
            if !m.is_file() {
                return None;
            }
            Some((m.modified().ok()?, p))
        })
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort_by_key(|(t, _)| *t);
    let remove = files.len() - keep;
    for (_, p) in files.into_iter().take(remove) {
        let _ = std::fs::remove_file(p);
    }
}

const BOOT_GRACE: Duration = Duration::from_secs(10);

fn should_record_incident(
    boot_elapsed: Duration,
    last_snapshot_elapsed: Duration,
    has_issues: bool,
) -> bool {
    has_issues && boot_elapsed >= BOOT_GRACE && last_snapshot_elapsed >= Duration::from_secs(60)
}

fn prune_legacy_incident_txts(log_dir: &Path, keep: usize) {
    let Ok(rd) = std::fs::read_dir(log_dir) else {
        return;
    };
    let mut files: Vec<(SystemTime, PathBuf)> = rd
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            let name = p.file_name()?.to_str()?;
            if !(name.starts_with("incident-") && name.ends_with(".txt")) {
                return None;
            }
            let m = e.metadata().ok()?;
            if !m.is_file() {
                return None;
            }
            Some((m.modified().ok()?, p))
        })
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort_by_key(|(t, _)| *t);
    let remove = files.len() - keep;
    for (_, p) in files.into_iter().take(remove) {
        let _ = std::fs::remove_file(p);
    }
}

pub async fn run_loop(
    stats_url: String,
    log_dir: PathBuf,
    children_check: Arc<dyn Fn() -> bool + Send + Sync>,
    healthz: Arc<HealthzState>,
    mut shutdown: watch::Receiver<bool>,
) {
    let _ = std::fs::create_dir_all(&log_dir);
    prune_legacy_incident_txts(&log_dir, 20);
    let heartbeat_path = log_dir.join("heartbeat.log");
    let snap_dir = log_dir.join("snapshots");
    let _ = std::fs::create_dir_all(&snap_dir);

    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap_or_default();
    let dns_addr: SocketAddr = "127.0.0.1:53".parse().unwrap();

    let mut ticker = interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    let boot_started = Instant::now();
    let mut last_heartbeat = Instant::now() - Duration::from_secs(60);
    let mut last_snapshot = Instant::now() - Duration::from_secs(60);
    // Defer the very first network probe until boot grace elapses so co-started
    // flit-core / oxidns finish binding before netwatch flags a false restart incident.
    let mut last_net_probe = Instant::now() - Duration::from_secs(20);
    let mut cached_dns_cn = true;
    let mut cached_dns_gl = true;
    let mut cached_captive = true;
    let mut cached_proxy = true;

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let run_net_probes = last_net_probe.elapsed() >= Duration::from_secs(30);
                let (stats, route) = if run_net_probes {
                    last_net_probe = Instant::now();
                    let (dns_cn, dns_gl, captive, proxy, stats, route) = tokio::join!(
                        dns_probe(dns_addr, "www.baidu.com"),
                        dns_probe(dns_addr, "www.google.com"),
                        http_expect_status(&client, "http://captive.apple.com/hotspot-detect.html", 200, 3),
                        http_expect_status(&client, "https://www.google.com/generate_204", 204, 5),
                        fetch_stats(&client, &stats_url),
                        default_route_ok(),
                    );
                    cached_dns_cn = dns_cn;
                    cached_dns_gl = dns_gl;
                    cached_captive = captive;
                    cached_proxy = proxy;
                    (stats, route)
                } else {
                    tokio::join!(
                        fetch_stats(&client, &stats_url),
                        default_route_ok(),
                    )
                };
                let res = ProbeResult {
                    dns_cn_ok: cached_dns_cn,
                    dns_gl_ok: cached_dns_gl,
                    captive_ok: cached_captive,
                    proxy_ok: cached_proxy,
                    core_stats_json: stats,
                    default_route_ok: route,
                    children_ok: children_check(),
                };
                update_healthz_from_probe(&healthz, &res);
                let issues = evaluate_health(&res);

                if last_heartbeat.elapsed() >= Duration::from_secs(60)
                    && boot_started.elapsed() >= BOOT_GRACE
                {
                    last_heartbeat = Instant::now();
                    rotate_log(&heartbeat_path, 1024 * 1024, 2);
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let line = format!(
                        "{ts} issues={} dns_cn={} dns_gl={} captive={} proxy={} route={} kids={}",
                        if issues.is_empty() { "none".to_owned() } else { issues.join(",") },
                        res.dns_cn_ok,
                        res.dns_gl_ok,
                        res.captive_ok,
                        res.proxy_ok,
                        res.default_route_ok,
                        res.children_ok,
                    );
                    append_log(&heartbeat_path, &line);
                }

                if should_record_incident(
                    boot_started.elapsed(),
                    last_snapshot.elapsed(),
                    !issues.is_empty(),
                ) {
                    last_snapshot = Instant::now();
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_millis())
                        .unwrap_or(0);
                    let snap = serde_json::json!({
                        "ts_ms": ts,
                        "issues": issues,
                        "dns_cn_ok": res.dns_cn_ok,
                        "dns_gl_ok": res.dns_gl_ok,
                        "captive_ok": res.captive_ok,
                        "proxy_ok": res.proxy_ok,
                        "default_route_ok": res.default_route_ok,
                        "children_ok": res.children_ok,
                        "core_stats": res.core_stats_json,
                    });
                    let path = snap_dir.join(format!("incident-{ts}.json"));
                    if let Ok(s) = serde_json::to_string_pretty(&snap) {
                        let _ = std::fs::write(&path, s);
                    }
                    prune_snapshots(&snap_dir, 200);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluate_health_flags_missing_datapath_ready_and_failures() {
        let res = ProbeResult {
            dns_cn_ok: true,
            dns_gl_ok: false,
            captive_ok: true,
            proxy_ok: false,
            core_stats_json: r#"{"datapath_ready":0,"active_node":"x"}"#.to_owned(),
            default_route_ok: true,
            children_ok: false,
        };
        let issues = evaluate_health(&res);
        assert!(issues.contains(&"dns_global"));
        assert!(issues.contains(&"proxy"));
        assert!(issues.contains(&"core_stats"));
        assert!(issues.contains(&"services"));
        assert!(!issues.contains(&"dns_cn"));
        assert!(!issues.contains(&"captive"));
        assert!(!issues.contains(&"default_route"));

        let ok = ProbeResult {
            dns_cn_ok: true,
            dns_gl_ok: true,
            captive_ok: true,
            proxy_ok: true,
            core_stats_json: r#"{"datapath_ready":true,"active_node":"node1"}"#.to_owned(),
            default_route_ok: true,
            children_ok: true,
        };
        assert!(evaluate_health(&ok).is_empty());

        let empty_node = ProbeResult {
            core_stats_json: r#"{"datapath_ready":1,"active_node":""}"#.to_owned(),
            ..ok
        };
        assert!(evaluate_health(&empty_node).contains(&"core_stats"));
    }

    #[test]
    fn update_healthz_from_probe_reflects_datapath_l7_and_dns() {
        let state = HealthzState::default();
        let healthy = ProbeResult {
            dns_cn_ok: true,
            dns_gl_ok: true,
            captive_ok: true,
            proxy_ok: true,
            core_stats_json: r#"{"datapath_ready":1,"active_node":"sg-1"}"#.to_owned(),
            default_route_ok: true,
            children_ok: true,
        };
        update_healthz_from_probe(&state, &healthy);
        assert_eq!(state.snapshot(), (true, true, true));

        let bad_dns = ProbeResult {
            dns_gl_ok: false,
            ..healthy.clone()
        };
        update_healthz_from_probe(&state, &bad_dns);
        assert_eq!(state.snapshot(), (true, true, false));

        let bad_l7 = ProbeResult {
            proxy_ok: false,
            ..healthy.clone()
        };
        update_healthz_from_probe(&state, &bad_l7);
        assert_eq!(state.snapshot(), (true, false, true));

        let bad_dp = ProbeResult {
            core_stats_json: r#"{"datapath_ready":0,"active_node":"sg-1"}"#.to_owned(),
            ..healthy
        };
        update_healthz_from_probe(&state, &bad_dp);
        assert_eq!(state.snapshot(), (false, true, true));
    }

    #[test]
    fn boot_grace_suppresses_startup_false_incidents() {
        assert!(!should_record_incident(
            Duration::from_secs(3),
            Duration::from_secs(120),
            true
        ));
        assert!(should_record_incident(
            Duration::from_secs(10),
            Duration::from_secs(60),
            true
        ));
        assert!(!should_record_incident(
            Duration::from_secs(30),
            Duration::from_secs(20),
            true
        ));
        assert!(!should_record_incident(
            Duration::from_secs(30),
            Duration::from_secs(120),
            false
        ));
    }
}

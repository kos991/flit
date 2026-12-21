use std::{process::Output, time::Duration};

use axum::http::StatusCode;
use reqwest::{Client, Method};
use serde_json::{Value, json};
use tokio::{process::Command, time};

use super::Panel;

const DNS_API: &str = "http://127.0.0.1:9099";

async fn command(program: &str, args: &[&str]) -> Result<Output, StatusCode> {
    time::timeout(
        Duration::from_secs(5),
        Command::new(program).args(args).kill_on_drop(true).output(),
    )
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

async fn ip_json(args: &[&str]) -> Result<Value, StatusCode> {
    let result = command("ip", args).await?;
    if !result.status.success() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    serde_json::from_slice(&result.stdout).map_err(|_| StatusCode::BAD_GATEWAY)
}

pub(super) async fn network() -> Result<Value, StatusCode> {
    let (interfaces, routes) = tokio::try_join!(
        ip_json(&["-j", "address", "show"]),
        ip_json(&["-j", "route", "show", "default"]),
    )?;
    Ok(json!({ "interfaces": interfaces, "default_routes": routes }))
}

pub(super) async fn host_network_context()
-> (Option<String>, std::collections::HashSet<String>, Vec<String>) {
    use std::collections::HashSet;
    use std::net::Ipv4Addr;

    let (routes_res, addrs_res) = tokio::join!(
        ip_json(&["-j", "-4", "route", "show", "default"]),
        ip_json(&["-j", "-4", "addr", "show"]),
    );

    let mut default_gw: Option<String> = None;
    let mut exclude_ips: HashSet<String> = HashSet::new();
    let mut lan_prefixes: Vec<String> = Vec::new();

    if let Ok(Value::Array(routes)) = routes_res {
        for r in routes {
            if let Some(gw_s) = r["gateway"].as_str().map(str::trim)
                && let Ok(gw_ip) = gw_s.parse::<Ipv4Addr>()
            {
                let gw = gw_ip.to_string();
                if default_gw.is_none() {
                    default_gw = Some(gw.clone());
                }
                exclude_ips.insert(gw);
            }
        }
    }

    if let Ok(Value::Array(ifaces)) = addrs_res {
        for iface in ifaces {
            let Some(infos) = iface["addr_info"].as_array() else {
                continue;
            };
            for info in infos {
                if info["family"].as_str() != Some("inet") {
                    continue;
                }
                let Some(local_s) = info["local"].as_str().map(str::trim) else {
                    continue;
                };
                let Ok(ip) = local_s.parse::<Ipv4Addr>() else {
                    continue;
                };
                if ip.is_loopback() || ip.is_unspecified() {
                    continue;
                }
                exclude_ips.insert(ip.to_string());
                if ip.is_private() {
                    let o = ip.octets();
                    let prefix = format!("{}.{}.{}.", o[0], o[1], o[2]);
                    if !lan_prefixes.contains(&prefix) {
                        lan_prefixes.push(prefix);
                    }
                }
            }
        }
    }

    if lan_prefixes.is_empty() {
        lan_prefixes = vec!["192.168.".into(), "10.".into(), "172.".into()];
    }

    (default_gw, exclude_ips, lan_prefixes)
}

pub(super) async fn lan_devices() -> Value {
    let (_, exclude_ips, _) = host_network_context().await;
    let mut rows: Vec<(std::net::Ipv4Addr, String, String, String)> = Vec::new();
    if let Ok(Value::Array(entries)) = ip_json(&["-j", "-4", "neigh", "show"]).await {
        for entry in entries {
            let Some(ip_s) = entry["dst"].as_str() else {
                continue;
            };
            let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            if ip.is_loopback() || ip.is_multicast() || ip.is_unspecified() {
                continue;
            }
            if exclude_ips.contains(&ip.to_string()) {
                continue;
            }
            let Some(mac_raw) = entry["lladdr"].as_str() else {
                continue;
            };
            let Some(mac) = super::routing::normalize_mac(mac_raw) else {
                continue;
            };
            let state = entry["state"]
                .as_array()
                .and_then(|s| s.first())
                .and_then(Value::as_str)
                .unwrap_or("REACHABLE")
                .to_string();
            if state.eq_ignore_ascii_case("FAILED") || state.eq_ignore_ascii_case("INCOMPLETE") {
                continue;
            }
            let dev = entry["dev"].as_str().unwrap_or("").to_string();
            if !rows.iter().any(|(rip, rmac, _, _)| *rip == ip && *rmac == mac) {
                rows.push((ip, mac, dev, state));
            }
        }
    }
    if rows.is_empty()
        && let Ok(raw) = std::fs::read_to_string("/proc/net/arp")
    {
        for line in raw.lines().skip(1) {
            let mut cols = line.split_whitespace();
            let Some(ip_s) = cols.next() else { continue };
            let _hw = cols.next();
            let _flags = cols.next();
            let Some(mac_raw) = cols.next() else { continue };
            let _mask = cols.next();
            let dev = cols.next().unwrap_or("").to_string();
            let Ok(ip) = ip_s.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            if exclude_ips.contains(&ip.to_string()) {
                continue;
            }
            let Some(mac) = super::routing::normalize_mac(mac_raw) else {
                continue;
            };
            if !rows.iter().any(|(rip, rmac, _, _)| *rip == ip && *rmac == mac) {
                rows.push((ip, mac, dev, "ARP".to_string()));
            }
        }
    }
    rows.sort_by_key(|(ip, _, _, _)| u32::from(*ip));
    Value::Array(
        rows.into_iter()
            .map(|(ip, mac, dev, state)| {
                json!({
                    "ip": ip.to_string(),
                    "mac": mac,
                    "dev": dev,
                    "state": state,
                })
            })
            .collect(),
    )
}

async fn logs_via_supervisor(sock: std::path::PathBuf) -> Result<Value, StatusCode> {
    let res = tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(
            &sock,
            "service.logs",
            json!({"unit": "flitd.service", "lines": 120}),
        )
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let text = res["lines"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    Ok(json!({ "journal": text }))
}

async fn diagnostics_via_supervisor(
    sock: std::path::PathBuf,
    kernel_str: String,
) -> Result<Value, StatusCode> {
    let status = tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(&sock, "service.status", json!({}))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let mut units = Vec::new();
    for (key, unit_id) in [
        ("flit-core", "flit-core.service"),
        ("flit-panel", "flit-panel.service"),
        ("oxidns", "flit-oxidns.service"),
    ] {
        let active = status[key]["active"] == true;
        units.push(serde_json::Map::from_iter([
            ("Id".to_owned(), json!(unit_id)),
            ("LoadState".to_owned(), json!("loaded")),
            (
                "ActiveState".to_owned(),
                json!(if active { "active" } else { "inactive" }),
            ),
            (
                "SubState".to_owned(),
                json!(if active { "running" } else { "dead" }),
            ),
        ]));
    }
    Ok(json!({
        "kernel": kernel_str,
        "panel_version": env!("CARGO_PKG_VERSION"),
        "units": units,
    }))
}

pub(super) async fn logs() -> Result<Value, StatusCode> {
    if flit_config::supervisor::is_available() {
        return logs_via_supervisor(flit_config::supervisor::socket_path()).await;
    }
    let result = command(
        "journalctl",
        &[
            "--no-pager",
            "--output=short-iso",
            "--lines=120",
            "--unit=flit-core.service",
            "--unit=flit-panel.service",
            "--unit=flit-oxidns.service",
        ],
    )
    .await?;
    if !result.status.success() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(json!({ "journal": String::from_utf8_lossy(&result.stdout) }))
}

pub(super) async fn diagnostics() -> Result<Value, StatusCode> {
    let kernel = command("uname", &["-r"]).await?;
    if flit_config::supervisor::is_available() {
        let kstr = String::from_utf8_lossy(&kernel.stdout).trim().to_owned();
        return diagnostics_via_supervisor(flit_config::supervisor::socket_path(), kstr).await;
    }
    let services = command(
        "systemctl",
        &[
            "show",
            "--property=Id,LoadState,ActiveState,SubState",
            "flit-core.service",
            "flit-panel.service",
            "flit-oxidns.service",
        ],
    )
    .await?;
    if !(kernel.status.success() && services.status.success()) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut units = Vec::new();
    for unit in String::from_utf8_lossy(&services.stdout).split("\n\n") {
        let fields: serde_json::Map<String, Value> = unit
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_string(), json!(value)))
            .collect();
        if fields.contains_key("Id") {
            units.push(fields);
        }
    }
    Ok(json!({
        "kernel": String::from_utf8_lossy(&kernel.stdout).trim(),
        "panel_version": env!("CARGO_PKG_VERSION"),
        "units": units,
    }))
}

pub(super) async fn dns_action(client: &Client, reload: bool) -> Result<(), StatusCode> {
    if !reload {
        let result = dns_json(client, Method::GET, "/api/plugins/main_cache/flush", None).await?;
        return if result["ok"] == true {
            Ok(())
        } else {
            Err(StatusCode::BAD_GATEWAY)
        };
    }
    let before = dns_json(client, Method::GET, "/api/reload/status", None).await?;
    let response = dns_request(client, Method::POST, "/api/reload")
        .send()
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    if !response.status().is_success() {
        return Err(response.status());
    }
    time::timeout(Duration::from_secs(20), async {
        loop {
            time::sleep(Duration::from_millis(350)).await;
            let Ok(status) = dns_json(client, Method::GET, "/api/reload/status", None).await else {
                continue;
            };
            if !status["last_completed_ms"].is_number()
                || status["last_completed_ms"] == before["last_completed_ms"]
            {
                continue;
            }
            match status["status"].as_str() {
                Some("failed") => return Err(StatusCode::UNPROCESSABLE_ENTITY),
                Some("ok") if status["pending"] != true && status["in_progress"] != true => {
                    return Ok(());
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
}

fn dns_request(client: &Client, method: Method, path: &str) -> reqwest::RequestBuilder {
    let request = client
        .request(method, format!("{DNS_API}{path}"))
        .timeout(Duration::from_secs(5));
    match std::env::var("FLIT_OXIDNS_API_TOKEN") {
        Ok(token) if !token.trim().is_empty() => request.bearer_auth(token.trim()),
        _ => request,
    }
}

pub(super) async fn cake_snapshot() -> Result<Vec<Value>, StatusCode> {
    let result = command("tc", &["-j", "-s", "qdisc", "show"]).await?;
    if !result.status.success() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let rows: Vec<Value> = serde_json::from_slice(&result.stdout).map_err(|_| StatusCode::BAD_GATEWAY)?;
    Ok(rows.into_iter().filter(|row| row["kind"] == "cake").collect())
}

pub(super) async fn dns_json(
    client: &Client,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, StatusCode> {
    let mut request = dns_request(client, method, path);
    if let Some(body) = body {
        request = request.json(&body);
    }
    Panel::response_json(request).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;

    #[tokio::test]
    async fn logs_and_diagnostics_via_supervisor_return_expected_shape() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("supervisor.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let req: flit_config::supervisor::RpcRequest =
                    serde_json::from_str(&line).unwrap();
                let resp = match req.method.as_str() {
                    "service.logs" => flit_config::supervisor::RpcResponse::ok(
                        json!({"lines": ["line1", "line2"]}),
                    ),
                    "service.status" => flit_config::supervisor::RpcResponse::ok(json!({
                        "flit-core": {"active": true, "pid": 10},
                        "flit-panel": {"active": true, "pid": 11},
                        "oxidns": {"active": false, "pid": null}
                    })),
                    _ => flit_config::supervisor::RpcResponse::err("unexpected"),
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                stream.write_all(&out).unwrap();
            }
        });

        let logs = logs_via_supervisor(sock.clone()).await.unwrap();
        assert_eq!(logs["journal"], "line1\nline2");

        let diag = diagnostics_via_supervisor(sock, "6.12-test".to_owned())
            .await
            .unwrap();
        assert_eq!(diag["kernel"], "6.12-test");
        let units = diag["units"].as_array().unwrap();
        assert_eq!(units.len(), 3);
        assert_eq!(units[0]["ActiveState"], "active");
        assert_eq!(units[2]["ActiveState"], "inactive");
        srv.join().unwrap();
    }
}

pub(super) async fn save_dns_config(
    client: &Client,
    version: &str,
    content: &str,
) -> Result<Value, StatusCode> {
    if version.is_empty() || content.len() > 1024 * 1024 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let yaml: serde_yaml::Value =
        serde_yaml::from_str(content).map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let Some(listen) = yaml["api"]["http"]["listen"]
        .as_str()
        .and_then(|value| value.parse::<std::net::SocketAddr>().ok())
    else {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    };
    if listen != "127.0.0.1:9099".parse::<std::net::SocketAddr>().unwrap() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    dns_json(
        client,
        Method::PUT,
        "/api/config",
        Some(json!({
            "format": "yaml", "base_version": version, "content": content,
            "validate": true, "reload": false
        })),
    )
    .await
}

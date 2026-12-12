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

pub(super) async fn lan_devices() -> Value {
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

pub(super) async fn logs() -> Result<Value, StatusCode> {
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

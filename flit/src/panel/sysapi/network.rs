use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Panel, err_resp, host, iso_from_unix, json_resp, require_auth, supervisor_call};

fn normalize_network_pending(raw: &Value, now_secs: u64) -> Option<Value> {
    if raw.is_null() {
        return None;
    }
    let id = raw["id"].as_str()?;
    let iface = raw["interface"].as_str().unwrap_or("");
    let prev_addr = raw["previous"]["address"]
        .as_str()
        .or_else(|| raw["previous_address"].as_str())
        .unwrap_or("");
    let prev_gw = raw["previous"]["gateway"]
        .as_str()
        .or_else(|| raw["previous_gateway"].as_str())
        .unwrap_or("");
    let app_addr = raw["applied"]["address"]
        .as_str()
        .or_else(|| raw["address"].as_str())
        .unwrap_or("");
    let app_gw = raw["applied"]["gateway"]
        .as_str()
        .or_else(|| raw["gateway"].as_str())
        .unwrap_or("");

    let (deadline_iso, remaining_sec) = match raw["deadline"].as_u64() {
        Some(ts) => (iso_from_unix(ts), ts.saturating_sub(now_secs)),
        None => match raw["deadline"].as_str() {
            Some(s) if !s.is_empty() => (
                s.to_string(),
                raw["remaining_sec"].as_u64().unwrap_or(120),
            ),
            _ => {
                let ts = now_secs.saturating_add(120);
                (iso_from_unix(ts), 120)
            }
        },
    };

    Some(json!({
        "id": id,
        "interface": iface,
        "previous": {
            "address": prev_addr,
            "gateway": prev_gw,
        },
        "applied": {
            "address": app_addr,
            "gateway": app_gw,
        },
        "address": app_addr,
        "gateway": app_gw,
        "previous_address": prev_addr,
        "previous_gateway": prev_gw,
        "deadline": deadline_iso,
        "remaining_sec": remaining_sec,
    }))
}

pub(in crate::panel) async fn network_status(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let (mgmt_res, live_res) = tokio::join!(
        panel.request(Method::GET, "/api/v1/network", Some(&token), None),
        host::network(),
    );
    let mgmt = match mgmt_res {
        Ok(v) => v,
        Err(st) => return err_resp(st, "network_status_failed", "读取网络管理状态失败"),
    };
    let live = live_res.unwrap_or_else(|_| json!({}));

    let mut iface = String::new();
    let mut runtime_gw = String::new();
    if let Some(route) = live["default_routes"].as_array().and_then(|a| a.first()) {
        iface = route["dev"].as_str().unwrap_or("").to_string();
        runtime_gw = route["gateway"].as_str().unwrap_or("").to_string();
    }
    let mut runtime_addr = String::new();
    for entry in live["interfaces"].as_array().into_iter().flatten() {
        let name = entry["ifname"].as_str().unwrap_or("");
        if !iface.is_empty() && name != iface {
            continue;
        }
        if name == "lo" {
            continue;
        }
        for ai in entry["addr_info"].as_array().into_iter().flatten() {
            if ai["family"].as_str() == Some("inet")
                && let (Some(local), Some(prefix)) = (ai["local"].as_str(), ai["prefixlen"].as_u64())
            {
                if iface.is_empty() {
                    iface = name.to_string();
                }
                runtime_addr = format!("{local}/{prefix}");
                break;
            }
        }
        if !runtime_addr.is_empty() {
            break;
        }
    }

    let supported = mgmt["ifupdown"].as_bool().unwrap_or(false);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let pending = mgmt
        .get("pending")
        .and_then(|v| normalize_network_pending(v, now_secs));

    json_resp(
        StatusCode::OK,
        json!({
            "backend": if supported { "ifupdown" } else { "readonly" },
            "supported": supported,
            "reason": if supported { "" } else { "当前主机网络后端仅支持只读展示" },
            "interface": iface,
            "method": if supported { "static" } else { "dhcp" },
            "address": runtime_addr,
            "gateway": runtime_gw,
            "dns": ["127.0.0.1"],
            "runtime_address": runtime_addr,
            "runtime_gateway": runtime_gw,
            "pending": pending,
        }),
    )
}

#[derive(Deserialize)]
pub(in crate::panel) struct NetworkApplyReq {
    #[serde(default)]
    interface: String,
    #[serde(default)]
    address: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    dry_run: bool,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct NetworkConfirmReq {
    nonce: String,
}

pub(in crate::panel) async fn network_apply(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(req): Json<NetworkApplyReq>,
) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let action = if req.dry_run { "preview" } else { "apply" };
    match panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&token),
            Some(json!({
                "action": action,
                "interface": req.interface,
                "address": req.address,
                "gateway": req.gateway,
            })),
        )
        .await
    {
        Ok(body) => {
            if req.dry_run {
                return json_resp(StatusCode::OK, body);
            }
            let now = SystemTime::now();
            let now_secs = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
            let pending_raw = if body["id"].is_string() {
                &body
            } else {
                &body["pending"]
            };
            let Some(pending) = normalize_network_pending(pending_raw, now_secs) else {
                return json_resp(StatusCode::OK, body);
            };
            let id = pending["id"].as_str().unwrap_or("").to_string();
            let ttl = pending["remaining_sec"].as_u64().unwrap_or(120).max(5);
            let nonce = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
            let deadline_epoch = now_secs.saturating_add(ttl);
            if let Err((st, msg)) = supervisor_call(
                "network.confirm_save",
                json!({
                    "id": id,
                    "nonce": nonce,
                    "token": token,
                    "deadline_epoch": deadline_epoch,
                }),
            )
            .await
            {
                return err_resp(st, "network_confirm_persist_failed", &msg);
            }
            json_resp(
                StatusCode::OK,
                json!({
                    "ok": true,
                    "interface": pending["interface"],
                    "address": pending["applied"]["address"],
                    "gateway": pending["applied"]["gateway"],
                    "pending": pending,
                    "confirm_nonce": nonce,
                    "rollback_after_sec": ttl,
                }),
            )
        }
        Err(st) => err_resp(st, "network_apply_failed", "网络配置应用失败"),
    }
}

pub(in crate::panel) async fn network_confirm(
    State(panel): State<Panel>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut matched_nonce = false;
    let (token, known_id) = if headers.contains_key(header::AUTHORIZATION) {
        match require_auth(&panel, &headers).await {
            Ok(t) => (t, None),
            Err(r) => return r,
        }
    } else {
        let Ok(req) = serde_json::from_slice::<NetworkConfirmReq>(&body) else {
            return err_resp(StatusCode::UNAUTHORIZED, "unauthorized", "missing bearer token or confirm nonce");
        };
        let supplied = req.nonce.trim();
        if supplied.is_empty() {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid or expired confirm nonce",
            );
        }
        let taken = match supervisor_call("network.confirm_take", json!({ "nonce": supplied })).await
        {
            Ok(v) if v["matched"] == true => v,
            Ok(_) => {
                return err_resp(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "invalid or expired confirm nonce",
                );
            }
            Err((st, msg)) => {
                return err_resp(st, "network_confirm_unavailable", &msg);
            }
        };
        let (Some(tok), Some(id)) = (
            taken["token"].as_str().map(str::to_owned),
            taken["id"].as_str().map(str::to_owned),
        ) else {
            return err_resp(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid or expired confirm nonce",
            );
        };
        matched_nonce = true;
        (tok, Some(id))
    };

    let id = if let Some(id) = known_id {
        id
    } else {
        let status = match panel
            .request(Method::GET, "/api/v1/network", Some(&token), None)
            .await
        {
            Ok(v) => v,
            Err(st) => return err_resp(st, "network_status_failed", "查询网络变更状态失败"),
        };
        let Some(id) = status["pending"]["id"].as_str() else {
            return err_resp(StatusCode::CONFLICT, "no_pending", "当前无待确认的网络变更");
        };
        id.to_string()
    };

    match panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&token),
            Some(json!({ "action": "confirm", "id": id })),
        )
        .await
    {
        Ok(res) => match res["state"].as_str() {
            Some("confirmed") => {
                let _ = supervisor_call("network.confirm_clear", json!({ "id": id })).await;
                json_resp(
                    StatusCode::OK,
                    json!({ "ok": true, "state": "confirmed", "via_nonce": matched_nonce }),
                )
            }
            Some("idle") => {
                let _ = supervisor_call("network.confirm_clear", json!({ "id": id })).await;
                err_resp(StatusCode::CONFLICT, "no_pending", "当前无待确认的网络变更")
            }
            _ => err_resp(
                StatusCode::BAD_GATEWAY,
                "network_confirm_failed",
                "确认网络变更返回异常状态",
            ),
        },
        Err(st) => err_resp(st, "network_confirm_failed", "确认网络变更失败"),
    }
}

pub(in crate::panel) async fn network_rollback(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    let token = match require_auth(&panel, &headers).await {
        Ok(t) => t,
        Err(r) => return r,
    };
    let status = match panel
        .request(Method::GET, "/api/v1/network", Some(&token), None)
        .await
    {
        Ok(v) => v,
        Err(st) => return err_resp(st, "network_status_failed", "查询网络变更状态失败"),
    };
    let Some(id) = status["pending"]["id"].as_str() else {
        return err_resp(StatusCode::CONFLICT, "no_pending", "当前无待回退的网络变更");
    };
    match panel
        .request(
            Method::POST,
            "/api/v1/network",
            Some(&token),
            Some(json!({ "action": "rollback", "id": id })),
        )
        .await
    {
        Ok(res) => match res["state"].as_str() {
            Some("rolled_back") => {
                let _ = supervisor_call("network.confirm_clear", json!({ "id": id })).await;
                json_resp(StatusCode::OK, json!({ "ok": true, "state": "rolled_back" }))
            }
            Some("idle") => {
                let _ = supervisor_call("network.confirm_clear", json!({ "id": id })).await;
                err_resp(StatusCode::CONFLICT, "no_pending", "当前无待回退的网络变更")
            }
            _ => err_resp(
                StatusCode::BAD_GATEWAY,
                "network_rollback_failed",
                "回退网络变更返回异常状态",
            ),
        },
        Err(st) => err_resp(st, "network_rollback_failed", "回退网络变更失败"),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn normalizes_network_pending_contract_and_ct_eq() {
        use super::{super::ct_eq, normalize_network_pending};
        use serde_json::json;

        assert!(ct_eq("abc123", "abc123"));
        assert!(!ct_eq("abc123", "abc124"));
        assert!(!ct_eq("", ""));

        let raw = json!({
            "id": "job-42",
            "interface": "eth0",
            "address": "192.168.10.2/24",
            "gateway": "192.168.10.1",
            "previous_address": "192.168.0.142/24",
            "previous_gateway": "192.168.0.1",
            "deadline": 1_800_000_120u64,
        });
        let norm = normalize_network_pending(&raw, 1_800_000_000u64).unwrap();
        assert_eq!(norm["previous"]["address"], "192.168.0.142/24");
        assert_eq!(norm["previous"]["gateway"], "192.168.0.1");
        assert_eq!(norm["applied"]["address"], "192.168.10.2/24");
        assert_eq!(norm["applied"]["gateway"], "192.168.10.1");
        assert_eq!(norm["remaining_sec"], 120);
        assert!(norm["deadline"].as_str().unwrap().ends_with('Z'));
    }
}

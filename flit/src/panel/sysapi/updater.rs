use std::{io::Write, path::Path, time::Duration};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::{Value, json};
use uuid::Uuid;

use super::{Panel, err_resp, json_resp, require_auth, supervisor_call, supervisor_control_apply};

pub(in crate::panel) async fn updater_healthz() -> Response {
    json_resp(
        StatusCode::OK,
        json!({
            "ok": true,
            "engine": "flit-panel",
            "managed_by_bundle": true,
        }),
    )
}

pub(super) fn current_deb_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    }
}

pub(crate) fn validate_manifest_url(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("更新源 URL 长度超限或包含非法字符");
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.is_empty() || authority.contains('@') {
            return Err("HTTPS 更新源主机名无效");
        }
        let host = authority.split(':').next().unwrap_or("");
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>()
            && (ip.is_link_local() || ip.is_unspecified())
        {
            return Err("禁止使用链路本地或未指定地址作为更新源");
        }
        return Ok(trimmed.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        if authority.contains('@') || authority.is_empty() {
            return Err("HTTP 更新源主机名无效");
        }
        let host = authority.split(':').next().unwrap_or("");
        let Ok(ip) = host.parse::<std::net::Ipv4Addr>() else {
            return Err("HTTP 仅允许局域网 IPv4 地址，公网请使用 HTTPS");
        };
        if ip.is_link_local() || ip.is_unspecified() {
            return Err("禁止使用链路本地或未指定地址作为更新源");
        }
        if ip.is_private() || ip.is_loopback() {
            return Ok(trimmed.to_owned());
        }
        return Err("HTTP 仅允许局域网私网或回环地址，公网请使用 HTTPS");
    }
    Err("更新源仅支持 https:// 或局域网 http://")
}

fn split_pre_and_rev(rest: &str, allow_bare_rev: bool) -> (String, u64) {
    if rest.is_empty() {
        return (String::new(), 0);
    }
    if allow_bare_rev {
        if let Ok(rev) = rest.parse::<u64>() {
            return (String::new(), rev);
        }
    }
    if let Some((left, right)) = rest.rsplit_once('-') {
        if let Ok(rev) = right.parse::<u64>() {
            return (left.to_owned(), rev);
        }
    }
    (rest.to_owned(), 0)
}

fn parse_simple_semver(raw: &str) -> Option<(u64, u64, u64, String, u64)> {
    let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core, pre, rev) = if let Some((c, rest)) = s.split_once('~') {
        let (p, r) = split_pre_and_rev(rest, false);
        (c, p, r)
    } else if let Some((c, rest)) = s.split_once('-') {
        let (p, r) = split_pre_and_rev(rest, true);
        (c, p, r)
    } else {
        (s, String::new(), 0)
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, pre, rev))
}

pub(crate) fn is_newer_version(latest: &str, current: &str) -> bool {
    let (Some((la, lb, lc, lp, lrev)), Some((ca, cb, cc, cp, crev))) =
        (parse_simple_semver(latest), parse_simple_semver(current))
    else {
        return false;
    };
    if (la, lb, lc) != (ca, cb, cc) {
        return (la, lb, lc) > (ca, cb, cc);
    }
    match (lp.is_empty(), cp.is_empty()) {
        (true, false) => return true,
        (false, true) => return false,
        (true, true) => {}
        (false, false) => {
            let lparts: Vec<&str> = lp.split('.').collect();
            let cparts: Vec<&str> = cp.split('.').collect();
            for i in 0..lparts.len().max(cparts.len()) {
                match (lparts.get(i), cparts.get(i)) {
                    (None, Some(_)) => return false,
                    (Some(_), None) => return true,
                    (Some(l), Some(c)) if l != c => {
                        return match (l.parse::<u64>(), c.parse::<u64>()) {
                            (Ok(ln), Ok(cn)) => ln > cn,
                            (Ok(_), Err(_)) => false,
                            (Err(_), Ok(_)) => true,
                            _ => l > c,
                        };
                    }
                    _ => {}
                }
            }
        }
    }
    lrev > crev
}

pub(crate) fn manifest_base_url(manifest_url: &str) -> Option<String> {
    let valid = validate_manifest_url(manifest_url).ok()?;
    if valid.is_empty() {
        return None;
    }
    let scheme_end = valid.find("://")? + 3;
    let slash = valid[scheme_end..].rfind('/')?;
    Some(valid[..scheme_end + slash].trim_end_matches('/').to_owned())
}

pub(super) fn extract_manifest_url_from_extras(v: &Value) -> String {
    match v.get("manifest_url") {
        Some(val) => val.as_str().unwrap_or("").trim().to_owned(),
        None => crate::setup::DEFAULT_MANIFEST_URL.to_owned(),
    }
}

pub(in crate::panel) fn read_configured_manifest_url_sync() -> String {
    if !flit_config::supervisor::is_available() {
        return String::new();
    }
    let sock = flit_config::supervisor::socket_path();
    flit_config::supervisor::call(&sock, "host.extras", json!({}))
        .ok()
        .map(|v| extract_manifest_url_from_extras(&v))
        .unwrap_or_default()
}

pub(in crate::panel) async fn read_configured_manifest_url() -> String {
    if !flit_config::supervisor::is_available() {
        return String::new();
    }
    let sock = flit_config::supervisor::socket_path();
    tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(&sock, "host.extras", json!({}))
    })
    .await
    .ok()
    .and_then(|r| r.ok())
    .map(|v| extract_manifest_url_from_extras(&v))
    .unwrap_or_default()
}

pub(super) async fn fetch_manifest_json(client: &reqwest::Client) -> Option<(String, Value)> {
    let manifest_url = read_configured_manifest_url().await;
    let valid = validate_manifest_url(&manifest_url).ok()?;
    if valid.is_empty() {
        return None;
    }
    let resp = client
        .get(&valid)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let body = resp.json::<Value>().await.ok()?;
    Some((valid, body))
}

pub(in crate::panel) async fn updater_save_manifest(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let raw = body["manifest_url"].as_str().unwrap_or("");
    let url = match validate_manifest_url(raw) {
        Ok(u) => u,
        Err(msg) => return err_resp(StatusCode::BAD_REQUEST, "invalid_manifest_url", msg),
    };
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let url_send = url.clone();
    match supervisor_control_apply(json!({
        "source": "panel.updater_manifest",
        "extras_patch": { "manifest_url": url_send },
        "reload_core": false,
        "reload_oxidns": false,
    }))
    .await
    {
        Ok(_) => json_resp(StatusCode::OK, json!({ "ok": true, "manifest_url": url })),
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "manifest_save_failed"
            };
            err_resp(st, code, &msg)
        }
    }
}

pub(in crate::panel) async fn updater_upload(
    State(panel): State<Panel>,
    headers: HeaderMap,
    mut fields: axum::extract::Multipart,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let upload_dir = Path::new(crate::upgrade::UPLOAD_DIR);
    if let Err(e) = std::fs::create_dir_all(upload_dir) {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "upload_dir_error",
            &e.to_string(),
        );
    }

    let mut saved: Option<(std::path::PathBuf, String)> = None;
    while let Ok(Some(mut field)) = fields.next_field().await {
        let name = field.name().unwrap_or("");
        if !matches!(name, "package" | "file" | "deb") {
            continue;
        }
        let dest = upload_dir.join(format!("{}.deb", Uuid::new_v4()));
        let mut file = match std::fs::File::create(&dest) {
            Ok(f) => f,
            Err(e) => {
                return err_resp(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "upload_write_failed",
                    &e.to_string(),
                );
            }
        };
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut head = Vec::with_capacity(8);
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    total += chunk.len() as u64;
                    if total > 128 * 1024 * 1024 {
                        let _ = std::fs::remove_file(&dest);
                        return err_resp(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "package_too_large",
                            "安装包超过 128MB 限制",
                        );
                    }
                    if head.len() < 8 {
                        let need = 8 - head.len();
                        head.extend_from_slice(&chunk[..chunk.len().min(need)]);
                    }
                    hasher.update(&chunk);
                    if let Err(e) = file.write_all(&chunk) {
                        let _ = std::fs::remove_file(&dest);
                        return err_resp(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "upload_write_failed",
                            &e.to_string(),
                        );
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    let _ = std::fs::remove_file(&dest);
                    return err_resp(StatusCode::BAD_REQUEST, "upload_stream_error", "读取上传流失败");
                }
            }
        }
        if let Err(e) = file.flush().and_then(|()| file.sync_all()) {
            let _ = std::fs::remove_file(&dest);
            return err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "upload_sync_failed",
                &e.to_string(),
            );
        }
        if head.as_slice() != b"!<arch>\n" {
            let _ = std::fs::remove_file(&dest);
            return err_resp(
                StatusCode::BAD_REQUEST,
                "invalid_deb",
                "上传的文件不是有效的 Debian (.deb) 安装包",
            );
        }
        let sha = format!("{:x}", hasher.finalize());
        saved = Some((dest, sha));
        break;
    }

    let Some((deb_path, sha256)) = saved else {
        return err_resp(StatusCode::BAD_REQUEST, "missing_package", "未找到 package 文件字段");
    };
    let deb_str = deb_path.to_string_lossy().to_string();
    let sha_send = sha256.clone();
    match supervisor_call(
        "job.submit",
        json!({
            "kind": "firmware.upgrade",
            "payload": { "deb_path": deb_str, "deb_sha256": sha_send },
        }),
    )
    .await
    {
        Ok(job) => json_resp(
            StatusCode::ACCEPTED,
            json!({
                "status": "queued",
                "job_id": job["id"],
                "sha256": sha256,
                "unit": "flit-upgrade-worker",
            }),
        ),
        Err((st, msg)) => {
            let _ = std::fs::remove_file(&deb_path);
            let (code, err_msg) = if st == StatusCode::CONFLICT {
                (
                    "upgrade_busy",
                    "已有固件升级任务正在进行，请等待当前升级完成后再上传",
                )
            } else if st == StatusCode::SERVICE_UNAVAILABLE {
                ("supervisor_unavailable", msg.as_str())
            } else {
                ("upgrade_queue_failed", msg.as_str())
            };
            err_resp(st, code, err_msg)
        }
    }
}

pub(in crate::panel) async fn updater_upgrade(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let state = match supervisor_call("control.state", json!({})).await {
        Ok(v) => v,
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "upgrade_state_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    let raw_manifest = state["defaults"]["manifest_url"]
        .as_str()
        .unwrap_or("")
        .trim();
    if raw_manifest.is_empty() {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "manifest_not_configured",
            "尚未配置更新源 URL，请先配置 release.json 地址或上传本地 .deb 安装包",
        );
    }
    let Ok(manifest_url) = validate_manifest_url(raw_manifest) else {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "invalid_manifest_url",
            "配置的更新源 URL 无效",
        );
    };
    let job = match supervisor_call(
        "job.submit",
        json!({
            "kind": "firmware.upgrade",
            "payload": { "manifest_url": manifest_url },
        }),
    )
    .await
    {
        Ok(v) => v,
        Err((StatusCode::CONFLICT, _)) => {
            if let Ok(fresh) = supervisor_call("control.state", json!({})).await
                && let Some(active) = fresh["active_jobs"].as_array().and_then(|jobs| {
                    jobs.iter().find(|j| {
                        j["kind"].as_str() == Some("firmware.upgrade")
                            && matches!(j["state"].as_str(), Some("queued" | "running"))
                    })
                })
            {
                let version = active["result"]["target_version"]
                    .as_str()
                    .or_else(|| active["payload"]["target_version"].as_str())
                    .filter(|s| !s.is_empty());
                return json_resp(
                    StatusCode::ACCEPTED,
                    json!({
                        "status": "running",
                        "attached": true,
                        "job_id": active["id"],
                        "version": version,
                        "sha256": active["result"]["deb_sha256"].as_str().unwrap_or(""),
                        "unit": "flit-upgrade-worker",
                    }),
                );
            }
            return err_resp(
                StatusCode::CONFLICT,
                "upgrade_busy",
                "已有固件升级任务正在进行，请稍后刷新查看进度",
            );
        }
        Err((st, msg)) => {
            let code = if st == StatusCode::SERVICE_UNAVAILABLE {
                "supervisor_unavailable"
            } else {
                "upgrade_queue_failed"
            };
            return err_resp(st, code, &msg);
        }
    };
    json_resp(
        StatusCode::ACCEPTED,
        json!({
            "status": "queued",
            "job_id": job["id"],
            "version": job["result"]["target_version"],
            "sha256": job["result"]["deb_sha256"].as_str().unwrap_or(""),
            "unit": "flit-upgrade-worker",
        }),
    )
}

async fn current_installed_version() -> String {
    tokio::task::spawn_blocking(|| {
        std::process::Command::new("dpkg-query")
            .args(["-W", "-f=${Version}", "flit-gateway"])
            .output()
            .ok()
            .filter(|out| out.status.success())
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_owned())
            .filter(|s| !s.is_empty())
    })
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned())
}

pub(in crate::panel) async fn updater_check(State(panel): State<Panel>, headers: HeaderMap) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let ver = current_installed_version().await;
    let arch = current_deb_arch();
    let manifest_url = read_configured_manifest_url().await;
    let can_rollback = Path::new(crate::upgrade::PREVIOUS).is_file();

    if manifest_url.is_empty() {
        return json_resp(
            StatusCode::OK,
            json!({
                "managed_by_bundle": true,
                "core_checked": false,
                "current": ver,
                "latest": null,
                "has_update": false,
                "arch": arch,
                "manifest_url": "",
                "can_rollback": can_rollback,
                "geodata": { "checked": false, "has_update": false },
            }),
        );
    }

    let manifest_res = panel
        .client
        .get(&manifest_url)
        .timeout(Duration::from_secs(10))
        .send()
        .await;
    match manifest_res {
        Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
            Ok(manifest) => {
                let latest = manifest["version"].as_str().map(str::to_owned);
                let has_update = latest
                    .as_deref()
                    .is_some_and(|l| is_newer_version(l, &ver));
                let arch_entry = &manifest["arch"][arch];
                json_resp(
                    StatusCode::OK,
                    json!({
                        "managed_by_bundle": true,
                        "core_checked": true,
                        "current": ver,
                        "latest": latest,
                        "has_update": has_update,
                        "published_at": manifest["published_at"],
                        "arch": arch,
                        "manifest_url": manifest_url,
                        "deb_url": arch_entry["deb_url"],
                        "deb_sha256": arch_entry["deb_sha256"],
                        "can_rollback": can_rollback,
                        "geodata": { "checked": false, "has_update": false },
                    }),
                )
            }
            Err(_) => json_resp(
                StatusCode::OK,
                json!({
                    "managed_by_bundle": true,
                    "core_checked": false,
                    "current": ver,
                    "latest": null,
                    "has_update": false,
                    "arch": arch,
                    "manifest_url": manifest_url,
                    "can_rollback": can_rollback,
                    "error_message": "更新清单 JSON 格式无效",
                    "geodata": { "checked": false, "has_update": false },
                }),
            ),
        },
        _ => json_resp(
            StatusCode::OK,
            json!({
                "managed_by_bundle": true,
                "core_checked": false,
                "current": ver,
                "latest": null,
                "has_update": false,
                "arch": arch,
                "manifest_url": manifest_url,
                "can_rollback": can_rollback,
                "error_message": "无法连接更新源地址",
                "geodata": { "checked": false, "has_update": false },
            }),
        ),
    }
}

pub(in crate::panel) async fn backup_export(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    let passphrase = body["passphrase"].as_str().unwrap_or("").to_owned();
    if passphrase.len() < 6 {
        return err_resp(StatusCode::BAD_REQUEST, "weak_passphrase", "备份口令至少 6 位");
    }
    let include_admin_db = body["include_admin_db"].as_bool().unwrap_or(false);
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let sock = flit_config::supervisor::socket_path();
    let res = tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(
            &sock,
            "system.backup_export",
            json!({ "passphrase": passphrase, "include_admin_db": include_admin_db }),
        )
    })
    .await;
    match res {
        Ok(Ok(val)) => {
            let Some(b64) = val["backup_b64"].as_str() else {
                return err_resp(StatusCode::BAD_GATEWAY, "empty_backup", "未返回备份数据");
            };
            let Ok(bytes) = flit_config::backup::decode_b64(b64) else {
                return err_resp(StatusCode::BAD_GATEWAY, "corrupt_backup", "备份编码无效");
            };
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, HeaderValue::from_static("application/octet-stream")),
                    (
                        header::CONTENT_DISPOSITION,
                        HeaderValue::from_static("attachment; filename=\"flit-backup.flitbak\""),
                    ),
                    (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                    (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
                ],
                bytes,
            )
                .into_response()
        }
        Ok(Err(e)) => err_resp(StatusCode::BAD_GATEWAY, "backup_export_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

pub(in crate::panel) async fn backup_import(
    State(panel): State<Panel>,
    headers: HeaderMap,
    mut fields: axum::extract::Multipart,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let mut passphrase = String::new();
    let mut backup_bytes: Option<Vec<u8>> = None;
    while let Ok(Some(field)) = fields.next_field().await {
        match field.name() {
            Some("passphrase") => {
                if let Ok(t) = field.text().await {
                    passphrase = t;
                }
            }
            Some("backup") | Some("file") => {
                if let Ok(b) = field.bytes().await {
                    backup_bytes = Some(b.to_vec());
                }
            }
            _ => {}
        }
    }
    if passphrase.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "missing_passphrase", "请输入备份解密口令");
    }
    let Some(bytes) = backup_bytes else {
        return err_resp(StatusCode::BAD_REQUEST, "missing_backup", "请上传 .flitbak 备份文件");
    };
    let b64 = flit_config::backup::encode_b64(&bytes);
    let sock = flit_config::supervisor::socket_path();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(
            &sock,
            "system.backup_import",
            json!({ "passphrase": passphrase, "backup_b64": b64 }),
        )
    })
    .await
    {
        Ok(Ok(outcome)) => json_resp(StatusCode::OK, json!({ "ok": true, "outcome": outcome })),
        Ok(Err(e)) => err_resp(StatusCode::BAD_REQUEST, "backup_import_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

pub(in crate::panel) async fn factory_reset(
    State(panel): State<Panel>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if let Err(resp) = require_auth(&panel, &headers).await {
        return resp;
    }
    if body["confirm"].as_str() != Some("RESET") {
        return err_resp(
            StatusCode::BAD_REQUEST,
            "confirmation_required",
            "请输入 RESET 确认恢复出厂设置",
        );
    }
    if !flit_config::supervisor::is_available() {
        return err_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "supervisor_unavailable",
            "守护进程控制通道不可用",
        );
    }
    let sock = flit_config::supervisor::socket_path();
    match tokio::task::spawn_blocking(move || {
        flit_config::supervisor::call(&sock, "system.factory_reset", json!({ "confirm": true }))
    })
    .await
    {
        Ok(Ok(res)) => json_resp(StatusCode::OK, res),
        Ok(Err(e)) => err_resp(StatusCode::BAD_GATEWAY, "factory_reset_failed", &format!("{e:#}")),
        Err(e) => err_resp(StatusCode::INTERNAL_SERVER_ERROR, "join_error", &e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn validates_manifest_url_and_semver() {
        assert_eq!(super::validate_manifest_url("").unwrap(), "");
        assert!(super::validate_manifest_url("https://relay.example.com/flit/release.json").is_ok());
        assert!(super::validate_manifest_url("http://192.168.0.111/flit/release.json").is_ok());
        assert!(super::validate_manifest_url("http://10.0.0.5:8080/release.json").is_ok());
        assert!(super::validate_manifest_url("http://evil.example.com/release.json").is_err());
        assert!(super::validate_manifest_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(super::validate_manifest_url("https://169.254.169.254/release.json").is_err());
        assert!(super::validate_manifest_url("http://0.0.0.0/release.json").is_err());
        assert!(super::validate_manifest_url("file:///etc/passwd").is_err());
        assert!(super::validate_manifest_url("https://user:pass@relay.example.com/r.json").is_err());

        assert!(super::is_newer_version("0.2.0", "0.1.0-alpha.2"));
        assert!(super::is_newer_version("v0.1.0-alpha.10", "0.1.0-alpha.2"));
        assert!(!super::is_newer_version("0.1.0-alpha.2", "0.1.0-alpha.2"));
        assert!(!super::is_newer_version("0.1.0-alpha.1", "0.1.0"));
        assert!(super::is_newer_version("0.1.0~alpha.2-48", "0.1.0~alpha.2-47"));
        assert!(!super::is_newer_version("0.1.0~alpha.2-47", "0.1.0~alpha.2-47"));
        assert!(!super::is_newer_version("0.1.0~alpha.2-47", "0.1.0~alpha.2-48"));
        assert!(super::is_newer_version("0.1.0~alpha.2-48", "0.1.0-alpha.2"));
        assert!(super::is_newer_version("0.1.0-48", "0.1.0~alpha.2-47"));
        assert!(super::is_newer_version("0.1.0-2", "0.1.0-1"));
    }

    #[test]
    fn extract_manifest_url_from_extras_handles_missing_and_empty() {
        let missing = serde_json::json!({"cake": true});
        assert_eq!(
            super::extract_manifest_url_from_extras(&missing),
            crate::setup::DEFAULT_MANIFEST_URL
        );

        let disabled = serde_json::json!({"manifest_url": ""});
        assert_eq!(super::extract_manifest_url_from_extras(&disabled), "");

        let custom = serde_json::json!({"manifest_url": " https://example.com/release.json "});
        assert_eq!(
            super::extract_manifest_url_from_extras(&custom),
            "https://example.com/release.json"
        );
    }
}

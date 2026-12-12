//! Adapt the existing Vue form to OxiDNS plugins without rebuilding unrelated rules.
use super::{Panel, host};
use axum::http::StatusCode;
use reqwest::Method;
use serde_json::{Value, json};

const SCALARS: &[(&str, &str, &str)] = &[
    ("main_cache", "size", "cache_size_main"),
    ("cache_remote", "size", "cache_size_remote"),
    ("cache_cn", "size", "cache_size_cn"),
    ("main_cache", "lazy_cache_ttl", "lazy_cache_ttl"),
    ("fallback_cn", "threshold", "cn_fallback_threshold_ms"),
    ("recorder", "retention_days", "query_retention_days"),
];

pub(super) fn form(text: &str) -> Option<Value> {
    let doc: Value = serde_yaml::from_str(text).ok()?;
    let mut out = json!({"mode":"frontend","adblock_enabled":false,"ip_selector_enabled":false,"block_aaaa_https":false,"query_recorder_enabled":false,"learn_domain_enabled":false});
    for p in doc["plugins"].as_array()? {
        let tag = p["tag"].as_str()?;
        let args = &p["args"];
        for &(t, k, f) in SCALARS {
            if tag == t {
                out[f] = args[k].clone();
            }
        }
        if let Some(f) = forward(tag) {
            out[f] = Value::Array(
                args["upstreams"]
                    .as_array()?
                    .iter()
                    .map(|v| v["addr"].clone())
                    .collect(),
            );
        }
        if let Some(seq) = args.as_array() {
            for rule in seq {
                if let Some(k) = switch(rule)
                    && !disabled(rule)
                {
                    out[k] = json!(true);
                }
            }
        }
    }
    Some(out)
}

fn forward(tag: &str) -> Option<&'static str> {
    match tag {
        "forward_cn" => Some("cn_upstreams"),
        "forward_remote" => Some("remote_upstreams"),
        _ => None,
    }
}
fn switch(rule: &Value) -> Option<&'static str> {
    match rule["exec"].as_str()? {
        "$block_ads" => Some("adblock_enabled"),
        "$cn_ip_selector" => Some("ip_selector_enabled"),
        "$block_nodata" => Some("block_aaaa_https"),
        "$recorder" => Some("query_recorder_enabled"),
        "$learn_cn" => Some("learn_domain_enabled"),
        _ => None,
    }
}
// OxiDNS ANDs a list of matchers. This contradictory pair disables a step
// reversibly, preserving its previous conditions and position in the sequence.
fn disabled(rule: &Value) -> bool {
    rule["matches"][0] == "qtype A" && rule["matches"][1] == "!qtype A"
}
fn patch(text: &str, body: &Value) -> Option<String> {
    let mut doc: Value = serde_yaml::from_str(text).ok()?;
    let mut recognized = false;
    for p in doc["plugins"].as_array_mut()? {
        let tag = p["tag"].as_str()?.to_owned();
        let args = &mut p["args"];
        if tag == "adguard_custom" && body["bind_subscription_rules"] == true {
            let files = args["files"].as_array_mut()?;
            let file = json!(super::dns::ADBLOCK_COMPILED_PATH);
            if !files.contains(&file) {
                files.push(file);
            }
            recognized = true;
        }
        for &(t, k, f) in SCALARS {
            if tag == t && !body[f].is_null() {
                let n = body[f].as_u64()?;
                if n > 16777216 || (n == 0 && k != "lazy_cache_ttl") {
                    return None;
                }
                args[k] = json!(n);
                recognized = true;
            }
        }
        if let Some(f) = forward(&tag)
            && !body[f].is_null()
        {
            let old = args["upstreams"].as_array()?;
            let list = body[f].as_array()?;
            if list.is_empty() || list.len() > 32 {
                return None;
            }
            let mut new = vec![];
            for (i, v) in list.iter().enumerate() {
                let addr = v.as_str()?.trim();
                if addr.is_empty() || addr.len() > 2048 || addr.chars().any(char::is_control) {
                    return None;
                }
                let mut item = old
                    .iter()
                    .find(|u| u["addr"] == addr)
                    .or_else(|| old.get(i))
                    .or_else(|| old.first())?
                    .clone();
                if !item.is_object() {
                    return None;
                }
                item["addr"] = json!(addr);
                new.push(item);
            }
            args["upstreams"] = Value::Array(new);
            recognized = true;
        }
        if let Some(seq) = args.as_array_mut() {
            for rule in seq {
                if let Some(key) = switch(rule)
                    && let Some(enable) = body[key].as_bool()
                {
                    recognized = true;
                    if enable == disabled(rule) {
                        let mut m = match rule.get("matches") {
                            None => vec![],
                            Some(Value::Array(a)) => a.clone(),
                            Some(v) => vec![v.clone()],
                        };
                        if enable {
                            m.drain(..2);
                        } else {
                            m.splice(..0, [json!("qtype A"), json!("!qtype A")]);
                        }
                        if m.is_empty() {
                            rule.as_object_mut()?.remove("matches");
                        } else {
                            rule["matches"] = Value::Array(m);
                        }
                    }
                }
            }
        }
    }
    if !recognized {
        return None;
    }
    serde_yaml::to_string(&doc).ok()
}

pub(super) async fn update(panel: &Panel, body: &Value) -> Result<(), StatusCode> {
    let _guard = panel.sys.dns_rules_lock.lock().await;
    update_locked(panel, body).await
}

pub(super) async fn update_locked(panel: &Panel, body: &Value) -> Result<(), StatusCode> {
    let old = host::dns_json(&panel.client, Method::GET, "/api/config", None).await?;
    let original = old["content"].as_str().ok_or(StatusCode::BAD_GATEWAY)?;
    let version = old["version"].as_str().ok_or(StatusCode::BAD_GATEWAY)?;
    let text = if let Some(raw) = body["content"].as_str() {
        if body["base_version"] != version {
            return Err(StatusCode::CONFLICT);
        }
        raw.to_owned()
    } else {
        patch(original, body).ok_or(StatusCode::UNPROCESSABLE_ENTITY)?
    };
    if original == text {
        return host::dns_action(&panel.client, true).await;
    }
    let saved = host::save_dns_config(&panel.client, version, &text).await?;
    if let Err(st) = host::dns_action(&panel.client, true).await {
        let next = saved["version"]
            .as_str()
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        host::save_dns_config(&panel.client, next, original).await?;
        host::dns_action(&panel.client, true).await?;
        return Err(st);
    }
    Ok(())
}

#[test]
fn preserves_proxy_and_restores_sequence() {
    let raw = "plugins:\n- tag: forward_remote\n  args:\n    upstreams: [{addr: '1.1.1.1', socks5: 'localhost:123'}]\n- tag: seq_main\n  args: [{exec: '$block_ads', matches: 'qname $ads'}]\n";
    let new = patch(
        raw,
        &json!({"remote_upstreams":["8.8.8.8"],"adblock_enabled":false}),
    )
    .unwrap();
    assert!(new.contains("localhost:123"));
    assert_eq!(form(&new).unwrap()["adblock_enabled"], false);
    let restored = patch(&new, &json!({"adblock_enabled":true})).unwrap();
    assert_eq!(form(&restored).unwrap()["adblock_enabled"], true);
    assert!(restored.contains("qname $ads"));
}

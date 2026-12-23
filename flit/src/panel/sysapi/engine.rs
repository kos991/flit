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
    let (guard, auto) = super::managed::flags(doc["plugins"].as_array()?);
    out["cn_ip_guard"] = json!(guard);
    out["cn_ip_auto_update"] = json!(auto);
    if !guard {
        out["learn_domain_enabled"] = json!(false);
        out["ip_selector_enabled"] = json!(false);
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
pub(crate) fn bind_subscription_rules_yaml(text: &str, subs_path: &str) -> Option<String> {
    let mut doc: Value = serde_yaml::from_str(text).ok()?;
    let plugins = doc["plugins"].as_array_mut()?;
    let mut bound = false;
    for p in plugins.iter_mut() {
        if p["tag"].as_str() == Some("adguard_custom") {
            let files = p["args"]["files"].as_array_mut()?;
            if subs_path != super::dns::ADBLOCK_COMPILED_PATH {
                for entry in files.iter_mut() {
                    if entry.as_str() == Some(super::dns::ADBLOCK_COMPILED_PATH) {
                        *entry = json!(subs_path);
                    }
                }
            }
            let file = json!(subs_path);
            if !files.contains(&file) {
                files.push(file);
            }
            bound = true;
        }
    }
    if !bound {
        return None;
    }
    super::managed::prune_redundant_geosite_ads(plugins);
    serde_yaml::to_string(&doc).ok()
}

fn patch(text: &str, body: &Value) -> Option<String> {
    let mut doc: Value = serde_yaml::from_str(text).ok()?;
    for k in [
        "cn_ip_guard",
        "cn_ip_auto_update",
        "adblock_enabled",
        "learn_domain_enabled",
        "ip_selector_enabled",
        "query_recorder_enabled",
        "block_aaaa_https",
    ] {
        if body.get(k).is_some() && !body[k].is_boolean() {
            return None;
        }
    }
    let mut recognized = super::managed::ensure(doc["plugins"].as_array_mut()?, body)?;
    let guard = super::managed::flags(doc["plugins"].as_array()?).0;
    if !guard
        && body["cn_ip_guard"].is_null()
        && (body["ip_selector_enabled"] == true
            || body["learn_domain_enabled"] == true
            || body["cn_ip_auto_update"] == true)
    {
        return None;
    }
    let mut bound_subs = false;
    for p in doc["plugins"].as_array_mut()? {
        let tag = p["tag"].as_str()?.to_owned();
        let args = &mut p["args"];
        if tag == "adguard_custom" && body["bind_subscription_rules"] == true {
            let files = args["files"].as_array_mut()?;
            let runtime_path = super::dns::runtime_oxidns_file("adguard_subs.txt");
            if runtime_path != super::dns::ADBLOCK_COMPILED_PATH {
                for entry in files.iter_mut() {
                    if entry.as_str() == Some(super::dns::ADBLOCK_COMPILED_PATH) {
                        *entry = json!(runtime_path);
                    }
                }
            }
            let file = json!(runtime_path);
            if !files.contains(&file) {
                files.push(file);
            }
            bound_subs = true;
            recognized = true;
        }
        for &(t, k, f) in SCALARS {
            if tag == t && !body[f].is_null() {
                let n = body[f].as_u64()?;
                if n > 16777216 || (n == 0 && k != "lazy_cache_ttl") {
                    return None;
                }
                if (k == "retention_days" && n > 365) || (k == "threshold" && n > 60000) {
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
                    let enable = enable
                        && (guard
                            || !matches!(key, "learn_domain_enabled" | "ip_selector_enabled"));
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
    if bound_subs {
        super::managed::prune_redundant_geosite_ads(doc["plugins"].as_array_mut()?);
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
    if flit_config::supervisor::is_available() {
        return super::supervisor_control_apply(json!({
            "source": "panel.dns_engine",
            "files": { "oxidns.yaml": text },
            "reload_core": false,
            "reload_oxidns": true,
        }))
        .await
        .map(|_| ())
        .map_err(|(st, _)| st);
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

#[test]
fn restores_dualcore_switches_preserving_custom_routes() {
    let base = r#"api:
  http: {listen: "127.0.0.1:9099"}
plugins:
- tag: geosite_cn
  type: domain_set
  args: {exps: ["domain:example.test"]}
- tag: forward_cn
  type: forward
  args: {upstreams: [{addr: "udp://127.0.0.1:5454"}]}
- tag: forward_remote
  type: forward
  args: {upstreams: [{addr: "udp://127.0.0.1:5455"}]}
- tag: main_cache
  type: cache
  args: {size: 2048}
- tag: seq_main
  type: sequence
  args:
  - {exec: "$main_cache"}
  - {matches: "qname $geosite_cn", exec: "$forward_cn"}
  - {matches: "has_resp", exec: accept}
  - {exec: "$forward_remote"}
- tag: udp_main
  type: udp_server
  args: {entry: seq_main, listen: "127.0.0.1:5553"}
"#;
    for bad in [
        json!({"cn_ip_guard":"yes"}),
        json!({"remote_upstreams":[]}),
        json!({"learn_domain_enabled":true}),
        json!({"query_recorder_enabled":true,"query_retention_days":400}),
    ] {
        assert!(patch(base, &bad).is_none());
    }
    let flags = [
        "cn_ip_guard",
        "cn_ip_auto_update",
        "learn_domain_enabled",
        "ip_selector_enabled",
        "query_recorder_enabled",
        "adblock_enabled",
        "block_aaaa_https",
    ];
    let mut text = base.to_owned();
    for on in [true, false, true] {
        let mut body = json!({"query_retention_days":5,"cn_fallback_threshold_ms":240});
        for k in flags {
            body[k] = json!(on);
        }
        text = patch(&text, &body).unwrap();
        let status = form(&text).unwrap();
        for k in flags {
            assert_eq!(status[k], on, "{k}");
        }
        assert_eq!(status["query_retention_days"], 5);
        assert_eq!(status["cn_fallback_threshold_ms"], 240);
        assert!(text.contains("127.0.0.1:5455"));
        assert_eq!(text.matches("tag: block_ads").count(), 1);
        assert_eq!(text.matches("tag: daily_cron").count(), usize::from(on));
        if let Some(dir) = std::env::var_os("FLIT_TEST_RENDER_DIR") {
            std::fs::write(
                std::path::Path::new(&dir).join(format!("switches-{on}.yaml")),
                &text,
            )
            .unwrap();
        }
    }
}

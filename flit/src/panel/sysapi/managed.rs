//! Build only missing standard frontend pieces. Never replace an unrelated
//! sequence, a custom forwarder or a user-managed cron job.
use serde_json::{Value, json};

fn has(plugins: &[Value], tag: &str) -> bool {
    plugins.iter().any(|p| p["tag"] == tag)
}
fn add(plugins: &mut Vec<Value>, tag: &str, kind: &str, args: Value) {
    if !has(plugins, tag) {
        plugins.push(json!({"tag":tag,"type":kind,"args":args}));
    }
}
fn steps<'a>(plugins: &'a mut [Value], tag: &str) -> Option<&'a mut Vec<Value>> {
    plugins.iter_mut().find(|p| p["tag"] == tag)?["args"].as_array_mut()
}
fn prepend(seq: &mut Vec<Value>, rule: Value) {
    if !seq.iter().any(|s| {
        s["exec"] == rule["exec"]
            && (s["exec"] != "$block_ads"
                || s["matches"].as_array().and_then(|a| a.last())
                    == rule["matches"].as_array().and_then(|a| a.last()))
    }) {
        let at = seq
            .iter()
            .take_while(|s| s["exec"] == "$metrics" || s["exec"] == "$recorder")
            .count();
        seq.insert(at, rule);
    }
}

pub(super) fn flags(plugins: &[Value]) -> (bool, bool) {
    let guard = plugins
        .iter()
        .filter(|p| p["tag"] == "seq_main")
        .filter_map(|p| p["args"].as_array())
        .flatten()
        .any(|r| r["exec"] == "$seq_unknown_zero_leak" || r["exec"] == "$fallback_cn");
    let cron = plugins
        .iter()
        .filter(|p| p["tag"] == "daily_cron")
        .filter_map(|p| p["args"]["jobs"].as_array())
        .flatten()
        .any(|job| job["name"] == "refresh_cn_ip");
    (guard, cron)
}

fn schedule(plugins: &mut Vec<Value>, on: bool) -> Option<()> {
    let dns_dir = super::dns::runtime_oxidns_dir();
    if on {
        let cn = plugins.iter().find(|p| p["tag"] == "cn_ip")?;
        if !cn["args"]["files"]
            .as_array()?
            .iter()
            .any(|s| matches!(s.as_str(), Some("/etc/flit/oxidns/cn_ip.txt" | "/run/flit/runtime/oxidns/cn_ip.txt")))
        {
            return None;
        }
        add(
            plugins,
            "dl_cnip",
            "download",
            json!({"timeout":"30s","startup_if_missing":false,"downloads":[{"url":"https://cdn.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute","dir":dns_dir,"filename":"cn_ip.txt"}]}),
        );
        add(plugins, "reload_cnip", "reload_provider", json!(["$cn_ip"]));
        add(
            plugins,
            "seq_update_cnip",
            "sequence",
            json!([{"exec":"$dl_cnip"},{"exec":"$reload_cnip"}]),
        );
        add(
            plugins,
            "daily_cron",
            "cron",
            json!({"timezone":"Asia/Shanghai","jobs":[]}),
        );
    }
    if let Some(i) = plugins.iter().position(|p| p["tag"] == "daily_cron") {
        let jobs = plugins[i]["args"]["jobs"].as_array_mut()?;
        if on {
            if !jobs.iter().any(|j| j["name"] == "refresh_cn_ip") {
                jobs.push(json!({"name":"refresh_cn_ip","schedule":"0 4 * * *","executors":["$seq_update_cnip"]}));
            }
        } else {
            jobs.retain(|j| j["name"] != "refresh_cn_ip");
            if jobs.is_empty() {
                plugins.remove(i);
            }
        }
    }
    Some(())
}

fn take_cn_rule_pair(seq: &mut Vec<Value>, matcher: &str) -> Vec<Value> {
    let Some(pos) = seq.iter().position(|s| {
        s["matches"] == matcher && (s["exec"] == "$fallback_cn" || s["exec"] == "$forward_cn")
    }) else {
        return Vec::new();
    };
    let mut out = vec![seq.remove(pos)];
    if seq
        .get(pos)
        .is_some_and(|s| s["matches"] == "has_resp" && s["exec"] == "accept")
    {
        out.push(seq.remove(pos));
    }
    out
}

fn normalize_seq_main_order(seq: &mut Vec<Value>) {
    if !seq
        .iter()
        .any(|s| s["matches"] == "qname $geosite_global" && s["exec"] == "$forward_remote")
    {
        return;
    }
    let apple_cn = take_cn_rule_pair(seq, "qname $geosite_apple_cn");
    let tencent = take_cn_rule_pair(seq, "qname $geosite_tencent");
    let learned = take_cn_rule_pair(seq, "qname $learned_cn");
    let geosite_cn = take_cn_rule_pair(seq, "qname $geosite_cn");
    if apple_cn.is_empty() && tencent.is_empty() && learned.is_empty() && geosite_cn.is_empty() {
        return;
    }
    let Some(global_idx) = seq
        .iter()
        .position(|s| s["matches"] == "qname $geosite_global" && s["exec"] == "$forward_remote")
    else {
        return;
    };
    let mut ordered =
        Vec::with_capacity(apple_cn.len() + tencent.len() + learned.len() + geosite_cn.len());
    ordered.extend(apple_cn);
    ordered.extend(tencent);
    ordered.extend(learned);
    ordered.extend(geosite_cn);
    seq.splice(global_idx..global_idx, ordered);
}

fn has_subscription_adblock(plugins: &[Value], body: &Value) -> bool {
    if body["bind_subscription_rules"] == true {
        return true;
    }
    plugins
        .iter()
        .find(|p| p["tag"] == "adguard_custom")
        .and_then(|p| p["args"]["files"].as_array())
        .is_some_and(|files| {
            files.iter().any(|f| {
                matches!(
                    f.as_str(),
                    Some("/etc/flit/oxidns/adguard_subs.txt" | "/run/flit/runtime/oxidns/adguard_subs.txt")
                )
            })
        })
}

pub(super) fn prune_redundant_geosite_ads(plugins: &mut Vec<Value>) {
    plugins.retain(|p| p["tag"] != "geosite_ads");
    if let Some(seq) = steps(plugins, "seq_main") {
        seq.retain(|s| {
            let is_geosite_ads = match s.get("matches") {
                Some(Value::Array(arr)) => arr.iter().any(|m| m == "qname $geosite_ads"),
                Some(Value::String(text)) => text.contains("qname $geosite_ads"),
                _ => false,
            };
            !(s["exec"] == "$block_ads" && is_geosite_ads)
        });
    }
}

pub(super) fn ensure(plugins: &mut Vec<Value>, body: &Value) -> Option<bool> {
    let (active, auto) = flags(plugins);
    let guard = body["cn_ip_guard"].as_bool().unwrap_or(active);
    let requested = body.get("cn_ip_guard").is_some() || body.get("cn_ip_auto_update").is_some();
    let set = |k: &str| body[k] == true;
    if guard && !active {
        if !has(plugins, "forward_remote") || !has(plugins, "forward_cn") {
            return None;
        }
        add(
            plugins,
            "cn_ip",
            "ip_set",
            json!({"files":[super::dns::runtime_oxidns_file("cn_ip.txt")],"ips":["10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16","172.16.0.0/12","192.168.0.0/16"]}),
        );
        add(
            plugins,
            "seq_cn_verified",
            "sequence",
            json!([{"exec":"$forward_cn"},{"matches":"rcode 3","exec":"accept"},{"matches":"resp_ip $cn_ip","exec":"accept"},{"exec":"drop_resp"}]),
        );
        add(
            plugins,
            "fallback_cn",
            "fallback",
            json!({"primary":"seq_cn_verified","secondary":"forward_remote","threshold":500,"always_standby":false}),
        );
        add(
            plugins,
            "seq_promote_cn",
            "sequence",
            json!([{"exec":"$forward_cn"},{"exec":"accept"}]),
        );
        add(
            plugins,
            "seq_unknown_zero_leak",
            "sequence",
            json!([{"exec":"$forward_remote"},{"matches":"resp_ip $cn_ip","exec":"$seq_promote_cn"},{"exec":"accept"}]),
        );
    }
    if guard != active {
        let seq = steps(plugins, "seq_main")?;
        let last = seq.last_mut()?;
        if last["exec"]
            != if guard {
                "$forward_remote"
            } else {
                "$seq_unknown_zero_leak"
            }
            || !last["matches"].is_null()
        {
            return None;
        }
        last["exec"] = json!(if guard {
            "$seq_unknown_zero_leak"
        } else {
            "$forward_remote"
        });
        for step in seq {
            let m = &step["matches"];
            if (m == "qname $geosite_cn" || m == "qname $learned_cn")
                && (step["exec"] == "$fallback_cn" || step["exec"] == "$forward_cn")
            {
                step["exec"] = json!(if guard { "$fallback_cn" } else { "$forward_cn" });
            }
        }
    }
    if requested {
        schedule(
            plugins,
            guard && body["cn_ip_auto_update"].as_bool().unwrap_or(auto),
        )?;
    }
    if set("adblock_enabled") {
        add(
            plugins,
            "custom_allow",
            "domain_set",
            json!({"files":[super::dns::runtime_oxidns_file("custom_allow.txt")]}),
        );
        add(
            plugins,
            "adguard_custom",
            "adguard_rule",
            json!({"files":[super::dns::runtime_oxidns_file("adguard_custom.txt")]}),
        );
        add(
            plugins,
            "block_ads",
            "black_hole",
            json!({"mode":"nxdomain","short_circuit":true}),
        );
        let use_subs = has_subscription_adblock(plugins, body);
        if use_subs {
            prune_redundant_geosite_ads(plugins);
        } else {
            add(
                plugins,
                "geosite_ads",
                "geosite",
                json!({"file":"/var/lib/flit/geosite.dat","selectors":["category-ads-all"]}),
            );
        }
        let seq = steps(plugins, "seq_main")?;
        prepend(
            seq,
            json!({"matches":["!qname $custom_allow","qname $adguard_custom"],"exec":"$block_ads"}),
        );
        if !use_subs {
            prepend(
                seq,
                json!({"matches":["!qname $custom_allow","qname $geosite_ads"],"exec":"$block_ads"}),
            );
        }
    }
    if set("block_aaaa_https") {
        add(
            plugins,
            "block_nodata",
            "black_hole",
            json!({"mode":"nodata","short_circuit":true}),
        );
        prepend(
            steps(plugins, "seq_main")?,
            json!({"matches":"qtype AAAA HTTPS SVCB","exec":"$block_nodata"}),
        );
    }
    if set("query_recorder_enabled") {
        add(
            plugins,
            "recorder",
            "query_recorder",
            json!({"path":"/var/lib/flit/oxidns/queries.db","retention_days":3,"cleanup_interval_hours":1}),
        );
        prepend(steps(plugins, "seq_main")?, json!({"exec":"$recorder"}));
    }
    // Keep $recorder ahead of short-circuiting $block_ads/$block_nodata steps so blocked queries are audited.
    if let Some(seq) = steps(plugins, "seq_main")
        && let Some(rec_pos) = seq.iter().position(|s| s["exec"] == "$recorder")
        && let Some(block_pos) = seq
            .iter()
            .position(|s| s["exec"] == "$block_ads" || s["exec"] == "$block_nodata")
        && rec_pos > block_pos
    {
        let rec_step = seq.remove(rec_pos);
        let insert_at = seq.iter().take_while(|s| s["exec"] == "$metrics").count();
        seq.insert(insert_at, rec_step);
    }
    if guard && set("ip_selector_enabled") {
        add(
            plugins,
            "cn_ip_selector",
            "ip_selector",
            json!({"selection_mode":"best_within_budget","probe_methods":["tcp:443"],"cache":{"enabled":true}}),
        );
        for name in ["seq_cn_verified", "seq_promote_cn"] {
            let seq = steps(plugins, name)?;
            if !seq.iter().any(|r| r["exec"] == "$cn_ip_selector") {
                let pos = seq.iter().position(|r| r["exec"] == "$forward_cn")?;
                seq.insert(
                    pos + 1,
                    json!({"matches":"resp_ip $cn_ip","exec":"$cn_ip_selector"}),
                );
            }
        }
    }
    if guard && set("learn_domain_enabled") {
        add(
            plugins,
            "learned_cn",
            "dynamic_domain_set",
            json!({"path":super::dns::runtime_oxidns_file("learned_cn.txt")}),
        );
        add(
            plugins,
            "learn_cn",
            "learn_domain",
            json!({"provider":"learned_cn","phase":"after","questions":"first","qtypes":["A"],"success_only":true,"answer_required":true,"rule_kind":"domain","error_mode":"continue"}),
        );
        prepend(
            steps(plugins, "seq_promote_cn")?,
            json!({"exec":"$learn_cn"}),
        );
        let seq = steps(plugins, "seq_main")?;
        if !seq.iter().any(|r| r["matches"] == "qname $learned_cn") {
            let i = seq
                .iter()
                .position(|r| r["matches"] == "qname $geosite_cn")?;
            seq.splice(
                i..i,
                [
                    json!({"matches":"qname $learned_cn","exec":"$fallback_cn"}),
                    json!({"matches":"has_resp","exec":"accept"}),
                ],
            );
        }
    }
    if body["cn_ip_guard"] == false || body["learn_domain_enabled"] == false {
        if let Some(seq) = steps(plugins, "seq_main") {
            if let Some(i) = seq.iter().position(|r| {
                r["matches"] == "qname $learned_cn"
                    && (r["exec"] == "$fallback_cn" || r["exec"] == "$forward_cn")
            }) {
                seq.remove(i);
                if seq.get(i) == Some(&json!({"matches":"has_resp","exec":"accept"})) {
                    seq.remove(i);
                }
            }
        }
    }
    if let Some(seq) = steps(plugins, "seq_main") {
        normalize_seq_main_order(seq);
    }
    Some(requested)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ensure_places_learned_cn_and_geosite_cn_before_geosite_global() {
        let mut plugins = vec![
            json!({"tag": "forward_cn", "type": "forward", "args": {}}),
            json!({"tag": "forward_remote", "type": "forward", "args": {}}),
            json!({"tag": "fallback_cn", "type": "fallback", "args": {}}),
            json!({
                "tag": "seq_main",
                "type": "sequence",
                "args": [
                    {"exec": "$metrics"},
                    {"exec": "$recorder"},
                    {"matches": ["!qname $custom_allow", "qname $geosite_ads"], "exec": "$block_ads"},
                    {"matches": "qtype AAAA HTTPS SVCB", "exec": "$block_nodata"},
                    {"exec": "$push_honk_projection"},
                    {"exec": "$main_cache"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"matches": "qname $bypass_cn_guard", "exec": "$forward_cn"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"matches": "qname $geosite_global", "exec": "$forward_remote"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"matches": "qname $geosite_apple_cn", "exec": "$forward_cn"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"matches": "qname $geosite_tencent", "exec": "$forward_cn"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"matches": "qname $learned_cn", "exec": "$fallback_cn"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"matches": "qname $geosite_cn", "exec": "$fallback_cn"},
                    {"matches": "has_resp", "exec": "accept"},
                    {"exec": "$seq_unknown_zero_leak"}
                ]
            }),
        ];

        assert!(ensure(&mut plugins, &json!({})).is_some());
        let seq = plugins
            .iter()
            .find(|p| p["tag"] == "seq_main")
            .unwrap()["args"]
            .as_array()
            .unwrap();
        let pos = |matcher: &str| seq.iter().position(|s| s["matches"] == matcher).unwrap();
        assert!(pos("qname $bypass_cn_guard") < pos("qname $geosite_apple_cn"));
        assert!(pos("qname $geosite_apple_cn") < pos("qname $geosite_tencent"));
        assert!(pos("qname $geosite_tencent") < pos("qname $learned_cn"));
        assert!(pos("qname $learned_cn") < pos("qname $geosite_cn"));
        assert!(pos("qname $geosite_cn") < pos("qname $geosite_global"));
        assert_eq!(seq[pos("qname $geosite_apple_cn") + 1]["exec"], "accept");
        assert_eq!(seq[pos("qname $geosite_tencent") + 1]["exec"], "accept");
        assert_eq!(seq[pos("qname $learned_cn") + 1]["exec"], "accept");
        assert_eq!(seq[pos("qname $geosite_cn") + 1]["exec"], "accept");
        assert_eq!(seq[pos("qname $geosite_global") + 1]["exec"], "accept");
        assert_eq!(seq.last().unwrap()["exec"], "$seq_unknown_zero_leak");
    }

    #[test]
    fn adblock_deduplicates_geosite_ads_when_subscription_bound_and_recorder_uses_3_days() {
        let base_plugins = || {
            vec![
                json!({"tag": "forward_cn", "type": "forward", "args": {}}),
                json!({"tag": "forward_remote", "type": "forward", "args": {}}),
                json!({
                    "tag": "seq_main",
                    "type": "sequence",
                    "args": [
                        {"exec": "$metrics"},
                        {"exec": "$main_cache"},
                        {"exec": "$forward_remote"}
                    ]
                }),
            ]
        };

        // Without subscriptions, fallback geosite_ads + adguard_custom are both present.
        let mut fallback = base_plugins();
        assert!(ensure(&mut fallback, &json!({"adblock_enabled": true})).is_some());
        assert!(fallback.iter().any(|p| p["tag"] == "geosite_ads"));
        assert!(fallback.iter().any(|p| p["tag"] == "adguard_custom"));

        // With subscription bound + query recorder enabled, geosite_ads is pruned and retention_days == 3.
        let mut with_subs = fallback;
        assert!(
            ensure(
                &mut with_subs,
                &json!({
                    "adblock_enabled": true,
                    "bind_subscription_rules": true,
                    "query_recorder_enabled": true
                }),
            )
            .is_some()
        );
        assert!(!with_subs.iter().any(|p| p["tag"] == "geosite_ads"));
        assert!(with_subs.iter().any(|p| p["tag"] == "adguard_custom"));
        assert!(with_subs.iter().any(|p| p["tag"] == "custom_allow"));
        let seq = with_subs
            .iter()
            .find(|p| p["tag"] == "seq_main")
            .unwrap()["args"]
            .as_array()
            .unwrap();
        assert!(!seq.iter().any(|s| s.to_string().contains("geosite_ads")));
        assert!(seq.iter().any(|s| s.to_string().contains("adguard_custom")));
        let rec = with_subs.iter().find(|p| p["tag"] == "recorder").unwrap();
        assert_eq!(rec["args"]["retention_days"], 3);

        let blackbox_plugins = vec![json!({
            "tag": "adguard_custom",
            "type": "adguard_rule",
            "args": {"files": ["/run/flit/runtime/oxidns/adguard_subs.txt"]}
        })];
        assert!(has_subscription_adblock(&blackbox_plugins, &json!({})));
    }

    #[test]
    fn ensure_cn_ip_guard_includes_nxdomain_fast_accept() {
        let mut plugins = vec![
            json!({"tag": "forward_cn", "type": "forward", "args": {}}),
            json!({"tag": "forward_remote", "type": "forward", "args": {}}),
            json!({
                "tag": "seq_main",
                "type": "sequence",
                "args": [
                    {"exec": "$metrics"},
                    {"exec": "$main_cache"},
                    {"exec": "$forward_remote"}
                ]
            }),
        ];
        assert!(ensure(&mut plugins, &json!({"cn_ip_guard": true})).is_some());
        let seq_cn = plugins
            .iter()
            .find(|p| p["tag"] == "seq_cn_verified")
            .unwrap()["args"]
            .as_array()
            .unwrap();
        let pos_fwd = seq_cn
            .iter()
            .position(|s| s["exec"] == "$forward_cn")
            .unwrap();
        let pos_nxd = seq_cn
            .iter()
            .position(|s| s["exec"] == "accept" && s["matches"] == "rcode 3")
            .expect("seq_cn_verified must fast-accept rcode 3");
        assert_eq!(pos_nxd, pos_fwd + 1);
        let fb = plugins
            .iter()
            .find(|p| p["tag"] == "fallback_cn")
            .unwrap();
        assert_eq!(fb["args"]["threshold"], 500);
    }
}

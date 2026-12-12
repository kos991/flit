//! Pure-Rust helpers for reading and updating per-device `mac(...)` rules in
//! `30-routing.dae` (or `config.dae`) while preserving top gateway protection rules.

pub(super) const SERVICE_PRESETS: &[(&str, &str)] = &[
    ("all", "全部流量"),
    ("netflix", "Netflix (geosite:netflix)"),
    ("youtube", "YouTube (geosite:youtube)"),
    ("openai", "OpenAI (geosite:openai)"),
    ("telegram", "Telegram (geosite:telegram)"),
    ("disney", "Disney+ (geosite:disney)"),
    ("tiktok", "TikTok (geosite:tiktok)"),
    ("google", "Google (geosite:google)"),
    ("apple", "Apple (geosite:apple)"),
    ("cn", "国内域名 (geosite:cn)"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct DeviceRule {
    pub(super) mac: String,
    pub(super) service: String,
    pub(super) target: String,
    pub(super) expression: String,
}

pub(super) fn normalize_mac(input: &str) -> Option<String> {
    let trimmed = input.trim();
    let parts: Vec<&str> = if trimmed.contains(':') {
        trimmed.split(':').collect()
    } else if trimmed.contains('-') {
        trimmed.split('-').collect()
    } else {
        return None;
    };
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if idx > 0 {
            out.push(':');
        }
        out.push_str(&part.to_ascii_lowercase());
    }
    if out == "00:00:00:00:00:00" || out == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(out)
}

pub(super) fn valid_target(input: &str) -> bool {
    let trimmed = input.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

pub(super) fn device_rule_expr(mac: &str, service: &str) -> Option<String> {
    let mac = normalize_mac(mac)?;
    match service.trim() {
        "all" => Some(format!("mac({mac})")),
        other if SERVICE_PRESETS.iter().any(|(key, _)| *key == other) => {
            Some(format!("mac({mac}) && domain(geosite:{other})"))
        }
        _ => None,
    }
}

pub(super) fn service_label(key: &str) -> &str {
    SERVICE_PRESETS
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, label)| *label)
        .unwrap_or(key)
}

fn strip_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn find_routing_block(lines: &[&str]) -> Option<(usize, usize)> {
    let mut start = None;
    let mut depth = 0i32;
    for (idx, raw) in lines.iter().enumerate() {
        let code = strip_comment(raw).trim();
        if start.is_none() {
            if let Some(rest) = code.strip_prefix("routing") {
                let rest = rest.trim_start();
                if rest.starts_with('{') {
                    start = Some(idx);
                    depth = count_braces(code);
                    if depth <= 0 {
                        return Some((idx, idx));
                    }
                }
            }
            continue;
        }
        depth += count_braces(code);
        if depth <= 0 {
            return Some((start.unwrap(), idx));
        }
    }
    None
}

fn count_braces(code: &str) -> i32 {
    let mut delta = 0i32;
    for ch in code.chars() {
        match ch {
            '{' => delta += 1,
            '}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn parse_device_rule_line(line: &str) -> Option<DeviceRule> {
    let code = strip_comment(line).trim();
    let (expr_raw, target_raw) = code.split_once("->")?;
    let expr = expr_raw.trim();
    let target = target_raw.trim().split_whitespace().next()?.to_string();
    if !expr.starts_with("mac(") {
        return None;
    }
    let after_mac = &expr[4..];
    let close = after_mac.find(')')?;
    let mac_token = after_mac[..close].trim().trim_matches('\'').trim_matches('"');
    let mac = normalize_mac(mac_token)?;
    let rest = after_mac[close + 1..].trim();
    let service = if rest.is_empty() {
        "all".to_string()
    } else if let Some(and_rest) = rest.strip_prefix("&&") {
        let cond = and_rest.trim();
        if let Some(inner) = cond
            .strip_prefix("domain(geosite:")
            .and_then(|s| s.strip_suffix(')'))
        {
            inner.trim().to_ascii_lowercase()
        } else {
            cond.to_string()
        }
    } else {
        return None;
    };
    Some(DeviceRule {
        mac,
        service,
        target,
        expression: expr.to_string(),
    })
}

fn is_protection_rule(line: &str) -> bool {
    let code = strip_comment(line).trim();
    if code.is_empty() {
        return true;
    }
    let low = code.to_ascii_lowercase();
    low.contains("pname(")
        || low.contains("dport(53)")
        || low.contains("geoip:private")
        || low.contains("224.0.0.0")
        || low.contains("255.255.255.255")
        || (low.contains("l4proto(udp)") && low.contains("dport(443)"))
        || low.contains("l4proto(icmp)")
        || low.contains("must_direct")
        || low.contains("must_rules")
}

pub(super) fn list_device_rules(content: &str) -> Vec<DeviceRule> {
    let lines: Vec<&str> = content.lines().collect();
    let Some((start, end)) = find_routing_block(&lines) else {
        return Vec::new();
    };
    lines[start + 1..end]
        .iter()
        .filter_map(|line| parse_device_rule_line(line))
        .collect()
}

pub(super) fn upsert_device_rule(
    content: &str,
    mac: &str,
    service: &str,
    target: &str,
) -> Result<String, &'static str> {
    let mac = normalize_mac(mac).ok_or("MAC 地址格式无效")?;
    let target = target.trim();
    if !valid_target(target) {
        return Err("目标出口名称无效");
    }
    let expr = device_rule_expr(&mac, service).ok_or("不支持的业务规则类型")?;
    let service = service.trim();

    let had_trailing_newline = content.ends_with('\n');
    let lines: Vec<&str> = content.lines().collect();
    let Some((start, end)) = find_routing_block(&lines) else {
        return Err("配置中未找到 routing { ... } 代码块");
    };

    // Detect indentation used inside routing block.
    let indent = lines[start + 1..end]
        .iter()
        .find_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                None
            } else {
                Some(&line[..line.len() - line.trim_start().len()])
            }
        })
        .unwrap_or("    ");

    // Copy routing body while removing any existing rule for the same (mac, service).
    let mut body: Vec<String> = Vec::with_capacity(end - start);
    for line in &lines[start + 1..end] {
        if let Some(parsed) = parse_device_rule_line(line)
            && parsed.mac == mac
            && parsed.service == service
        {
            continue;
        }
        body.push((*line).to_string());
    }

    // Find safe insertion index AFTER top protection rules.
    let mut insert_at = 0usize;
    for (idx, line) in body.iter().enumerate() {
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_protection_rule(line) {
            insert_at = idx + 1;
        } else {
            break;
        }
    }

    // Keep service-specific rules for this MAC BEFORE catch-all `mac(...) -> ...` for this MAC,
    // and place catch-all `mac(...) -> ...` AFTER any service-specific rules for this MAC.
    if service == "all" {
        for (idx, line) in body.iter().enumerate().skip(insert_at) {
            if let Some(parsed) = parse_device_rule_line(line)
                && parsed.mac == mac
                && parsed.service != "all"
            {
                insert_at = idx + 1;
            }
        }
    } else if let Some(catch_all_idx) = body
        .iter()
        .enumerate()
        .skip(insert_at)
        .find_map(|(idx, line)| {
            parse_device_rule_line(line)
                .filter(|p| p.mac == mac && p.service == "all")
                .map(|_| idx)
        })
    {
        insert_at = catch_all_idx;
    }

    body.insert(insert_at, format!("{indent}{expr} -> {target}"));

    let mut out = Vec::with_capacity(lines.len() + 1);
    for line in &lines[..=start] {
        out.push((*line).to_string());
    }
    out.extend(body);
    for line in &lines[end..] {
        out.push((*line).to_string());
    }
    let mut joined = out.join("\n");
    if had_trailing_newline {
        joined.push('\n');
    }
    Ok(joined)
}

pub(super) fn remove_device_rule(
    content: &str,
    mac: &str,
    service: &str,
) -> Result<String, &'static str> {
    let mac = normalize_mac(mac).ok_or("MAC 地址格式无效")?;
    let service = service.trim();
    let had_trailing_newline = content.ends_with('\n');
    let lines: Vec<&str> = content.lines().collect();
    let Some((start, end)) = find_routing_block(&lines) else {
        return Err("配置中未找到 routing { ... } 代码块");
    };

    let mut removed = false;
    let mut out = Vec::with_capacity(lines.len());
    for (idx, line) in lines.iter().enumerate() {
        if idx > start
            && idx < end
            && let Some(parsed) = parse_device_rule_line(line)
            && parsed.mac == mac
            && (service == "*" || parsed.service == service)
        {
            removed = true;
            continue;
        }
        out.push(*line);
    }
    if !removed {
        return Err("未找到匹配的设备分流规则");
    }
    let mut joined = out.join("\n");
    if had_trailing_newline {
        joined.push('\n');
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
routing {
    pname(oxidns, flit-core) -> must_direct
    dport(53) -> must_direct
    dip(geoip:private) -> must_direct
    l4proto(udp) && dport(443) -> block
    domain(geosite:cn) -> direct
    dip(geoip:cn) -> direct
    fallback: Proxy
}
";

    #[test]
    fn preserves_protection_rules_and_orders_service_before_catchall() {
        let step1 = upsert_device_rule(SAMPLE, "C2:36:98:06:98:10", "all", "direct").unwrap();
        let step2 = upsert_device_rule(&step1, "c2-36-98-06-98-10", "netflix", "G_tw").unwrap();
        let lines: Vec<&str> = step2.lines().collect();
        let pos_quic = lines.iter().position(|l| l.contains("dport(443)")).unwrap();
        let pos_nf = lines.iter().position(|l| l.contains("geosite:netflix")).unwrap();
        let pos_all = lines
            .iter()
            .position(|l| l.trim() == "mac(c2:36:98:06:98:10) -> direct")
            .unwrap();
        let pos_cn = lines.iter().position(|l| l.contains("geosite:cn")).unwrap();
        assert!(pos_quic < pos_nf);
        assert!(pos_nf < pos_all);
        assert!(pos_all < pos_cn);

        // Upserting existing rule updates target without duplicating.
        let step3 = upsert_device_rule(&step2, "c2:36:98:06:98:10", "netflix", "G_us").unwrap();
        let rules = list_device_rules(&step3);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].service, "netflix");
        assert_eq!(rules[0].target, "G_us");
        assert_eq!(rules[1].service, "all");
        assert_eq!(rules[1].target, "direct");

        // Deleting removes only the matching service rule.
        let step4 = remove_device_rule(&step3, "c2:36:98:06:98:10", "netflix").unwrap();
        let rules_after = list_device_rules(&step4);
        assert_eq!(rules_after.len(), 1);
        assert_eq!(rules_after[0].service, "all");
    }

    #[test]
    fn parses_quoted_and_unquoted_mac_rules() {
        let cfg = "\
routing {
    mac('aa:bb:cc:dd:ee:ff') && domain(geosite:youtube) -> G_jp
    mac(aa:bb:cc:dd:ee:ff) -> direct
    fallback: Proxy
}
";
        let rules = list_device_rules(cfg);
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(rules[0].service, "youtube");
        assert_eq!(rules[0].target, "G_jp");
        assert_eq!(rules[1].service, "all");
    }
}

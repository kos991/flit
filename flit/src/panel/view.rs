use axum::{http::StatusCode, response::Response};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::sync::OnceLock;
use uuid::Uuid;

use super::{feiorg, geo};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Page {
    Overview,
    Nodes,
    Providers,
    Rules,
    Config,
    Dns,
    DnsConfig,
    DnsAudit,
    DnsCache,
    Connections,
    Network,
    Logs,
    Settings,
}

impl Page {
    const ALL: [Self; 13] = [
        Self::Overview,
        Self::Nodes,
        Self::Providers,
        Self::Rules,
        Self::Config,
        Self::Dns,
        Self::DnsConfig,
        Self::DnsAudit,
        Self::DnsCache,
        Self::Connections,
        Self::Network,
        Self::Logs,
        Self::Settings,
    ];

    pub(super) fn parse(name: &str) -> Option<Self> {
        let slug = name.strip_prefix("ssr/").unwrap_or(name);
        Self::ALL
            .into_iter()
            .find(|page| page.href().strip_prefix("/ssr/") == Some(slug))
    }

    pub(super) fn href(self) -> &'static str {
        match self {
            Self::Overview => "/ssr/overview",
            Self::Nodes => "/ssr/nodes",
            Self::Providers => "/ssr/providers",
            Self::Rules => "/ssr/rules",
            Self::Config => "/ssr/config",
            Self::Dns => "/ssr/dns",
            Self::DnsConfig => "/ssr/dns-config",
            Self::DnsAudit => "/ssr/dns-audit",
            Self::DnsCache => "/ssr/dns-cache",
            Self::Connections => "/ssr/connections",
            Self::Network => "/ssr/network",
            Self::Logs => "/ssr/logs",
            Self::Settings => "/ssr/settings",
        }
    }

    pub(super) fn endpoint(self) -> &'static str {
        match self {
            Self::Overview
            | Self::Dns
            | Self::DnsConfig
            | Self::DnsAudit
            | Self::DnsCache
            | Self::Logs
            | Self::Settings => "/api/v1/runtime",
            Self::Nodes => "/api/v1/nodes",
            Self::Providers => "/api/v1/providers",
            Self::Rules => "/api/v1/rules",
            Self::Config => "/api/v1/config",
            Self::Connections => "/api/v1/connections?limit=200",
            Self::Network => "/api/v1/network",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Overview => "概览",
            Self::Nodes => "节点",
            Self::Providers => "订阅",
            Self::Rules => "分流",
            Self::Config => "配置",
            Self::Dns => "DNS",
            Self::DnsConfig => "OxiDNS 配置",
            Self::DnsAudit => "DNS 查询审计",
            Self::DnsCache => "DNS 缓存",
            Self::Connections => "连接",
            Self::Network => "网络",
            Self::Logs => "日志",
            Self::Settings => "设置",
        }
    }
}

pub(super) fn escape(value: &str) -> String {
    let mut safe = String::new();
    for character in value.chars() {
        match character {
            '&' => safe.push_str("&amp;"),
            '<' => safe.push_str("&lt;"),
            '>' => safe.push_str("&gt;"),
            '"' => safe.push_str("&quot;"),
            '\'' => safe.push_str("&#39;"),
            other => safe.push(other),
        }
    }
    safe
}

pub(super) fn login(error: Option<&str>) -> Response {
    feiorg::login(error)
}

fn button(action: &str, csrf: Uuid, value: &str, label: &str) -> String {
    format!(
        r#"<form class="inline" action="{action}" method="post">
        <input type="hidden" name="csrf" value="{csrf}"><button name="value" value="{}">{label}</button></form>"#,
        escape(value)
    )
}

fn layout(page: Page, csrf: Uuid, content: &str) -> Response {
    feiorg::shell(page, csrf, &format!(
        r#"<section class="flit-detail"><h1>{}</h1>{content}</section>"#, page.title(),
    ))
}

fn json_details(title: &str, value: &Value) -> String {
    format!(
        "<details><summary>{title}</summary><pre>{}</pre></details>",
        escape(&serde_json::to_string_pretty(value).unwrap_or_default())
    )
}

fn display(value: &Value) -> String {
    match value {
        Value::Null => "—".into(),
        Value::String(text) => escape(text),
        other => escape(&other.to_string()),
    }
}

fn split_bytes(bytes: u64) -> (String, &'static str) {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        (format!("{:.2}", b / GIB), "GiB")
    } else if b >= MIB {
        (format!("{:.2}", b / MIB), "MiB")
    } else if b >= KIB {
        (format!("{:.1}", b / KIB), "KiB")
    } else {
        (bytes.to_string(), "B")
    }
}

fn split_speed(bps: u64) -> (String, &'static str) {
    let (num, unit) = split_bytes(bps);
    let unit = match unit {
        "GiB" => "GiB/s",
        "MiB" => "MiB/s",
        "KiB" => "KiB/s",
        _ => "B/s",
    };
    (num, unit)
}

fn format_uptime(secs: u64) -> String {
    if secs >= 86_400 {
        format!("{}d {}h", secs / 86_400, (secs % 86_400) / 3600)
    } else if secs >= 3600 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else if secs >= 60 {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

fn format_bytes(bytes: u64) -> String {
    let (num, unit) = split_bytes(bytes);
    format!("{num} {unit}")
}

fn format_speed(bps: u64) -> String {
    let (num, unit) = split_speed(bps);
    format!("{num} {unit}")
}

fn format_duration(ms: u64) -> String {
    if ms >= 60_000 {
        format!("{}m{}s", ms / 60_000, (ms % 60_000) / 1000)
    } else if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

fn metric_cards(items: &[(&str, String)]) -> String {
    let mut cards = String::from(r#"<dl class="metrics">"#);
    for (label, value) in items {
        write!(
            cards,
            "<div><dt>{label}</dt><dd>{}</dd></div>",
            escape(value)
        )
        .unwrap();
    }
    cards.push_str("</dl>");
    cards
}

fn feiorg_overview(data: &Value, csrf: Uuid) -> String {
    let zoom = feiorg::zoom();
    let host_raw = feiorg::host();
    let host = if host_raw.is_empty() {
        "flit".to_string()
    } else {
        host_raw
    };
    let active_node = data["active_node"].as_str().unwrap_or("—");
    let active_proto = data["active_protocol"]
        .as_str()
        .unwrap_or("proxy")
        .to_ascii_uppercase();
    let running = data["running"].as_bool().unwrap_or(true)
        && data["state"].as_str() != Some("suspended");
    let nodes = data["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let active_entry = nodes
        .iter()
        .find(|n| n["name"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(active_node)));
    let active_host = active_entry.and_then(|n| n["host"].as_str()).unwrap_or("");
    let hub = geo::infer_hub(active_node, active_host);
    let delay = active_entry
        .and_then(|n| n["latency_ms"].as_f64())
        .map_or_else(|| "—".to_string(), |ms| format!("{ms:.0}"));
    let (down_rate, down_unit) = split_speed(data["download_speed"].as_u64().unwrap_or(0));
    let up_rate = format_speed(data["upload_speed"].as_u64().unwrap_or(0));
    let (total_down, total_unit) = split_bytes(data["download_bytes"].as_u64().unwrap_or(0));
    let conns_count = data["active_connections"].as_u64().unwrap_or(0);
    let uptime = format_uptime(data["uptime_secs"].as_u64().unwrap_or(0));

    let mut device_keys: BTreeSet<String> = BTreeSet::new();
    for d in data["lan_devices"].as_array().into_iter().flatten() {
        if let Some(ip) = d["ip"].as_str().filter(|s| !s.is_empty()) {
            device_keys.insert(ip.to_string());
        }
    }
    for c in data["connections"].as_array().into_iter().flatten() {
        if let Some(ip) = c["src_ip"].as_str().filter(|s| !s.is_empty()) {
            device_keys.insert(ip.to_string());
        }
    }

    let exit_city = if active_host.is_empty() {
        hub.city.to_string()
    } else {
        format!("{} · {active_host}", hub.city)
    };
    let pins = geo::overlay_svg(zoom, active_node, nodes);
    let stage = feiorg::OVERVIEW
        .replace("@MAP_URL@", &format!("/panel/map.svg?zoom={zoom}"))
        .replace("@PINS@", &pins)
        .replace("@RUNNING@", if running { " on" } else { "" })
        .replace("@TITLE@", &escape(feiorg::title()))
        .replace("@HOST@", &escape(&host))
        .replace("@ZOOM_OUT@", &format!("/ssr/overview?zoom={}", (zoom - 1).clamp(-3, 5)))
        .replace("@ZOOM_IN@", &format!("/ssr/overview?zoom={}", (zoom + 1).clamp(-3, 5)))
        .replace("@EXIT_CODE@", hub.code)
        .replace("@EXIT_CITY@", &escape(&exit_city))
        .replace("@ACTIVE_NODE@", &escape(active_node))
        .replace("@PROTOCOL@", &escape(&active_proto))
        .replace("@DOWN_RATE@", &escape(&down_rate))
        .replace("@DOWN_UNIT@", down_unit)
        .replace("@UP_RATE@", &escape(&up_rate))
        .replace("@DELAY@", &escape(&delay))
        .replace("@CONNECTIONS@", &conns_count.to_string())
        .replace("@DEVICES@", &device_keys.len().to_string())
        .replace("@TOTAL_DOWN@", &escape(&total_down))
        .replace("@TOTAL_UNIT@", total_unit)
        .replace("@UPTIME@", &escape(&uptime));

    // Popover 1: Active connections & recent flows
    let mut conn_summary = serde_json::Map::new();
    conn_summary.insert("active".into(), data["active_connections"].clone());
    conn_summary.insert("total".into(), data["total_connections"].clone());
    conn_summary.insert("upload_bytes".into(), data["upload_bytes"].clone());
    conn_summary.insert("download_bytes".into(), data["download_bytes"].clone());
    conn_summary.insert("connections".into(), data["connections"].clone());
    conn_summary.insert("flows".into(), data["flows"].clone());
    let conn_dialog = format!(
        r#"<section id="overview-connections" class="flit-dialog wide" popover>
            <header><h2>活跃连接与流记录</h2><div><a class="st-btn-sm" href="/ssr/connections">完整连接页</a> <button type="button" popovertarget="overview-connections" popovertargetaction="hide">关闭</button></div></header>
            {}
        </section>"#,
        connections(&Value::Object(conn_summary), csrf)
    );

    // Popover 2: Quick exit node switcher
    let mut node_rows = String::new();
    for node in nodes {
        let name = node["name"].as_str().unwrap_or("—");
        let id = node["id"].as_str().unwrap_or("");
        let proto = node["protocol"].as_str().unwrap_or("—").to_ascii_uppercase();
        let lat = node["latency_ms"]
            .as_f64()
            .map_or_else(|| "—".to_string(), |ms| format!("{ms:.0} ms"));
        let is_active = name.eq_ignore_ascii_case(active_node);
        let action = if is_active {
            r#"<span class="badge">当前主出口</span>"#.to_string()
        } else if !id.is_empty() {
            format!(
                r#"<form class="inline" action="/action/select" method="post">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <input type="hidden" name="target" value="overview">
                    <button name="value" value="{}">切换</button>
                </form>"#,
                escape(id)
            )
        } else {
            String::new()
        };
        write!(
            node_rows,
            "<tr><th scope=\"row\">{}</th><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{action}</td></tr>",
            escape(name),
            escape(&proto),
            escape(&lat)
        )
        .unwrap();
    }
    let nodes_dialog = format!(
        r#"<section id="overview-nodes" class="flit-dialog" popover>
            <header><h2>切换主出口节点</h2><div><a class="st-btn-sm" href="/ssr/nodes">节点管理</a> <button type="button" popovertarget="overview-nodes" popovertargetaction="hide">关闭</button></div></header>
            <div class="actions">
                <form class="inline" action="/action/auto" method="post">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <input type="hidden" name="target" value="overview">
                    <button>恢复自动调度</button>
                </form>
            </div>
            <div class="scroll"><table><thead><tr><th>节点</th><th>协议</th><th>延迟</th><th>操作</th></tr></thead><tbody>{}</tbody></table></div>
        </section>"#,
        if node_rows.is_empty() {
            "<tr><td colspan=\"4\">暂无节点</td></tr>".to_string()
        } else {
            node_rows
        }
    );

    // Popover 3: Gateway datapath status & quick controls
    let policy = match data["core7_arena"]["userspace_policy"].as_u64() {
        Some(1) => "用户态策略分流（支持 MAC/规则）",
        Some(0) => "内核快速路径",
        _ => "—",
    };
    let warm_pool_label = if let Some(wp) = data.get("warm_pool").filter(|v| v.is_object()) {
        format!(
            "备用 {} / 占用 {} · 下限 {} · 轮转 {} ({})",
            wp["idle"].as_u64().unwrap_or(0),
            wp["busy"].as_u64().unwrap_or(0),
            wp["floor"].as_u64().unwrap_or(0),
            wp["rotations"].as_u64().unwrap_or(0),
            wp["mode"].as_str().unwrap_or("—"),
        )
    } else {
        "—".to_string()
    };
    let stats_cards = metric_cards(&[
        ("运行状态", if running { "运行中".into() } else { "已暂停".into() }),
        ("分流模式", data["mode"].as_str().unwrap_or("—").to_string()),
        ("累计上传", format_bytes(data["upload_bytes"].as_u64().unwrap_or(0))),
        ("累计下载", format_bytes(data["download_bytes"].as_u64().unwrap_or(0))),
        ("分流策略", policy.to_string()),
        ("单流预热池", warm_pool_label),
    ]);
    let mut ob_rows = String::new();
    for ob in data["outbounds"].as_array().into_iter().flatten() {
        write!(
            ob_rows,
            "<tr><th scope=\"row\">{}</th><td>{}</td><td class=\"mono\">{}</td><td class=\"mono\">↑ {} / ↓ {}</td></tr>",
            display(&ob["name"]),
            display(&ob["group"]),
            display(&ob["active_connections"]),
            escape(&format_bytes(ob["upload_bytes"].as_u64().unwrap_or(0))),
            escape(&format_bytes(ob["download_bytes"].as_u64().unwrap_or(0))),
        )
        .unwrap();
    }
    let ob_table = if ob_rows.is_empty() {
        String::new()
    } else {
        format!(
            r#"<div class="scroll"><table><thead><tr><th>出口</th><th>分组</th><th>活跃</th><th>流量</th></tr></thead><tbody>{ob_rows}</tbody></table></div>"#
        )
    };
    let settings_dialog = format!(
        r#"<section id="overview-settings" class="flit-dialog" popover>
            <header><h2>网关运行详情</h2><div><a class="st-btn-sm" href="/ssr/settings">系统设置</a> <button type="button" popovertarget="overview-settings" popovertargetaction="hide">关闭</button></div></header>
            {stats_cards}
            <div class="actions">{}{}</div>
            {ob_table}
            {}
        </section>"#,
        button("/action/suspend", csrf, "", "暂停分流"),
        button("/action/resume", csrf, "", "恢复分流"),
        json_details("核心运行快照", data)
    );

    format!("{stage}{conn_dialog}{nodes_dialog}{settings_dialog}")
}

fn nodes_scope_attr() -> &'static str {
    static SCOPE: OnceLock<String> = OnceLock::new();
    SCOPE
        .get_or_init(|| {
            if let Some(idx) = feiorg::STYLES.find(".nrow[data-v-") {
                let rest = &feiorg::STYLES[idx + ".nrow[".len()..];
                if let Some(end) = rest.find(']') {
                    return rest[..end].to_string();
                }
            }
            "data-v-6d459d25".to_string()
        })
        .as_str()
}

fn feiorg_nodes(data: &Value, csrf: Uuid) -> String {
    let scope = nodes_scope_attr();
    let nodes_arr = data["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let providers_cnt = data["providers"].as_array().map_or(0, Vec::len);
    let active_name = data["runtime"]["active_node"].as_str().unwrap_or("");
    let proxy_group = data["groups"]
        .as_array()
        .and_then(|arr| arr.iter().find(|g| g["name"].as_str() == Some("Proxy")));
    let is_manual = proxy_group
        .and_then(|g| g["selection"]["manual"].as_bool())
        .unwrap_or(false);
    let active_id = proxy_group
        .and_then(|g| g["selection"]["member_id"].as_str())
        .unwrap_or("");
    let active_up = data["runtime"]["upload_bytes"].as_u64().unwrap_or(0);
    let active_dn = data["runtime"]["download_bytes"].as_u64().unwrap_or(0);

    let mut cards = String::new();
    for node in nodes_arr {
        let id = node["id"].as_str().unwrap_or("");
        let name = node["name"].as_str().unwrap_or("—");
        let proto = node["protocol"].as_str().unwrap_or("—").to_ascii_uppercase();
        let host = node["host"].as_str().unwrap_or("");
        let port = node["port"].as_u64().map_or_else(String::new, |p| format!(":{p}"));
        let alive = node["alive"].as_bool().unwrap_or(false);
        let latency = node["latency_ms"].as_f64();
        let is_active = (!active_id.is_empty() && id == active_id)
            || (!active_name.is_empty() && name.eq_ignore_ascii_case(active_name));
        let hub = geo::infer_hub(name, host);

        let probe_status = node["probe_status"]
            .as_str()
            .or_else(|| node["health"].as_array().and_then(|a| a.first()).and_then(|h| h["probe_status"].as_str()))
            .or_else(|| node["status"].as_str())
            .unwrap_or("");
        let (lat_cls, lat_val) = match latency {
            Some(ms) if ms < 120.0 => ("ok", format!(r#"{ms:.0}<span class="u" {scope}>ms</span>"#)),
            Some(ms) if ms < 280.0 => ("warn", format!(r#"{ms:.0}<span class="u" {scope}>ms</span>"#)),
            Some(ms) => ("bad", format!(r#"{ms:.0}<span class="u" {scope}>ms</span>"#)),
            None if probe_status == "not_probed" => ("", "未测".into()),
            None if probe_status == "probe_failed" => ("warn", "探测失败".into()),
            None if matches!(probe_status, "node_unreachable" | "unavailable") => ("bad", "不可用".into()),
            None if alive => ("ok", "在线".into()),
            None => ("bad", "超时".into()),
        };
        let active_cls = if is_active { " active" } else { " clickable" };
        let flow_fx = if is_active {
            format!(r#"<span class="active-flow-border" {scope} aria-hidden="true"></span><span class="active-sheen" {scope} aria-hidden="true"></span>"#)
        } else {
            String::new()
        };
        let active_pill = if is_active {
            format!(r#"<span class="active-pill" {scope}>主出口</span>"#)
        } else {
            String::new()
        };
        let status_pill = if probe_status == "not_probed" {
            format!(r#"<span class="carrier-pill" {scope}><span>待测速</span></span>"#)
        } else if probe_status == "probe_failed" {
            format!(r#"<span class="carrier-pill" {scope}><span>探测异常</span></span>"#)
        } else if alive {
            format!(r#"<span class="carrier-pill" {scope}><i class="cp-dot" {scope}></i><span>健康</span></span>"#)
        } else {
            format!(r#"<span class="carrier-pill" {scope}><span>离线</span></span>"#)
        };
        let traffic_line = if is_active {
            format!("↑ {} / ↓ {}", format_bytes(active_up), format_bytes(active_dn))
        } else {
            "备用待命".to_string()
        };

        let switch_btn = if is_active {
            format!(r#"<button type="button" class="swbtn on" disabled title="当前主出口使用中" {scope}><svg class="swring" viewBox="0 0 36 36" {scope}><circle class="swring-bg" cx="18" cy="18" r="16" {scope}/><circle class="swring-fg" cx="18" cy="18" r="16" {scope}/></svg><svg class="swbtn-ico" viewBox="0 0 24 24" {scope}><path d="M12 3v8" {scope}/><path d="M6.4 6.4a8 8 0 1 0 11.2 0" {scope}/></svg></button>"#)
        } else if !id.is_empty() {
            format!(
                r#"<form action="/action/select" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" name="value" value="{}" class="swbtn" title="切换主出口至 {}" {scope}><svg class="swring" viewBox="0 0 36 36" {scope}><circle class="swring-bg" cx="18" cy="18" r="16" {scope}/><circle class="swring-fg" cx="18" cy="18" r="16" {scope}/></svg><svg class="swbtn-ico" viewBox="0 0 24 24" {scope}><path d="M12 3v8" {scope}/><path d="M6.4 6.4a8 8 0 1 0 11.2 0" {scope}/></svg></button></form>"#,
                escape(id),
                escape(name)
            )
        } else {
            String::new()
        };
        let probe_btn = if !id.is_empty() {
            format!(
                r#"<form action="/action/probe" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" name="value" value="{}" class="act-btn" {scope}>测速</button></form>"#,
                escape(id)
            )
        } else {
            String::new()
        };
        let delete_btn = if id.parse::<Uuid>().is_ok() {
            format!(
                r#"<form action="/action/node-delete" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" name="value" value="{}" class="act-btn del" {scope}>删除</button></form>"#,
                escape(id)
            )
        } else {
            String::new()
        };

        write!(
            cards,
            r#"<article class="nrow{active_cls}" {scope}>{flow_fx}
            <div class="nbody" {scope}>
                <div class="nc-ident" {scope}>
                    <div class="hostrow" {scope}>
                        <span class="host" {scope}>{}</span>{active_pill}{status_pill}
                    </div>
                    <div class="metarow" {scope}>
                        <span class="iata-tag mono" {scope}>{}</span>
                        <span class="loc" {scope}>{}</span>
                        <span class="meta-sep" {scope}>·</span>
                        <span class="proto" {scope}><b {scope}>{}</b><em {scope}>{}</em></span>
                        <span class="meta-sep" {scope}>·</span>
                        <span class="source-lbl mono" {scope}>{}</span>
                    </div>
                </div>
                <div class="rfigs" {scope}>
                    <div class="fig lat-fig" {scope}>
                        <div class="k" {scope}>延迟</div>
                        <div class="v mono {lat_cls}" {scope}>{lat_val}</div>
                    </div>
                    <div class="fig quota-fig" {scope}>
                        <div class="k" {scope}>节点流量</div>
                        <div class="q-val mono" {scope}>{}</div>
                    </div>
                </div>
                <div class="acts" {scope}>{switch_btn}{probe_btn}{delete_btn}</div>
            </div>
            </article>"#,
            escape(name),
            hub.code,
            hub.city,
            escape(&proto),
            escape(&port),
            escape(host),
            escape(&traffic_line),
        )
        .unwrap();
    }

    let list_html = if cards.is_empty() {
        format!(r#"<div class="empty-nodes-banner" role="status" {scope}><div class="enb-body" {scope}><span class="enb-dot" {scope}></span><span class="enb-text" {scope}>尚未配置代理节点：可点击右上角「+ 添加节点」或前往订阅管理导入。</span></div></div>"#)
    } else {
        format!(r#"<section class="nlist" aria-label="代理节点列表" {scope}>{cards}</section>"#)
    };

    let mode_pill = if is_manual {
        format!(r#"<span class="gd-mode-pill manual" {scope}>手动锁定</span>"#)
    } else {
        format!(r#"<span class="gd-mode-pill auto" {scope}>自动调度</span>"#)
    };
    let clear_manual = if is_manual {
        format!(
            r#"<div class="gd-actions" {scope}><form action="/action/auto" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" class="gd-clear-btn is-manual" {scope}>恢复自动调度</button></form></div>"#
        )
    } else {
        String::new()
    };

    format!(
        r#"<div class="nodes-page" {scope}>
        <header class="nodes-head" {scope}>
            <div class="nh-title-wrap" {scope}>
                <div class="nh-title-row" {scope}>
                    <h1 class="page-title" {scope}>节点管理</h1>
                    <span class="nh-count mono" {scope}>{}</span>
                </div>
            </div>
            <div class="nh-actions" {scope}>
                <a class="nh-btn" href="/ssr/overview" {scope}>航线图</a>
                <a class="nh-btn" href="/ssr/providers" {scope}>订阅管理 ({providers_cnt})</a>
                <form action="/action/auto" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" class="nh-btn" {scope}>恢复自动选择</button></form>
                <button type="button" class="primary nh-primary-btn" popovertarget="add-node-dialog" {scope}>+ 添加节点</button>
            </div>
        </header>
        <section class="control-surface" {scope}>
            <div class="cs-row" {scope}>
                <div class="gd-segment" {scope}><span class="gd-label" {scope}>分组</span><span class="gd-chip mono" {scope}>Proxy</span></div>
                <div class="gd-segment gd-selection" {scope}>{mode_pill}<span class="gd-sel-text mono" {scope}><b>主出口</b> {}</span></div>
                {clear_manual}
            </div>
        </section>
        {list_html}
        <section id="add-node-dialog" class="flit-dialog" popover>
            <header><h2>添加代理节点</h2><button type="button" popovertarget="add-node-dialog" popovertargetaction="hide">关闭</button></header>
            <form class="query" action="/action/node-add" method="post">
                <input type="hidden" name="csrf" value="{csrf}">
                <label>节点名称 <input name="value" placeholder="如 hk_node" maxlength="128" required></label>
                <label>节点链接 <input name="link" type="password" placeholder="vless:// / vmess:// / trojan:// / hy2://" maxlength="8192" required></label>
                <button class="primary">保存新节点</button>
            </form>
            <p class="hint">保存后可在「设置 → 高级与系统维护」或「配置」页面执行热重载立即生效。</p>
        </section>
        </div>"#,
        nodes_arr.len(),
        escape(if active_name.is_empty() { "—" } else { active_name }),
    )
}

#[derive(Default)]
struct DeviceAggregate {
    ips: Vec<String>,
    dev: String,
    active_proxy: usize,
    active_direct: usize,
    up_bytes: u64,
    down_bytes: u64,
    rules: Vec<(String, String)>,
}

fn aggregate_devices(data: &Value) -> BTreeMap<String, DeviceAggregate> {
    let mut by_mac: BTreeMap<String, DeviceAggregate> = BTreeMap::new();
    let mut ip_to_mac: BTreeMap<String, String> = BTreeMap::new();

    for entry in data["lan_devices"].as_array().into_iter().flatten() {
        let Some(mac) = entry["mac"].as_str().filter(|m| !m.is_empty()) else {
            continue;
        };
        let mac_l = mac.to_ascii_lowercase();
        let agg = by_mac.entry(mac_l.clone()).or_default();
        if let Some(ip) = entry["ip"].as_str().filter(|ip| !ip.is_empty()) {
            if !agg.ips.iter().any(|existing| existing == ip) {
                agg.ips.push(ip.to_string());
            }
            ip_to_mac.insert(ip.to_string(), mac_l);
        }
        if agg.dev.is_empty()
            && let Some(dev) = entry["dev"].as_str()
        {
            agg.dev = dev.to_string();
        }
    }

    for flow in data["connections"].as_array().into_iter().flatten() {
        let src_ip = flow["src_ip"].as_str().unwrap_or("").to_string();
        let mac_opt = flow["mac"]
            .as_str()
            .filter(|m| !m.is_empty())
            .map(|m| m.to_ascii_lowercase())
            .or_else(|| ip_to_mac.get(&src_ip).cloned());
        let Some(mac_l) = mac_opt else { continue };
        let agg = by_mac.entry(mac_l).or_default();
        if !src_ip.is_empty() && !agg.ips.iter().any(|existing| existing == &src_ip) {
            agg.ips.push(src_ip);
        }
        let outbound = flow["outbound"].as_str().unwrap_or("");
        if outbound.eq_ignore_ascii_case("direct") {
            agg.active_direct += 1;
        } else {
            agg.active_proxy += 1;
        }
        agg.up_bytes = agg
            .up_bytes
            .saturating_add(flow["upload_bytes"].as_u64().unwrap_or(0));
        agg.down_bytes = agg
            .down_bytes
            .saturating_add(flow["download_bytes"].as_u64().unwrap_or(0));
    }

    for rule in data["device_rules"].as_array().into_iter().flatten() {
        let Some(mac) = rule["mac"].as_str().filter(|m| !m.is_empty()) else {
            continue;
        };
        let service = rule["service"].as_str().unwrap_or("all").to_string();
        let target = rule["target"].as_str().unwrap_or("Proxy").to_string();
        let agg = by_mac.entry(mac.to_ascii_lowercase()).or_default();
        agg.rules.push((service, target));
    }

    by_mac
}

fn feiorg_rules(data: &Value, csrf: Uuid) -> String {
    let by_mac = aggregate_devices(data);
    let current_mode = data["mode"].as_str().unwrap_or("rule");
    let rule_count = data["rules"].as_array().map_or(0, Vec::len);
    let configured_cnt = by_mac.values().filter(|a| !a.rules.is_empty()).count();
    let online_cnt = by_mac.values().filter(|a| a.rules.is_empty()).count();

    let mut datalist = String::from(r#"<datalist id="lan-macs">"#);
    for (mac, agg) in &by_mac {
        let label = if agg.ips.is_empty() {
            mac.clone()
        } else {
            format!("{} ({})", agg.ips.join(", "), mac)
        };
        write!(
            datalist,
            r#"<option value="{}" label="{}"></option>"#,
            escape(mac),
            escape(&label)
        )
        .unwrap();
    }
    datalist.push_str("</datalist>");

    let mut target_options = String::from(
        r#"<option value="Proxy">Proxy（自动代理）</option>
        <option value="direct">direct（直连）</option>
        <option value="block">block（拦截）</option>"#,
    );
    for group in data["groups"].as_array().into_iter().flatten() {
        if let Some(name) = group["name"].as_str()
            && !matches!(name, "Proxy" | "direct" | "block")
        {
            write!(
                target_options,
                r#"<option value="{}">{}</option>"#,
                escape(name),
                escape(name)
            )
            .unwrap();
        }
    }
    let mut service_options = String::new();
    for (key, label) in super::routing::SERVICE_PRESETS {
        write!(
            service_options,
            r#"<option value="{}">{}</option>"#,
            escape(key),
            escape(label)
        )
        .unwrap();
    }

    let mut mode_btns = String::new();
    for (key, label) in [("rule", "规则分流"), ("direct", "全部直连"), ("global", "全局代理")] {
        let active = current_mode.eq_ignore_ascii_case(key);
        let dot = if active {
            r#"<span class="rl-mode-dot" data-v-88b09464></span>"#
        } else {
            ""
        };
        write!(
            mode_btns,
            r#"<form action="/action/mode" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" name="value" value="{key}" class="rl-mode-btn{}" data-v-88b09464>{dot}<span>{label}</span></button></form>"#,
            if active { " active" } else { "" }
        )
        .unwrap();
    }

    let mut configured_cards = String::new();
    let mut online_rows = String::new();
    for (mac, agg) in &by_mac {
        let ips = if agg.ips.is_empty() {
            mac.clone()
        } else {
            agg.ips.join(", ")
        };
        let first_ip = agg.ips.first().map(String::as_str).unwrap_or("");
        let total_conns = agg.active_proxy + agg.active_direct;
        let total_bytes = agg.up_bytes.saturating_add(agg.down_bytes);
        if !agg.rules.is_empty() {
            let mut pills = String::new();
            for (service, target) in &agg.rules {
                let svc_label = super::routing::service_label(service);
                write!(
                    pills,
                    r#"<form action="/action/device-rule-delete" method="post">
                        <input type="hidden" name="csrf" value="{csrf}">
                        <input type="hidden" name="mac" value="{}">
                        <input type="hidden" name="src_ip" value="{}">
                        <input type="hidden" name="service" value="{}">
                        <span class="rl-svc-pill" data-v-88b09464>{} <span class="sp-out" data-v-88b09464>→ {}</span> <button type="submit" class="rl-btn-sm danger" title="删除此规则" data-v-88b09464>×</button></span>
                    </form>"#,
                    escape(mac),
                    escape(first_ip),
                    escape(service),
                    escape(svc_label),
                    escape(target),
                )
                .unwrap();
            }
            write!(
                configured_cards,
                r#"<article class="rl-dev-card" data-v-88b09464>
                    <div class="rd-ident" data-v-88b09464>
                        <div class="rd-ico on" data-v-88b09464>LAN</div>
                        <div class="rd-ident-text" data-v-88b09464>
                            <div class="rd-name-row" data-v-88b09464><span class="mono">{}</span></div>
                            <span class="rd-meta mono" data-v-88b09464>{}</span>
                        </div>
                    </div>
                    <div class="rd-services" data-v-88b09464>{pills}</div>
                    <div class="rd-metrics mono" data-v-88b09464>
                        <div class="rd-metric" data-v-88b09464><span class="k" data-v-88b09464>连接</span><span class="v{}" data-v-88b09464>{total_conns}</span><span class="sub" data-v-88b09464>代{}/直{}</span></div>
                        <div class="rd-metric" data-v-88b09464><span class="k" data-v-88b09464>流量</span><span class="v{}" data-v-88b09464>{}</span><span class="sub" data-v-88b09464>↑{} ↓{}</span></div>
                    </div>
                    <div class="rd-acts" data-v-88b09464>
                        <form action="/action/connection-flush" method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="mac" value="{}"><input type="hidden" name="src_ip" value="{}"><input type="hidden" name="target" value="rules"><button type="submit" class="rl-btn-sm" data-v-88b09464>秒切旧连接</button></form>
                        <form action="/action/device-rule-delete" method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="mac" value="{}"><input type="hidden" name="src_ip" value="{}"><input type="hidden" name="service" value="*"><button type="submit" class="rl-btn-sm danger" title="清空此设备全部规则" data-v-88b09464>×</button></form>
                    </div>
                </article>"#,
                escape(&ips),
                escape(mac),
                if total_conns > 0 { " active" } else { "" },
                agg.active_proxy,
                agg.active_direct,
                if total_bytes > 0 { " active" } else { "" },
                escape(&format_bytes(total_bytes)),
                escape(&format_bytes(agg.up_bytes)),
                escape(&format_bytes(agg.down_bytes)),
                escape(mac),
                escape(first_ip),
                escape(mac),
                escape(first_ip),
            )
            .unwrap();
        } else {
            let stats_badge = if total_conns > 0 {
                format!(
                    r#"<span class="rl-pill" data-v-88b09464>{total_conns} 连接 · {}</span>"#,
                    escape(&format_bytes(total_bytes))
                )
            } else {
                r#"<span class="rl-muted-hint" data-v-88b09464>空闲</span>"#.to_string()
            };
            write!(
                online_rows,
                r#"<article class="rl-lan-row" data-v-88b09464>
                    <div class="rl-lan-left" data-v-88b09464>
                        <div class="rl-lan-ico" data-v-88b09464><svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/></svg><span class="rl-lan-online-dot" data-v-88b09464></span></div>
                        <span class="mono">{}</span>
                        <span class="rd-meta mono" data-v-88b09464>{}</span>
                    </div>
                    <div class="mono">{stats_badge}</div>
                    <div class="rl-lan-acts" data-v-88b09464>
                        <form action="/action/device-rule-set" method="post">
                            <input type="hidden" name="csrf" value="{csrf}">
                            <input type="hidden" name="mac" value="{}">
                            <input type="hidden" name="src_ip" value="{}">
                            <input type="hidden" name="service" value="all">
                            <select name="target" class="rl-select" data-v-88b09464>{target_options}</select>
                            <button type="submit" class="rl-btn-sm primary" data-v-88b09464>指派全量出口</button>
                        </form>
                        <form action="/action/connection-flush" method="post">
                            <input type="hidden" name="csrf" value="{csrf}">
                            <input type="hidden" name="mac" value="{}">
                            <input type="hidden" name="src_ip" value="{}">
                            <input type="hidden" name="target" value="rules">
                            <button type="submit" class="rl-btn-sm" data-v-88b09464>断旧连接</button>
                        </form>
                    </div>
                </article>"#,
                escape(&ips),
                escape(mac),
                escape(mac),
                escape(first_ip),
                escape(mac),
                escape(first_ip),
            )
            .unwrap();
        }
    }

    let add_form = format!(
        r#"<form class="query" action="/action/device-rule-set" method="post">
            <input type="hidden" name="csrf" value="{csrf}">
            <label>设备 MAC <input name="mac" list="lan-macs" placeholder="aa:bb:cc:dd:ee:ff" required maxlength="24"></label>
            <label>业务范围 <select name="service">{service_options}</select></label>
            <label>目标出口 <select name="target">{target_options}</select></label>
            <button class="primary">保存并热重载生效</button>
        </form>
        <p class="hint">自动保留顶部 DNS / 私网 / QUIC 保护规则；保存后热重载并自动断开该设备旧连接以立即生效。</p>"#
    );

    format!(
        r#"{datalist}<div class="rl-shell" data-v-88b09464>
        <header class="rl-header" data-v-88b09464>
            <div class="rl-head-left" data-v-88b09464>
                <h1 class="rl-title" data-v-88b09464>设备分流</h1>
                <span class="rl-pill mono" data-v-88b09464>{configured_cnt} 台已配置 · {online_cnt} 台在线</span>
                <span class="rl-pill ok" data-v-88b09464><i class="dot" data-v-88b09464></i>双核保护</span>
            </div>
            <div class="rl-mode-capsule" role="radiogroup" aria-label="路由主模式" data-v-88b09464>{mode_btns}</div>
            <div class="rl-head-right" data-v-88b09464>
                <button type="button" class="rl-btn" popovertarget="trace-dialog" data-v-88b09464>路由推演</button>
                <button type="button" class="rl-btn" popovertarget="raw-rules-dialog" data-v-88b09464>底层规则 ({rule_count})</button>
                <button type="button" class="primary rl-btn" popovertarget="add-device-rule-dialog" data-v-88b09464>+ 添加规则</button>
            </div>
        </header>
        <div class="rl-main" data-v-88b09464>
            <section class="rl-sec" data-v-88b09464>
                <div class="rl-sec-head" data-v-88b09464>
                    <div class="rl-sec-title-row" data-v-88b09464><h2 class="rl-sec-title" data-v-88b09464>已配置专属分流设备</h2><span class="rl-cnt mono" data-v-88b09464>{configured_cnt}</span></div>
                    <a class="rl-btn-sm" href="/ssr/rules" data-v-88b09464>刷新状态</a>
                </div>
                {}
            </section>
            <section class="rl-sec" data-v-88b09464>
                <div class="rl-sec-head" data-v-88b09464>
                    <div class="rl-sec-title-row" data-v-88b09464><h2 class="rl-sec-title" data-v-88b09464>局域网在线终端</h2><span class="rl-cnt mono" data-v-88b09464>{online_cnt}</span></div>
                    <a class="rl-btn-sm" href="/ssr/connections" data-v-88b09464>查看活跃连接</a>
                </div>
                {}
            </section>
            <section class="rl-card" data-v-88b09464>
                <div class="rl-card-head" data-v-88b09464><span class="rl-card-title" data-v-88b09464>按设备精细分流（支持流媒体 / AI / 全量）</span></div>
                <div class="rl-card-body">{add_form}</div>
            </section>
        </div>
        <section id="trace-dialog" class="flit-dialog" popover>
            <header><h2>路由推演</h2><button type="button" popovertarget="trace-dialog" popovertargetaction="hide">关闭</button></header>
            <form class="query" action="/action/trace" method="post">
                <input type="hidden" name="csrf" value="{csrf}">
                <label>域名或 IP <input name="value" placeholder="netflix.com 或 1.1.1.1" required maxlength="253"></label>
                <label>设备 MAC（可选）<input name="mac" list="lan-macs" placeholder="aa:bb:cc:dd:ee:ff" maxlength="24"></label>
                <label>协议 <select name="network"><option value="tcp">TCP</option><option value="udp">UDP</option></select></label>
                <button class="primary">执行推演</button>
            </form>
        </section>
        <section id="raw-rules-dialog" class="flit-dialog wide" popover>
            <header><h2>当前生效底层规则（{rule_count} 条）</h2><div><a class="st-btn-sm" href="/ssr/config">编辑配置源</a> <button type="button" popovertarget="raw-rules-dialog" popovertargetaction="hide">关闭</button></div></header>
            {}
        </section>
        <section id="add-device-rule-dialog" class="flit-dialog" popover>
            <header><h2>添加 / 更新设备分流规则</h2><button type="button" popovertarget="add-device-rule-dialog" popovertargetaction="hide">关闭</button></header>
            {add_form}
        </section>
        </div>"#,
        if configured_cards.is_empty() {
            r#"<div class="rl-empty" data-v-88b09464>暂未配置设备专属分流，可在下方在线终端快速指派，或点击右上角「+ 添加规则」。</div>"#.to_string()
        } else {
            format!(r#"<div class="rl-dev-list" data-v-88b09464>{configured_cards}</div>"#)
        },
        if online_rows.is_empty() {
            r#"<div class="rl-empty" data-v-88b09464>暂无未配置的局域网在线终端。</div>"#.to_string()
        } else {
            format!(r#"<div class="rl-lan-list" data-v-88b09464>{online_rows}</div>"#)
        },
        rules(data),
    )
}

fn pct_class(num: u64, den: u64, fallback: &'static str) -> &'static str {
    if den == 0 {
        return fallback;
    }
    let pct = ((num.saturating_mul(100)) / den).min(100);
    match (pct + 5) / 10 * 10 {
        0 => "pct-0",
        10 => "pct-10",
        20 => "pct-20",
        30 => "pct-30",
        40 => "pct-40",
        50 => "pct-50",
        60 => "pct-60",
        70 => "pct-70",
        80 => "pct-80",
        90 => "pct-90",
        _ => "pct-100",
    }
}

fn feiorg_settings(data: &Value, csrf: Uuid) -> String {
    let kernel = data["kernel"].as_str().unwrap_or("—");
    let short_kernel = kernel.split('-').next().unwrap_or(kernel);
    let version = data["panel_version"].as_str().unwrap_or("—");
    let rt = &data["runtime"];
    let proj = &data["projection"];
    let nodes_arr = data["nodes"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut protos: BTreeSet<String> = BTreeSet::new();
    for n in nodes_arr {
        if let Some(p) = n["protocol"].as_str().filter(|s| !s.is_empty()) {
            protos.insert(p.to_ascii_uppercase());
        }
    }
    let proto_summary = if protos.is_empty() {
        String::new()
    } else {
        format!(" · {}", protos.into_iter().collect::<Vec<_>>().join("/"))
    };

    let running = rt["running"].as_bool().unwrap_or(true)
        && rt["state"].as_str() != Some("suspended");
    let active_node = rt["active_node"].as_str().unwrap_or("—");
    let active_conns = rt["active_connections"].as_u64().unwrap_or(0);
    let total_conns = rt["total_connections"].as_u64().unwrap_or(0);
    let up_total = format_bytes(rt["upload_bytes"].as_u64().unwrap_or(0));
    let dn_total = format_bytes(rt["download_bytes"].as_u64().unwrap_or(0));
    let arena = &rt["core7_arena"];
    let direct_cnt = arena["cgroup_direct_bypasses"].as_u64().unwrap_or(0);
    let tproxy_cnt = arena["cgroup_proxy_redirects"].as_u64().unwrap_or(0)
        + arena["lan_tproxy_marks"].as_u64().unwrap_or(0);
    let l1_hits = proj["dns_l1_hits"]
        .as_u64()
        .unwrap_or_else(|| arena["dns_l1_hits"].as_u64().unwrap_or(0));
    let l1_misses = proj["dns_l1_misses"].as_u64().unwrap_or(0);
    let dns_records = proj["records"].as_u64().unwrap_or(0);
    let proj_hits = arena["proj_hits"].as_u64().unwrap_or(0);
    let proj_errs = proj["errors"].as_u64().unwrap_or(0);
    let policy_label = if arena["userspace_policy"].as_u64() == Some(1) {
        "用户态策略分流"
    } else {
        "内核直通快径"
    };

    let units = data["units"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let units_active = units
        .iter()
        .filter(|u| u["ActiveState"].as_str() == Some("active"))
        .count();
    let units_total = units.len();
    let units_ok = units_total == 0 || units_active == units_total;

    let mut unit_rows = String::new();
    for u in units {
        write!(
            unit_rows,
            "<tr><th scope=\"row\" class=\"mono\">{}</th><td>{}</td><td>{}</td><td>{}</td></tr>",
            display(&u["Id"]),
            display(&u["LoadState"]),
            display(&u["ActiveState"]),
            display(&u["SubState"]),
        )
        .unwrap();
    }

    let toggle_action = if running { "/action/suspend" } else { "/action/resume" };
    let toggle_cls = if running { " on" } else { "" };
    let core_pct = if running {
        pct_class(direct_cnt, direct_cnt.saturating_add(tproxy_cnt), "pct-100")
    } else {
        "pct-0"
    };
    let dns_pct = pct_class(l1_hits, l1_hits.saturating_add(l1_misses), if dns_records > 0 { "pct-100" } else { "pct-0" });
    let unit_pct = pct_class(units_active as u64, units_total as u64, "pct-0");
    let up_b = rt["upload_bytes"].as_u64().unwrap_or(0);
    let dn_b = rt["download_bytes"].as_u64().unwrap_or(0);
    let traffic_pct = pct_class(dn_b, up_b.saturating_add(dn_b), "pct-0");

    format!(
        r#"<div class="st-shell" data-v-bd5bc905>
        <header class="st-header" data-v-bd5bc905>
            <div class="st-head-left" data-v-bd5bc905>
                <h1 class="st-title" data-v-bd5bc905>系统设置</h1>
                <span class="st-pill ok mono" data-v-bd5bc905><i class="dot" data-v-bd5bc905></i>flit-core · Linux {}</span>
                <span class="st-pill mono" data-v-bd5bc905>{} 节点{}</span>
            </div>
            <div class="st-head-right" data-v-bd5bc905>
                <span class="st-pill st-autopilot-pill ok" data-v-bd5bc905><i class="dot" data-v-bd5bc905></i>Flit {}</span>
                <a class="st-btn" href="/ssr/settings" data-v-bd5bc905>刷新状态</a>
            </div>
        </header>

        <section class="st-card" data-v-bd5bc905>
            <div class="st-card-head" data-v-bd5bc905>
                <div data-v-bd5bc905>
                    <h2 class="st-card-title" data-v-bd5bc905>组件运行状态</h2>
                    <p class="st-card-sub" data-v-bd5bc905>Flit 双栈 eBPF 数据面、OxiDNS 投影、服务单元与流量实效</p>
                </div>
            </div>
            <div class="st-eff-grid" data-v-bd5bc905>
                <div class="st-eff-tile {}" data-v-bd5bc905>
                    <div class="st-eff-top" data-v-bd5bc905><span class="st-light {}" data-v-bd5bc905></span><span class="st-eff-title" data-v-bd5bc905>Flit eBPF 数据面</span><span class="st-eff-val mono ok" data-v-bd5bc905>{}</span></div>
                    <div class="st-eff-bar split" data-v-bd5bc905><span class="st-eff-fill {core_pct}" data-v-bd5bc905></span></div>
                    <div class="st-eff-line mono" data-v-bd5bc905>主出口 {} · 活跃 {} / 累计 {}</div>
                    <div class="st-eff-line muted mono" data-v-bd5bc905>直通 {} · 透明标记 {} · {}</div>
                </div>
                <div class="st-eff-tile ok" data-v-bd5bc905>
                    <div class="st-eff-top" data-v-bd5bc905><span class="st-light ok" data-v-bd5bc905></span><span class="st-eff-title" data-v-bd5bc905>OxiDNS + L1 缓存</span><span class="st-eff-val mono ok" data-v-bd5bc905>{dns_records} 记录</span></div>
                    <div class="st-eff-bar ok" data-v-bd5bc905><span class="st-eff-fill {dns_pct}" data-v-bd5bc905></span></div>
                    <div class="st-eff-line mono" data-v-bd5bc905>L1 命中 {l1_hits} · 未命中 {l1_misses}</div>
                    <div class="st-eff-line muted mono" data-v-bd5bc905>投影命中 {proj_hits} · 错误 {proj_errs}</div>
                </div>
                <div class="st-eff-tile {}" data-v-bd5bc905>
                    <div class="st-eff-top" data-v-bd5bc905><span class="st-light {}" data-v-bd5bc905></span><span class="st-eff-title" data-v-bd5bc905>系统服务单元</span><span class="st-eff-val mono {}" data-v-bd5bc905>{units_active}/{units_total}</span></div>
                    <div class="st-eff-bar ok" data-v-bd5bc905><span class="st-eff-fill {unit_pct}" data-v-bd5bc905></span></div>
                    <div class="st-eff-line mono" data-v-bd5bc905>flit-core · flit-panel · flit-oxidns</div>
                    <div class="st-eff-line muted mono" data-v-bd5bc905>内核 {}</div>
                </div>
                <div class="st-eff-tile ok" data-v-bd5bc905>
                    <div class="st-eff-top" data-v-bd5bc905><span class="st-light ok" data-v-bd5bc905></span><span class="st-eff-title" data-v-bd5bc905>累计转发流量</span><span class="st-eff-val mono accent" data-v-bd5bc905>{}</span></div>
                    <div class="st-eff-bar accent" data-v-bd5bc905><span class="st-eff-fill {traffic_pct}" data-v-bd5bc905></span></div>
                    <div class="st-eff-line mono" data-v-bd5bc905>累计上传 {}</div>
                    <div class="st-eff-line muted mono" data-v-bd5bc905>累计下载 {}</div>
                </div>
            </div>
        </section>

        <section class="st-card" data-v-bd5bc905>
            <div class="st-card-head" data-v-bd5bc905>
                <div data-v-bd5bc905>
                    <h2 class="st-card-title" data-v-bd5bc905>核心开关与日常管理</h2>
                    <p class="st-card-sub" data-v-bd5bc905>零 nftables 双栈 TCX、OxiDNS 防污染投影与无重启热重载均已接入</p>
                </div>
            </div>
            <div class="st-toggle-grid" data-v-bd5bc905>
                <div class="st-toggle-row" data-v-bd5bc905>
                    <div class="st-toggle-meta" data-v-bd5bc905>
                        <div class="st-toggle-title-row" data-v-bd5bc905><span class="st-toggle-title" data-v-bd5bc905>透明代理数据面</span></div>
                        <span class="st-toggle-desc" data-v-bd5bc905>暂停后全部流量直接内核放行，可用于快速排障对比</span>
                        <span class="st-toggle-live mono" data-v-bd5bc905>当前状态：{} · 主出口 {}</span>
                    </div>
                    <form class="st-toggle-control" action="{toggle_action}" method="post">
                        <input type="hidden" name="csrf" value="{csrf}">
                        <input type="hidden" name="target" value="settings">
                        <button type="submit" class="gw-switch{toggle_cls}" role="switch" aria-label="切换透明代理数据面" aria-checked="{running}" data-v-bd5bc905></button>
                    </form>
                </div>
                <div class="st-toggle-row" data-v-bd5bc905>
                    <div class="st-toggle-meta" data-v-bd5bc905>
                        <div class="st-toggle-title-row" data-v-bd5bc905>
                            <span class="st-toggle-title" data-v-bd5bc905>OxiDNS 解析与投影</span>
                        </div>
                        <span class="st-toggle-desc" data-v-bd5bc905>OxiDNS 监听 :53 并向 :9526 写入短 TTL 零拷贝域名投影</span>
                        <div class="st-inline-links">
                            <a class="st-inline-btn" href="/ssr/dns" data-v-bd5bc905>投影状态</a>
                            <a class="st-inline-btn" href="/ssr/dns-config" data-v-bd5bc905>编辑 YAML</a>
                            <a class="st-inline-btn" href="/ssr/dns-audit" data-v-bd5bc905>查询审计</a>
                            <a class="st-inline-btn" href="/ssr/dns-cache" data-v-bd5bc905>缓存条目</a>
                        </div>
                    </div>
                    <div class="st-ops-acts" data-v-bd5bc905>
                        <form action="/action/dns-flush" method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="target" value="settings"><button type="submit" class="st-btn-sm" data-v-bd5bc905>清缓存</button></form>
                        <form action="/action/dns-reload" method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="target" value="settings"><button type="submit" class="st-btn-sm" data-v-bd5bc905>重载 DNS</button></form>
                    </div>
                </div>
                <div class="st-toggle-row" data-v-bd5bc905>
                    <div class="st-toggle-meta" data-v-bd5bc905>
                        <div class="st-toggle-title-row" data-v-bd5bc905>
                            <span class="st-toggle-title" data-v-bd5bc905>配置源、备份与网络</span>
                        </div>
                        <span class="st-toggle-desc" data-v-bd5bc905>配置修改采用先预览编译校验、再原子落盘热重载的安全流程</span>
                        <div class="st-inline-links">
                            <a class="st-inline-btn" href="/ssr/config" data-v-bd5bc905>配置编辑</a>
                            <a class="st-inline-btn" href="/ssr/network" data-v-bd5bc905>网关 IP</a>
                            <a class="st-inline-btn" href="/ssr/logs" data-v-bd5bc905>运行日志</a>
                        </div>
                    </div>
                    <div class="st-ops-acts" data-v-bd5bc905>
                        <form action="/action/config-apply" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" class="st-btn-sm primary" data-v-bd5bc905>热重载配置</button></form>
                        <a class="st-btn-sm" href="/config/backup" data-v-bd5bc905>导出备份</a>
                    </div>
                </div>
            </div>
            <div class="st-foundation-strip" data-v-bd5bc905>
                <span>纯 Rust 服务端渲染（零 JS 严格 CSP）· eBPF 双栈 TCX + 内核 splice 直连 · 支持 de-gwd 丢包恢复模式与双向 CAKE 整形</span>
            </div>
        </section>

        <section class="st-card ops-card" data-v-bd5bc905>
            <details open>
                <summary class="st-ops-trigger" data-v-bd5bc905>
                    <span>高级与系统维护</span>
                    <span class="st-ops-hint" data-v-bd5bc905>快捷维护 · 子页面入口 · systemd 服务状态</span>
                </summary>
                <div class="st-ops-body" data-v-bd5bc905>
                    <div class="st-ops-row" data-v-bd5bc905>
                        <div class="st-ops-lbl" data-v-bd5bc905>快捷维护</div>
                        <div class="st-ops-acts" data-v-bd5bc905>
                            <form action="/action/config-apply" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" class="st-btn-sm" data-v-bd5bc905>热重载配置</button></form>
                            <form action="/action/config-restart" method="post"><input type="hidden" name="csrf" value="{csrf}"><button type="submit" class="st-btn-sm" data-v-bd5bc905>重启代理核心</button></form>
                            <form action="/action/connection-flush" method="post"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="target" value="settings"><button type="submit" name="value" value="all" class="st-btn-sm danger" data-v-bd5bc905>断开全部连接</button></form>
                            <a class="st-btn-sm" href="/config/backup" data-v-bd5bc905>下载配置备份</a>
                        </div>
                    </div>
                    <div class="feiorg-ops">
                        <a class="st-btn-sm" href="/ssr/config" data-v-bd5bc905>配置编辑与恢复</a>
                        <a class="st-btn-sm" href="/ssr/providers" data-v-bd5bc905>订阅管理</a>
                        <a class="st-btn-sm" href="/ssr/connections" data-v-bd5bc905>活跃连接与流记录</a>
                        <a class="st-btn-sm" href="/ssr/dns" data-v-bd5bc905>DNS 投影</a>
                        <a class="st-btn-sm" href="/ssr/dns-config" data-v-bd5bc905>OxiDNS YAML</a>
                        <a class="st-btn-sm" href="/ssr/dns-audit" data-v-bd5bc905>DNS 查询审计</a>
                        <a class="st-btn-sm" href="/ssr/dns-cache" data-v-bd5bc905>DNS 缓存</a>
                        <a class="st-btn-sm" href="/ssr/network" data-v-bd5bc905>网络与 IP 管理</a>
                        <a class="st-btn-sm" href="/ssr/logs" data-v-bd5bc905>系统日志</a>
                    </div>
                    {}
                </div>
            </details>
        </section>
        </div>"#,
        escape(short_kernel),
        nodes_arr.len(),
        escape(&proto_summary),
        escape(version),
        if running { "ok" } else { "warn" },
        if running { "ok" } else { "warn" },
        if running { "运行中" } else { "已暂停" },
        escape(active_node),
        active_conns,
        total_conns,
        direct_cnt,
        tproxy_cnt,
        policy_label,
        if units_ok { "ok" } else { "warn" },
        if units_ok { "ok" } else { "warn" },
        if units_ok { "ok" } else { "warn" },
        escape(kernel),
        escape(&dn_total),
        escape(&up_total),
        escape(&dn_total),
        if running { "运行中" } else { "已暂停" },
        escape(active_node),
        if unit_rows.is_empty() {
            String::new()
        } else {
            format!(
                r#"<div class="scroll"><table><thead><tr><th>单元</th><th>加载</th><th>运行</th><th>状态</th></tr></thead><tbody>{unit_rows}</tbody></table></div>"#
            )
        }
    )
}

pub(super) fn draw(page: Page, csrf: Uuid, data: &Value) -> Response {
    match page {
        Page::Overview => return feiorg::shell(Page::Overview, csrf, &feiorg_overview(data, csrf)),
        Page::Nodes => return feiorg::shell(Page::Nodes, csrf, &feiorg_nodes(data, csrf)),
        Page::Rules => return feiorg::shell(Page::Rules, csrf, &feiorg_rules(data, csrf)),
        Page::Settings => return feiorg::shell(Page::Settings, csrf, &feiorg_settings(data, csrf)),
        _ => {}
    }
    let content = match page {
        Page::Overview | Page::Nodes | Page::Rules | Page::Settings => unreachable!(),
        Page::Providers => providers(data, csrf),
        Page::Config => {
            let mut content = String::from(r#"<p><a href="/config/backup">下载配置备份</a></p>"#);
            content.push_str(&button(
                "/action/config-apply",
                csrf,
                "",
                "热重载配置（立即生效）",
            ));
            content.push_str(&button(
                "/action/config-restart",
                csrf,
                "",
                "重启核心服务",
            ));
            if let Some(revision) = data["revision"].as_str() {
                write!(content, r#"<form class="query" action="/config/restore" method="post" enctype="multipart/form-data">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <input type="hidden" name="revision" value="{}">
                    <label>配置备份 <input name="backup" type="file" accept=".json,application/json" required></label>
                    <button>校验并恢复</button>
                </form>"#, escape(revision)).unwrap();
            }
            if let Some(sources) = data["sources"].as_array() {
                for source in sources {
                    content.push_str(&editor(csrf, source));
                }
            }
            content
        }
        Page::Dns => format!(
            r#"<p><a href="/ssr/dns-config">OxiDNS 配置</a> · <a href="/ssr/dns-audit">查询审计</a> · <a href="/ssr/dns-cache">缓存条目</a></p>{}{}{}{}"#,
            button("/action/dns-flush", csrf, "", "清空 OxiDNS 缓存"),
            button("/action/dns-reload", csrf, "", "重载 OxiDNS 配置"),
            metrics(
                data,
                &[
                    ("域名记录", "records"),
                    ("内核 DNS 缓存命中", "dns_l1_hits"),
                    ("内核 DNS 缓存未命中", "dns_l1_misses"),
                    ("投影错误", "errors"),
                ]
            ),
            json_details("DNS 投影详情", data)
        ),
        Page::DnsConfig => {
            return dns_editor(
                csrf,
                data["version"].as_str().unwrap_or_default(),
                data["content"].as_str().unwrap_or_default(),
                None,
            );
        }
        Page::DnsAudit => return details(page, csrf, "最近 100 条查询", &data["records"]),
        Page::DnsCache => return details(page, csrf, "缓存条目", data),
        Page::Connections => connections(data, csrf),
        Page::Network => network(data, csrf),
        Page::Logs => format!(
            r#"<pre class="journal">{}</pre>"#,
            display(&data["journal"])
        ),
    };
    layout(page, csrf, &content)
}

fn connections(data: &Value, csrf: Uuid) -> String {
    let active = data["active"]
        .as_u64()
        .map_or_else(|| "—".into(), |v| v.to_string());
    let total = data["total"]
        .as_u64()
        .map_or_else(|| "—".into(), |v| v.to_string());
    let up_total = format_bytes(data["upload_bytes"].as_u64().unwrap_or(0));
    let dn_total = format_bytes(data["download_bytes"].as_u64().unwrap_or(0));
    let overview = metric_cards(&[
        ("活跃连接", active),
        ("累计连接", total),
        ("累计上传", up_total),
        ("累计下载", dn_total),
    ]);
    let flush_all = format!(
        r#"<section class="actions">{}</section>"#,
        button("/action/connection-flush", csrf, "all", "断开全部连接")
    );

    let flows_active = data["connections"].as_array();
    let mut by_src: BTreeMap<String, (Option<String>, usize, usize, usize, u64, u64)> =
        BTreeMap::new();
    let mut rows = String::new();
    for flow in flows_active.into_iter().flatten() {
        let src_ip = flow["src_ip"].as_str().unwrap_or("");
        let mac = flow["mac"].as_str().filter(|m| !m.is_empty());
        let proto = flow["network"]
            .as_str()
            .or_else(|| flow["protocol"].as_str())
            .unwrap_or("tcp");
        let outbound = flow["outbound"].as_str().unwrap_or("—");
        let chain = flow["chain"]
            .as_array()
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" → ")
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| outbound.to_string());
        let rule = flow["matched_rule"]
            .as_str()
            .or_else(|| flow["rule"].as_str())
            .unwrap_or("—");
        let up = flow["upload_bytes"].as_u64().unwrap_or(0);
        let dn = flow["download_bytes"].as_u64().unwrap_or(0);

        if !src_ip.is_empty() {
            let entry = by_src.entry(src_ip.to_string()).or_default();
            if entry.0.is_none()
                && let Some(m) = mac
            {
                entry.0 = Some(m.to_string());
            }
            if proto.eq_ignore_ascii_case("udp") {
                entry.2 += 1;
            } else {
                entry.1 += 1;
            }
            if !outbound.eq_ignore_ascii_case("direct") {
                entry.3 += 1;
            }
            entry.4 = entry.4.saturating_add(up);
            entry.5 = entry.5.saturating_add(dn);
        }

        let action = flow["id"]
            .as_str()
            .filter(|id| id.parse::<Uuid>().is_ok())
            .map_or_else(String::new, |id| {
                button("/action/connection-close", csrf, id, "关闭")
            });
        let src_cell = match mac {
            Some(m) => format!(
                "{}:{}<br><span class=\"sub\">{}</span>",
                display(&flow["src_ip"]),
                display(&flow["src_port"]),
                escape(m)
            ),
            None => format!("{}:{}", display(&flow["src_ip"]), display(&flow["src_port"])),
        };
        write!(
            rows,
            "<tr><td><span class=\"badge\">{}</span></td><td>{src_cell}</td><td>{}:{}</td><td>{}</td><td>{}</td><td>{}</td><td>↑ {} / ↓ {}</td><td>{action}</td></tr>",
            escape(&proto.to_ascii_uppercase()),
            display(&flow["dst_ip"]),
            display(&flow["dst_port"]),
            display(&flow["domain"]),
            escape(&chain),
            escape(rule),
            escape(&format_bytes(up)),
            escape(&format_bytes(dn)),
        )
        .unwrap();
    }

    let mut device_section = String::new();
    if !by_src.is_empty() {
        let mut dev_rows = String::new();
        for (src_ip, (mac, tcp_n, udp_n, proxy_n, up, dn)) in &by_src {
            let mac_s = mac.as_deref().unwrap_or("—");
            let total_n = tcp_n + udp_n;
            let direct_n = total_n.saturating_sub(*proxy_n);
            let flush = format!(
                r#"<form class="inline" action="/action/connection-flush" method="post">
                    <input type="hidden" name="csrf" value="{csrf}">
                    <input type="hidden" name="src_ip" value="{}">
                    <button>断开该设备连接</button>
                </form>"#,
                escape(src_ip)
            );
            write!(
                dev_rows,
                "<tr><th scope=\"row\">{}</th><td><code>{}</code></td><td>TCP {} / UDP {}</td><td>代理 {} / 直连 {}</td><td>↑ {} / ↓ {}</td><td>{flush}</td></tr>",
                escape(src_ip),
                escape(mac_s),
                tcp_n,
                udp_n,
                proxy_n,
                direct_n,
                escape(&format_bytes(*up)),
                escape(&format_bytes(*dn)),
            )
            .unwrap();
        }
        write!(
            device_section,
            r#"<h2>按设备流量汇总</h2><div class="scroll"><table><thead><tr>
            <th>源 IP</th><th>MAC</th><th>连接数</th><th>分流分布</th><th>当前流量</th><th>操作</th>
            </tr></thead><tbody>{dev_rows}</tbody></table></div>"#
        )
        .unwrap();
    }

    let active_table = if rows.is_empty() {
        "<p>暂无活动连接。</p>".to_string()
    } else {
        format!(
            r#"<h2>活跃连接</h2><div class="scroll"><table><thead><tr>
            <th>协议</th><th>源地址 / MAC</th><th>目标地址</th><th>域名</th><th>出口 / 链路</th><th>命中规则</th><th>流量</th><th>操作</th>
            </tr></thead><tbody>{rows}</tbody></table></div>"#
        )
    };

    let mut recent_html = String::new();
    if let Some(recent) = data["flows"].as_array()
        && !recent.is_empty()
    {
        let mut rrows = String::new();
        for flow in recent {
            let proto = flow["network"]
                .as_str()
                .unwrap_or("tcp")
                .to_ascii_uppercase();
            let up = flow["upload_bytes"].as_u64().unwrap_or(0);
            let dn = flow["download_bytes"].as_u64().unwrap_or(0);
            let dur = format_duration(flow["duration_ms"].as_u64().unwrap_or(0));
            write!(
                rrows,
                "<tr><td>{}</td><td>{}</td><td>{}:{}</td><td>{}:{}</td><td>{}</td><td>{}</td><td>{}</td><td>↑ {} / ↓ {}</td><td>{}</td></tr>",
                display(&flow["state"]),
                escape(&proto),
                display(&flow["src_ip"]),
                display(&flow["src_port"]),
                display(&flow["dst_ip"]),
                display(&flow["dst_port"]),
                display(&flow["domain"]),
                display(&flow["outbound"]),
                display(&flow["matched_rule"]),
                escape(&format_bytes(up)),
                escape(&format_bytes(dn)),
                escape(&dur),
            )
            .unwrap();
        }
        write!(
            recent_html,
            r#"<details><summary>最近流记录（{} 条）</summary><div class="scroll"><table><thead><tr>
            <th>状态</th><th>协议</th><th>源地址</th><th>目标地址</th><th>域名</th><th>出口</th><th>命中规则</th><th>流量</th><th>耗时</th>
            </tr></thead><tbody>{rrows}</tbody></table></div></details>"#,
            recent.len()
        )
        .unwrap();
    }

    format!("{overview}{flush_all}{device_section}{active_table}{recent_html}")
}

fn providers(data: &Value, csrf: Uuid) -> String {
    let mut content = format!(
        r#"<form class="query" action="/action/provider-add" method="post">
        <input type="hidden" name="csrf" value="{csrf}">
        <label>订阅名称 <input name="value" maxlength="128" required></label>
        <label>订阅地址 <input name="link" type="password" maxlength="4096" required></label>
        <button>保存订阅</button></form>"#
    );
    let mut rows = String::new();
    if let Some(providers) = data["providers"].as_array() {
        for provider in providers {
            let actions = provider["id"]
                .as_str()
                .filter(|id| id.parse::<Uuid>().is_ok())
                .map_or_else(String::new, |id| {
                    button("/action/provider-refresh", csrf, id, "拉取订阅")
                        + &button("/action/provider-delete", csrf, id, "删除订阅")
                });
            let enabled = match provider["enabled"].as_bool() {
                Some(true) => "启用",
                Some(false) => "停用",
                None => "—",
            };
            write!(
                rows,
                "<tr><th scope=\"row\">{}</th><td>{enabled}</td><td>{}</td><td>{actions}</td></tr>",
                display(&provider["name"]),
                display(&provider["cached_nodes"])
            )
            .unwrap();
        }
    }
    if rows.is_empty() {
        content.push_str("<p>暂无订阅。</p>");
    } else {
        write!(
            content,
            r#"<div class="scroll"><table><thead><tr>
            <th>名称</th><th>状态</th><th>缓存节点</th><th>操作</th>
            </tr></thead><tbody>{rows}</tbody></table></div>"#
        )
        .unwrap();
    }
    content
}

fn network(data: &Value, csrf: Uuid) -> String {
    let mut content =
        json_details("接口和地址", &data["interfaces"]).replacen("<details>", "<details open>", 1);
    content.push_str(&json_details("默认路由", &data["default_routes"]));
    let management = &data["management"];
    if let Some(id) = management["pending"]["id"].as_str() {
        content.push_str(
            &json_details("待确认的地址变更", &management["pending"]).replacen(
                "<details>",
                "<details open>",
                1,
            ),
        );
        write!(
            content,
            r#"<p>在新地址验证连接后确认。超过确认期限将自动回退。</p>
            <form class="query" action="/network/change" method="post">
                <input type="hidden" name="csrf" value="{csrf}">
                <input type="hidden" name="id" value="{}">
                <button name="action" value="confirm">确认</button>
                <button name="action" value="rollback">立即回退</button>
            </form>"#,
            escape(id)
        )
        .unwrap();
    } else if management["ifupdown"] == true {
        write!(
            content,
            r#"<form class="query" action="/network/change" method="post">
            <input type="hidden" name="csrf" value="{csrf}">
            <label>LAN 网卡 <input name="interface" maxlength="15" required></label>
            <label>IPv4/CIDR <input name="address" maxlength="18" required></label>
            <label>默认网关 <input name="gateway" maxlength="15" required></label>
            <button name="action" value="preview">预览</button>
            <button name="action" value="apply">试用 120 秒</button>
        </form>"#
        )
        .unwrap();
    } else {
        content.push_str("<p>当前主机的 IPv4 网络后端不支持面板写入。</p>");
    }
    content
}

pub(super) fn dns_editor(
    csrf: Uuid,
    version: &str,
    content: &str,
    error: Option<StatusCode>,
) -> Response {
    let failure = error.map_or_else(String::new, |status| {
        format!(r#"<p class="error" role="alert">配置保存失败，HTTP {status}。</p>"#)
    });
    layout(
        Page::DnsConfig,
        csrf,
        &format!(
            r#"{failure}<p><a href="/ssr/dns">返回 DNS</a></p>
        <form class="editor" action="/dns/config/save" method="post">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="version" value="{}">
            <label>YAML 配置 <textarea name="content" rows="20" spellcheck="false" required>{}</textarea></label>
            <button>校验并保存</button>
        </form>"#,
            escape(version),
            escape(content)
        ),
    )
}

fn editor(csrf: Uuid, source: &Value) -> String {
    let (Some(path), Some(revision), Some(content)) = (
        source["path"].as_str(),
        source["revision"].as_str(),
        source["content"].as_str(),
    ) else {
        return String::new();
    };
    let path = escape(path);
    format!(
        r#"<details><summary>{path}</summary>
        <form class="editor" action="/config/save" method="post">
            <input type="hidden" name="csrf" value="{csrf}">
            <input type="hidden" name="path" value="{path}">
            <input type="hidden" name="revision" value="{}">
            <label>配置源 <textarea name="content" rows="12" spellcheck="false">{}</textarea></label>
            <button name="apply" value="true">校验、保存并热重载</button>
            <button name="apply" value="false">仅校验并保存</button>
        </form></details>"#,
        escape(revision),
        escape(content)
    )
}

pub(super) fn config_error(
    csrf: Uuid,
    edit: &Value,
    result: &Value,
    status: StatusCode,
) -> Response {
    let message = result["error"]["message"]
        .as_str()
        .map(escape)
        .unwrap_or_else(|| format!("保存失败，控制 API 返回 HTTP {status}。"));
    let editor = editor(csrf, edit).replacen("<details>", "<details open>", 1);
    layout(
        Page::Config,
        csrf,
        &format!(r#"<p class="error" role="alert">{message}</p>{editor}"#),
    )
}

fn metrics(data: &Value, fields: &[(&str, &str)]) -> String {
    let mut cards = String::from(r#"<dl class="metrics">"#);
    for (label, key) in fields {
        write!(
            cards,
            "<div><dt>{label}</dt><dd>{}</dd></div>",
            display(&data[key])
        )
        .unwrap();
    }
    cards.push_str("</dl>");
    cards
}

fn rules(data: &Value) -> String {
    let Some(rules) = data["rules"].as_array() else {
        return "<p>转发核心未返回规则列表。</p>".into();
    };
    if rules.is_empty() {
        return "<p>暂无规则。</p>".into();
    }
    let mut rows = String::new();
    for rule in rules {
        let must = if rule["must"] == true {
            r#" <span class="badge">must</span>"#
        } else {
            ""
        };
        write!(
            rows,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}{must}</td></tr>",
            display(&rule["index"]),
            display(&rule["expression"]),
            display(&rule["outbound"])
        )
        .unwrap();
    }
    format!(
        r#"<div class="scroll"><table><thead><tr><th>#</th><th>匹配条件</th><th>出口</th></tr></thead>
        <tbody>{rows}</tbody></table></div>"#
    )
}

pub(super) fn details(page: Page, csrf: Uuid, title: &str, value: &Value) -> Response {
    layout(
        page,
        csrf,
        &json_details(title, value).replacen("<details>", "<details open>", 1),
    )
}

pub(super) fn failure(page: Page, csrf: Uuid, status: StatusCode) -> Response {
    layout(
        page,
        csrf,
        &format!(r#"<p class="error" role="alert">操作失败，控制 API 返回 HTTP {status}。</p>"#),
    )
}

pub(super) fn failure_message(page: Page, csrf: Uuid, message: &str) -> Response {
    layout(
        page,
        csrf,
        &format!(r#"<p class="error" role="alert">{}</p>"#, escape(message)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn assert_strict_csp_html(html: &str, expected_attr: &str) {
        assert!(!html.contains("<script"), "unexpected <script in HTML");
        assert!(!html.contains("style=\""), "unexpected inline style= in HTML");
        assert!(
            !html.contains("@TITLE@")
                && !html.contains("@HOST@")
                && !html.contains("@MAP_URL@")
                && !html.contains("@PINS@")
                && !html.contains("@EXIT_CODE@")
                && !html.contains("@ACTIVE_NODE@")
                && !html.contains("@THEME_TITLE@")
                && !html.contains("@PAGE@"),
            "unreplaced template placeholder in HTML"
        );
        assert!(
            html.contains(expected_attr),
            "missing expected FeiOrg scoped hash {expected_attr}"
        );
    }

    #[test]
    fn feiorg_primary_views_render_clean_zero_js_strict_csp_html() {
        let csrf = Uuid::nil();
        let overview_data = json!({
            "running": true,
            "state": "running",
            "mode": "rule",
            "active_node": "hk_node",
            "active_protocol": "vless",
            "download_speed": 4_194_304,
            "upload_speed": 524_288,
            "download_bytes": 2_147_483_648u64,
            "upload_bytes": 536_870_912u64,
            "active_connections": 18,
            "total_connections": 420,
            "uptime_secs": 90_000,
            "warm_pool": { "floor": 8, "live": 9, "idle": 8, "busy": 1, "rotations": 3, "mode": "mux1" },
            "core7_arena": { "userspace_policy": 1 },
            "nodes": [
                { "id": "n1", "name": "hk_node", "host": "hk.example.com", "port": 443, "protocol": "vless", "alive": true, "latency_ms": 36.0 },
                { "id": "n2", "name": "dmit", "host": "lax.example.com", "port": 443, "protocol": "vmess", "alive": true, "latency_ms": 135.0 },
                { "id": "n3", "name": "bwg_vless", "host": "bwg.example.com", "port": 443, "protocol": "vless", "alive": false, "probe_status": "probe_failed", "latency_ms": null },
                { "id": "n4", "name": "dead_node", "host": "dead.example.com", "port": 443, "protocol": "vmess", "alive": false, "probe_status": "node_unreachable", "latency_ms": null },
                { "id": "n5", "name": "fresh_node", "host": "fresh.example.com", "port": 443, "protocol": "vless", "alive": false, "probe_status": "not_probed", "latency_ms": null }
            ],
            "lan_devices": [{ "ip": "192.0.2.111", "mac": "aa:bb:cc:dd:ee:01", "dev": "eth0" }],
            "connections": [],
            "flows": [],
            "outbounds": [{ "name": "hk_node", "group": "Proxy", "active_connections": 12, "upload_bytes": 1024, "download_bytes": 4096 }]
        });
        let ov = feiorg_overview(&overview_data, csrf);
        assert_strict_csp_html(&ov, "data-v-622bbace");
        assert!(ov.contains("HKG"));
        assert!(ov.contains("单流预热池"));
        assert!(ov.contains("mux1"));
        assert!(ov.contains("overview-pins"));
        assert!(ov.contains("overview-connections"));
        assert!(ov.contains("overview-nodes"));
        assert!(ov.contains("overview-settings"));

        let nodes_data = json!({
            "nodes": overview_data["nodes"],
            "providers": [],
            "runtime": overview_data,
            "groups": [{ "name": "Proxy", "selection": { "manual": true, "member_id": "n1" } }]
        });
        let scope = nodes_scope_attr();
        assert!(
            feiorg::STYLES.contains(&format!(".nrow[{scope}]")),
            "nodes_scope_attr()={scope} not found on .nrow in compiled CSS"
        );
        let nd = feiorg_nodes(&nodes_data, csrf);
        assert_strict_csp_html(&nd, scope);
        assert!(nd.contains("hk_node"));
        assert!(nd.contains("探测失败"));
        assert!(nd.contains("不可用"));
        assert!(nd.contains("未测"));
        assert!(nd.contains("add-node-dialog"));
        assert!(nd.contains("手动锁定"));

        let pending_active_data = json!({
            "nodes": [
                { "id": "p1", "name": "fresh_active", "host": "fresh.example.com", "port": 443, "protocol": "vless", "alive": true, "probe_status": "not_probed", "latency_ms": null }
            ],
            "providers": [],
            "runtime": { "active_node": "fresh_active", "upload_bytes": 0, "download_bytes": 0 },
            "groups": [{ "name": "Proxy", "selection": { "manual": false, "member_id": "p1" } }]
        });
        let pnd = feiorg_nodes(&pending_active_data, csrf);
        assert!(pnd.contains("未测"));
        assert!(pnd.contains("待测速"));
        assert!(!pnd.contains("<span>健康</span>"));
        assert!(!pnd.contains(">在线<"));

        let rules_data = json!({
            "mode": "rule",
            "rules": [{ "index": 0, "expression": "l4proto(udp) && dport(443)", "outbound": "block", "must": true }],
            "groups": [{ "name": "Proxy" }, { "name": "G_hk_node" }],
            "lan_devices": [
                { "ip": "192.0.2.111", "mac": "aa:bb:cc:dd:ee:01", "dev": "eth0" },
                { "ip": "192.0.2.112", "mac": "aa:bb:cc:dd:ee:02", "dev": "eth0" }
            ],
            "connections": [{ "src_ip": "192.0.2.111", "mac": "aa:bb:cc:dd:ee:01", "outbound": "Proxy", "upload_bytes": 1000, "download_bytes": 5000 }],
            "device_rules": [{ "mac": "aa:bb:cc:dd:ee:01", "service": "all", "target": "G_hk_node" }]
        });
        let rl = feiorg_rules(&rules_data, csrf);
        assert_strict_csp_html(&rl, "data-v-88b09464");
        assert!(rl.contains("192.0.2.111"));
        assert!(rl.contains("G_hk_node"));
        assert!(rl.contains("trace-dialog"));
        assert!(rl.contains("raw-rules-dialog"));

        let settings_data = json!({
            "kernel": "6.12.117+deb13-amd64",
            "panel_version": "0.1.0-alpha.2",
            "runtime": {
                "running": true,
                "state": "running",
                "active_node": "hk_node",
                "active_connections": 18,
                "total_connections": 420,
                "upload_bytes": 100_000,
                "download_bytes": 900_000,
                "core7_arena": {
                    "userspace_policy": 1,
                    "cgroup_direct_bypasses": 300,
                    "cgroup_proxy_redirects": 700,
                    "lan_tproxy_marks": 50,
                    "dns_l1_hits": 800,
                    "proj_hits": 450
                }
            },
            "nodes": overview_data["nodes"],
            "projection": { "records": 128, "dns_l1_hits": 800, "dns_l1_misses": 200, "errors": 0 },
            "units": [
                { "Id": "flit-core.service", "LoadState": "loaded", "ActiveState": "active", "SubState": "running" },
                { "Id": "flit-panel.service", "LoadState": "loaded", "ActiveState": "active", "SubState": "running" },
                { "Id": "flit-oxidns.service", "LoadState": "loaded", "ActiveState": "active", "SubState": "running" }
            ]
        });
        let st = feiorg_settings(&settings_data, csrf);
        assert_strict_csp_html(&st, "data-v-bd5bc905");
        assert!(st.contains("pct-80"));
        assert!(st.contains("flit-core.service"));
        assert!(st.contains("gw-switch on"));
        assert_eq!(Page::parse("overview"), Some(Page::Overview));
        assert_eq!(Page::parse("nodes"), Some(Page::Nodes));
        assert_eq!(Page::parse("ssr/overview"), Some(Page::Overview));
        assert_eq!(Page::parse("missing"), None);
    }
}

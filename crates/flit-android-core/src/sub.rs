//! Multi-format node & subscription parser supporting `flit://`, `vless://`, `vmess://`,
//! `hy2://`, `hysteria2://`, `trojan://`, `ss://`, `socks5://`, `anytls://`, Base64 subscription
//! blobs, and optional `?hop=LO-HI` query overrides for `flit://` links.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use honk_config::node::Node;
use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedNodeSummary {
    pub id: String,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: u16,
    pub link: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hop_ports: Option<String>,
}

const SUPPORTED_SCHEMES: &[&str] = &[
    "flit://",
    "vless://",
    "vmess://",
    "hy2://",
    "hysteria2://",
    "trojan://",
    "ss://",
    "socks5://",
    "socks://",
    "anytls://",
];

fn looks_like_uri(line: &str) -> bool {
    let low = line.to_ascii_lowercase();
    SUPPORTED_SCHEMES.iter().any(|s| low.starts_with(s))
}

fn try_decode_base64_blob(raw: &str) -> Option<String> {
    let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.len() < 16 {
        return None;
    }
    for engine in [&STANDARD, &STANDARD_NO_PAD, &URL_SAFE, &URL_SAFE_NO_PAD] {
        if let Ok(bytes) = engine.decode(compact.as_bytes())
            && let Ok(text) = String::from_utf8(bytes)
            && text.lines().any(|l| looks_like_uri(l.trim()))
        {
            return Some(text);
        }
    }
    None
}

/// Extracts optional `?hop=LO-HI` / `?mport=LO-HI` from a `flit://` share link.
pub fn extract_hop_ports_from_link(link: &str) -> Option<(u16, u16)> {
    if let Ok(node) = Node::from_share_link(link.trim())
        && let Some(flit) = node.flit()
    {
        return flit.parse_hop_range();
    }
    let url = Url::parse(link.trim()).ok()?;
    for (k, v) in url.query_pairs() {
        if k.eq_ignore_ascii_case("hop") || k.eq_ignore_ascii_case("mport") {
            if let Some(range) = honk_config::node::parse_flit_hop_range(&v) {
                return Some(range);
            }
        }
    }
    None
}

fn protocol_label(node: &Node) -> &'static str {
    use honk_config::types::NodeProtocol::*;
    match node.protocol() {
        Flit => "flit-lane",
        VLess => "vless",
        VMess => "vmess",
        Hysteria2 => "hysteria2",
        Trojan => "trojan",
        SS => "shadowsocks",
        Socks5 => "socks5",
        AnyTLS => "anytls",
        other => {
            let _ = other;
            "other"
        }
    }
}

/// Parses one or more share links (plain lines or Base64-encoded subscription payload).
pub fn parse_nodes_text(raw: &str) -> Vec<ParsedNodeSummary> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let expanded = if !trimmed.lines().any(|l| looks_like_uri(l.trim())) {
        try_decode_base64_blob(trimmed).unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };

    let mut out = Vec::new();
    for line in expanded.lines() {
        let link = line.trim();
        if !looks_like_uri(link) {
            continue;
        }
        if let Ok(node) = Node::from_share_link(link) {
            let hop_ports = node
                .flit()
                .and_then(|f| f.hop_ports.clone())
                .or_else(|| extract_hop_ports_from_link(link).map(|(lo, hi)| format!("{lo}-{hi}")));
            let name = if node.name.trim().is_empty() {
                format!("{}:{}", node.host(), node.port)
            } else {
                node.name.clone()
            };
            out.push(ParsedNodeSummary {
                id: node.id.to_string(),
                name,
                protocol: protocol_label(&node).to_string(),
                host: node.host().to_string(),
                port: node.port,
                link: link.to_string(),
                hop_ports,
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flit_and_base64_subscriptions() {
        let tok = "b26a6865eae5971a30fd9ff3c6de56d59ea57c9e08e4f26a0ec7cfdd3539d8c2";
        let link = format!("flit://{tok}@flit.wwa.im:443?sni=flit.wwa.im&lanes=8&hop=20000-29999#flit_wwa");
        let parsed = parse_nodes_text(&link);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "flit_wwa");
        assert_eq!(parsed[0].protocol, "flit-lane");
        assert_eq!(parsed[0].hop_ports.as_deref(), Some("20000-29999"));

        let b64 = STANDARD.encode(format!("{link}\n"));
        let parsed_b64 = parse_nodes_text(&b64);
        assert_eq!(parsed_b64.len(), 1);
        assert_eq!(parsed_b64[0].host, "flit.wwa.im");
    }
}

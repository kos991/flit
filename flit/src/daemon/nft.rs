use std::net::Ipv4Addr;
use std::process::Stdio;

use anyhow::{Context, Result, anyhow, bail};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::obf::assets::{OBF_PACKETS_NFT, OBF_QUIC_NFT, OBF_SINGLE_ARM_NFT};
use crate::obf::decode_zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NftTable {
    Packets,
    Quic,
    Nat,
}

impl NftTable {
    pub fn name(self) -> &'static str {
        match self {
            NftTable::Packets => "flit_packets",
            NftTable::Quic => "flit_quic",
            NftTable::Nat => "flit_nat",
        }
    }
}

fn is_valid_ipv4_cidr(s: &str) -> bool {
    let Some((ip, prefix)) = s.split_once('/') else {
        return false;
    };
    if ip.parse::<Ipv4Addr>().is_err() {
        return false;
    }
    matches!(prefix.parse::<u8>(), Ok(p) if p <= 32)
}

fn is_valid_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

pub fn parse_cn_cidrs(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.contains(':') {
            continue;
        }
        if is_valid_ipv4_cidr(line) {
            out.push(line.to_owned());
        } else if is_valid_ipv4(line) {
            out.push(format!("{line}/32"));
        }
    }
    out
}

fn validate_lan_if(iface: &str) -> Result<()> {
    if iface.is_empty() || iface.len() > 15 {
        bail!("invalid lan_if length");
    }
    if !iface
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        bail!("invalid lan_if characters");
    }
    Ok(())
}

fn inject_cn_v4_elements(rules: &str, cn_cidrs: &[String]) -> Result<String> {
    if cn_cidrs.is_empty() {
        return Ok(rules.to_owned());
    }
    for c in cn_cidrs {
        if !is_valid_ipv4_cidr(c) {
            bail!("invalid CN CIDR: {c}");
        }
    }
    let elements = format!("elements = {{ {} }}", cn_cidrs.join(", "));
    let marker = "set cn_v4 {";
    let Some(start) = rules.find(marker) else {
        bail!("cn_v4 set not found in quic template");
    };
    let after = start + marker.len();
    let Some(close_rel) = rules[after..].find('}') else {
        bail!("cn_v4 set closing brace not found");
    };
    let close = after + close_rel;

    let mut out = String::with_capacity(rules.len() + elements.len() + 16);
    out.push_str(&rules[..close]);
    if !rules[..close].ends_with('\n') {
        out.push('\n');
    }
    out.push_str("        ");
    out.push_str(&elements);
    out.push_str("\n    ");
    out.push_str(&rules[close..]);
    Ok(out)
}

pub fn render_ruleset(
    table: NftTable,
    cn_cidrs: &[String],
    single_arm_cidr: Option<&str>,
    lan_if: Option<&str>,
    gw_ip: Option<&str>,
) -> Result<String> {
    let rendered = match table {
        NftTable::Packets => {
            let z = decode_zeroizing(OBF_PACKETS_NFT);
            z.as_str()
                .map_err(|e| anyhow!("packets template utf8: {e}"))?
                .to_owned()
        }
        NftTable::Quic => {
            let z = decode_zeroizing(OBF_QUIC_NFT);
            let base = z
                .as_str()
                .map_err(|e| anyhow!("quic template utf8: {e}"))?;
            inject_cn_v4_elements(base, cn_cidrs)?
        }
        NftTable::Nat => {
            let z = decode_zeroizing(OBF_SINGLE_ARM_NFT);
            let base = z
                .as_str()
                .map_err(|e| anyhow!("nat template utf8: {e}"))?;
            let lan_if = lan_if.ok_or_else(|| anyhow!("lan_if required for nat"))?;
            let cidr = single_arm_cidr.ok_or_else(|| anyhow!("single_arm_cidr required for nat"))?;
            let gw = gw_ip.ok_or_else(|| anyhow!("gw_ip required for nat"))?;
            validate_lan_if(lan_if)?;
            if !is_valid_ipv4_cidr(cidr) {
                bail!("invalid single_arm_cidr");
            }
            if !is_valid_ipv4(gw) {
                bail!("invalid gw_ip");
            }
            base.replace("__LAN_IF__", lan_if)
                .replace("__SUBNET_CIDR__", cidr)
                .replace("__GW_IP__", gw)
        }
    };

    if rendered.contains("flush ruleset") {
        bail!("rendered ruleset contains forbidden 'flush ruleset'");
    }
    Ok(rendered)
}

pub fn render_transit_nat_ruleset(
    cfg: &super::control::topology::TopologyConfig,
) -> Result<Option<String>> {
    use super::control::topology::{TopologyMode, validate_topology};

    if cfg.mode != TopologyMode::TransitPbr {
        return Ok(None);
    }
    validate_topology(cfg)?;
    if !cfg.egress_snat_direct {
        return Ok(None);
    }
    validate_lan_if(&cfg.egress_if)?;

    let mut rules = String::from(
        "table inet flit_nat {\n    chain postrouting {\n        type nat hook postrouting priority srcnat; policy accept;\n",
    );
    for cidr in &cfg.lan_subnets {
        if !is_valid_ipv4_cidr(cidr) {
            bail!("invalid lan_subnet CIDR: {cidr}");
        }
        rules.push_str(&format!(
            "        oifname \"{}\" ip saddr {cidr} masquerade\n",
            cfg.egress_if
        ));
    }
    rules.push_str("    }\n}\n");

    if rules.contains("flush ruleset") {
        bail!("rendered transit nat ruleset contains forbidden 'flush ruleset'");
    }
    Ok(Some(rules))
}

pub fn wrap_atomic_replace(table: NftTable, rules: &str) -> String {
    let tname = table.name();
    format!("add table inet {tname}\ndelete table inet {tname}\n{rules}")
}

pub async fn apply_stdin(table: NftTable, rules: &str) -> Result<()> {
    if rules.contains("flush ruleset") {
        bail!("refusing to apply ruleset containing 'flush ruleset'");
    }
    let tx = wrap_atomic_replace(table, rules);

    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .context("spawn nft")?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(tx.as_bytes())
            .await
            .context("write nft stdin")?;
        let _ = stdin.shutdown().await;
    }

    let output = child.wait_with_output().await.context("wait nft")?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("nft apply {} failed: {stderr}", table.name());
    }
    Ok(())
}

pub async fn delete_table(table: NftTable) -> Result<()> {
    let _ = Command::new("nft")
        .args(["delete", "table", "inet", table.name()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .context("spawn nft delete")?;
    Ok(())
}

pub async fn delete_flit_tables() -> Result<()> {
    for table in [NftTable::Packets, NftTable::Quic, NftTable::Nat] {
        let _ = delete_table(table).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_quic_ruleset_contains_cn_v4_exemption_and_no_flush_ruleset() {
        let cidrs = parse_cn_cidrs("# comment\n1.2.3.0/24\n2400:3200::/32\n5.6.7.8\n");
        assert_eq!(cidrs, vec!["1.2.3.0/24", "5.6.7.8/32"]);
        let out = render_ruleset(NftTable::Quic, &cidrs, None, None, None).unwrap();
        assert!(out.contains("table inet flit_quic"));
        assert!(out.contains("set cn_v4"));
        assert!(out.contains("elements = { 1.2.3.0/24, 5.6.7.8/32 }"));
        assert!(out.contains("ip daddr != @cn_v4"));
        assert!(!out.contains("flush ruleset"));

        let tx = wrap_atomic_replace(NftTable::Quic, &out);
        assert!(tx.starts_with("add table inet flit_quic\ndelete table inet flit_quic\n"));
        assert!(!tx.contains("flush ruleset"));
    }

    #[test]
    fn render_nat_validates_inputs_and_rejects_injection() {
        let ok = render_ruleset(
            NftTable::Nat,
            &[],
            Some("192.168.1.0/24"),
            Some("eth0"),
            Some("192.168.1.1"),
        )
        .unwrap();
        assert!(!ok.contains("__LAN_IF__"));
        assert!(!ok.contains("__SUBNET_CIDR__"));
        assert!(!ok.contains("__GW_IP__"));
        assert!(!ok.contains("flush ruleset"));

        assert!(
            render_ruleset(
                NftTable::Nat,
                &[],
                Some("192.168.1.0/24"),
                Some("eth0; rm -rf /"),
                Some("192.168.1.1"),
            )
            .is_err()
        );
        assert!(
            render_ruleset(
                NftTable::Nat,
                &[],
                Some("192.168.1.0/24"),
                Some("eth0"),
                Some("192.168.1.1\nflush ruleset"),
            )
            .is_err()
        );
        assert!(
            render_ruleset(
                NftTable::Nat,
                &[],
                Some("not-a-cidr"),
                Some("eth0"),
                Some("192.168.1.1"),
            )
            .is_err()
        );
    }

    #[test]
    fn transit_pbr_nft_disables_ingress_masquerade_respects_egress_snat_direct() {
        use super::super::control::topology::{TopologyConfig, TopologyMode};

        let mut cfg = TopologyConfig {
            mode: TopologyMode::TransitPbr,
            ingress_if: "eth0".to_owned(),
            ingress_ip: "10.254.0.2".to_owned(),
            egress_if: "eth1".to_owned(),
            egress_ip: "192.168.100.2".to_owned(),
            upstream_router_ip: "10.254.0.1".to_owned(),
            lan_subnets: vec!["192.168.0.0/24".to_owned(), "10.20.0.0/16".to_owned()],
            egress_snat_direct: true,
            probe_bind: None,
            icmp_gate_on_unhealthy: false,
        };

        let rules = render_transit_nat_ruleset(&cfg).unwrap().expect("expected ruleset when egress_snat_direct=true");
        assert!(rules.contains("table inet flit_nat"));
        assert!(rules.contains("oifname \"eth1\""));
        assert!(rules.contains("192.168.0.0/24"));
        assert!(rules.contains("10.20.0.0/16"));
        assert!(rules.contains("masquerade"));
        assert!(!rules.contains("eth0"), "must have zero NAT on ingress_if");
        assert!(!rules.contains("flush ruleset"));

        cfg.egress_snat_direct = false;
        assert_eq!(render_transit_nat_ruleset(&cfg).unwrap(), None);

        let single = TopologyConfig::default();
        assert_eq!(render_transit_nat_ruleset(&single).unwrap(), None);
    }
}

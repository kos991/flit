use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

const RULE: [&str; 8] = [
    "fwmark",
    "0x200/0x200",
    "lookup",
    "177",
    "pref",
    "177",
    "protocol",
    "242",
];
const ROUTE: [&str; 8] = [
    "local", "default", "dev", "lo", "table", "177", "proto", "242",
];

pub struct GatewayRoute {
    family: &'static str,
    marker: Option<PathBuf>,
    has_route: bool,
    has_rule: bool,
}

fn is_flit_owned_rule(rule: &Value) -> bool {
    let is_num_or_str = |v: &Value, n: u64, s: &str| {
        v.as_u64() == Some(n) || v.as_str() == Some(s)
    };
    let is_hex_200 = |v: &Value| {
        v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("0x200")) || v.as_u64() == Some(0x200)
    };
    rule["priority"].as_u64() == Some(177)
        && is_num_or_str(&rule["protocol"], 242, "242")
        && is_num_or_str(&rule["table"], 177, "177")
        && is_hex_200(&rule["fwmark"])
        && is_hex_200(&rule["fwmask"])
}

impl GatewayRoute {
    pub fn install(family: &'static str) -> Result<Self> {
        let listing = ip([family, "-j", "rule", "show"])?;
        let rules: Vec<Value> =
            serde_json::from_slice(&listing).context("parse gateway policy rules")?;
        let mut stale_owned = 0usize;
        for rule in &rules {
            if rule["priority"].as_u64() == Some(177) {
                ensure!(
                    is_flit_owned_rule(rule),
                    "ip {family} policy rule priority 177 is already in use"
                );
                stale_owned += 1;
            }
        }
        let marker = service_marker(family);
        if stale_owned > 0 {
            for _ in 0..stale_owned {
                let _ = ip([family, "rule", "del"].into_iter().chain(RULE));
            }
            let _ = ip([family, "route", "del"].into_iter().chain(ROUTE));
            if let Some(path) = &marker
                && path.is_file()
            {
                let _ = std::fs::remove_file(path);
            }
        }
        if let Some(path) = &marker {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .context("claim Flit gateway route for this service")?;
        }
        let mut installed = Self {
            family,
            marker,
            has_route: false,
            has_rule: false,
        };
        ip([family, "route", "replace"].into_iter().chain(ROUTE))?;
        installed.has_route = true;
        ip([family, "rule", "add"].into_iter().chain(RULE))?;
        installed.has_rule = true;
        Ok(installed)
    }

    pub fn cleanup_service() -> Result<()> {
        let mut result = Ok(());
        for family in ["-4", "-6"] {
            let marker = service_marker(family).filter(|path| path.is_file());
            let stale_count = ip([family, "-j", "rule", "show"])
                .ok()
                .and_then(|raw| serde_json::from_slice::<Vec<Value>>(&raw).ok())
                .map(|rules| rules.iter().filter(|r| is_flit_owned_rule(r)).count())
                .unwrap_or(0);
            if marker.is_some() || stale_count > 0 {
                let mut rule = Ok(Vec::new());
                for _ in 0..stale_count.max(usize::from(marker.is_some())) {
                    rule = rule.and(ignore_missing_route(ip(
                        [family, "rule", "del"].into_iter().chain(RULE),
                    )));
                }
                let route = ignore_missing_route(ip(
                    [family, "route", "del"].into_iter().chain(ROUTE),
                ));
                let remove = match marker {
                    Some(path) => {
                        std::fs::remove_file(path).context("remove Flit gateway route claim")
                    }
                    None => Ok(()),
                };
                result = result.and(rule.and(route).and(remove));
            }
        }
        result
    }
}

impl Drop for GatewayRoute {
    fn drop(&mut self) {
        let mut cleaned = true;
        if self.has_rule
            && let Err(err) = ip([self.family, "rule", "del"].into_iter().chain(RULE))
        {
            cleaned = false;
            eprintln!("Flit policy rule cleanup: {err:#}");
        }
        if self.has_route
            && let Err(err) = ip([self.family, "route", "del"].into_iter().chain(ROUTE))
        {
            cleaned = false;
            eprintln!("Flit policy route cleanup: {err:#}");
        }
        if cleaned && let Some(marker) = &self.marker {
            let _ = std::fs::remove_file(marker);
        }
    }
}

fn service_marker(family: &str) -> Option<PathBuf> {
    std::env::var_os("RUNTIME_DIRECTORY")
        .map(|path| PathBuf::from(path).join(format!("gateway-route{family}")))
}

fn ignore_missing_route(res: Result<Vec<u8>>) -> Result<Vec<u8>> {
    match res {
        Ok(v) => Ok(v),
        Err(err) if is_missing_route_error(&err) => Ok(Vec::new()),
        Err(err) => Err(err),
    }
}

fn is_missing_route_error(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}");
    msg.contains("No such process") || msg.contains("No such file or directory")
}

fn ip<'a>(args: impl IntoIterator<Item = &'a str>) -> Result<Vec<u8>> {
    let args: Vec<&str> = args.into_iter().collect();
    let output = Command::new("ip").args(&args).output().context("run ip")?;
    ensure!(
        output.status.success(),
        "ip {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

#[test]
fn gateway_selector_only_tests_tproxy_bit() {
    let bit = crate::contracts::QOS_ROUTING_MARK_TPROXY;
    assert_eq!(RULE[1], format!("{bit:#x}/{bit:#x}"));
}

#[test]
fn flit_owned_rule_predicate_distinguishes_flit_from_foreign_rules() {
    let flit_str = serde_json::json!({
        "priority": 177,
        "src": "all",
        "fwmark": "0x200",
        "fwmask": "0x200",
        "table": "177",
        "protocol": "242"
    });
    let flit_num = serde_json::json!({
        "priority": 177,
        "fwmark": "0x200",
        "fwmask": "0x200",
        "table": 177,
        "protocol": 242
    });
    let foreign_proto = serde_json::json!({
        "priority": 177,
        "fwmark": "0x200",
        "fwmask": "0x200",
        "table": "177",
        "protocol": "kernel"
    });
    let foreign_mark = serde_json::json!({
        "priority": 177,
        "fwmark": "0x100",
        "fwmask": "0x100",
        "table": "177",
        "protocol": "242"
    });
    let other_prio = serde_json::json!({
        "priority": 32766,
        "table": "main"
    });
    assert!(is_flit_owned_rule(&flit_str));
    assert!(is_flit_owned_rule(&flit_num));
    assert!(!is_flit_owned_rule(&foreign_proto));
    assert!(!is_flit_owned_rule(&foreign_mark));
    assert!(!is_flit_owned_rule(&other_prio));
}

#[test]
fn missing_route_error_helper_ignores_rtnetlink_esrch() {
    let esrch = anyhow::anyhow!(
        "ip -6 route del local default dev lo table 177 proto 242: RTNETLINK answers: No such process"
    );
    let eperm = anyhow::anyhow!("ip -6 route del ...: RTNETLINK answers: Operation not permitted");
    assert!(is_missing_route_error(&esrch));
    assert!(!is_missing_route_error(&eperm));
    assert!(ignore_missing_route(Err(esrch)).is_ok());
    assert!(ignore_missing_route(Err(eperm)).is_err());
}

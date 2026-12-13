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

impl GatewayRoute {
    pub fn install(family: &'static str) -> Result<Self> {
        let listing = ip([family, "-j", "rule", "show"])?;
        let rules: Vec<Value> =
            serde_json::from_slice(&listing).context("parse gateway policy rules")?;
        ensure!(
            !rules
                .iter()
                .any(|rule| rule["priority"].as_u64() == Some(177)),
            "ip {family} policy rule priority 177 is already in use"
        );
        let marker = service_marker(family);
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
        ip([family, "route", "add"].into_iter().chain(ROUTE))?;
        installed.has_route = true;
        ip([family, "rule", "add"].into_iter().chain(RULE))?;
        installed.has_rule = true;
        Ok(installed)
    }

    pub fn cleanup_service() -> Result<()> {
        let mut result = Ok(());
        for family in ["-4", "-6"] {
            if let Some(marker) = service_marker(family).filter(|path| path.is_file()) {
                let rule = ip([family, "rule", "del"].into_iter().chain(RULE));
                let route = ip([family, "route", "del"].into_iter().chain(ROUTE));
                let remove =
                    std::fs::remove_file(marker).context("remove Flit gateway route claim");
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

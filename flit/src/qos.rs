#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

const HANDLE: &str = "f110:";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    interface: String,
    upload_kbit: u32,
    download_kbit: u32,
}

pub fn run(path: &Path) -> Result<()> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?;
    run_yaml_str(&text)
}

pub fn run_yaml_str(text: &str) -> Result<()> {
    let config: Config = serde_yaml::from_str(text).context("parse CAKE yaml")?;
    ensure!(
        config.upload_kbit > 0 && config.download_kbit > 0,
        "CAKE rates must be positive"
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let _shaping = Shaping::install(config)?;
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
        Ok(())
    })
}

struct Shaping {
    wan: String,
    ifb: String,
    ifb_owned: bool,
    ingress_owned: bool,
    root_owned: bool,
}

impl Shaping {
    fn install(config: Config) -> Result<Self> {
        let wan = config.interface;
        let interfaces = json("ip", &["-j", "link", "show", "dev", &wan])?;
        let index = interfaces
            .first()
            .and_then(|link| link["ifindex"].as_u64())
            .context("read shaping interface index")?;
        ensure!(wan != "lo", "loopback cannot be the shaping interface");
        let mut shaping = Self {
            ifb: format!("flifb-{index:x}"),
            wan,
            ifb_owned: false,
            ingress_owned: false,
            root_owned: false,
        };
        let qdiscs = json("tc", &["-j", "qdisc", "show", "dev", &shaping.wan])?;
        ensure!(
            qdiscs.iter().all(|qdisc| {
                let ingress = matches!(qdisc["kind"].as_str(), Some("ingress" | "clsact"));
                let configured_root = qdisc["root"] == true && qdisc["handle"] != "0:";
                !ingress && !configured_root
            }),
            "the shaping interface already has an explicitly configured root or ingress qdisc"
        );

        command("ip", &["link", "add", &shaping.ifb, "type", "ifb"])?;
        shaping.ifb_owned = true;
        command("ip", &["link", "set", "dev", &shaping.ifb, "up"])?;
        add_cake(
            &shaping.ifb,
            config.download_kbit,
            "ingress",
            "dual-dsthost",
        )?;
        add_cake(&shaping.wan, config.upload_kbit, "egress", "dual-srchost")?;
        shaping.root_owned = true;
        command(
            "tc",
            &[
                "qdisc",
                "add",
                "dev",
                &shaping.wan,
                "handle",
                "ffff:",
                "ingress",
            ],
        )?;
        shaping.ingress_owned = true;
        command(
            "tc",
            &[
                "filter",
                "add",
                "dev",
                &shaping.wan,
                "parent",
                "ffff:",
                "protocol",
                "all",
                "pref",
                "1",
                "matchall",
                "action",
                "mirred",
                "egress",
                "redirect",
                "dev",
                &shaping.ifb,
            ],
        )?;
        println!(
            "Flit CAKE on {} with upload {} kbit/s and download {} kbit/s via {}",
            shaping.wan, config.upload_kbit, config.download_kbit, shaping.ifb
        );
        Ok(shaping)
    }
}

impl Drop for Shaping {
    fn drop(&mut self) {
        if self.ingress_owned {
            let filters = json(
                "tc",
                &["-j", "filter", "show", "dev", &self.wan, "parent", "ffff:"],
            );
            if filters
                .as_ref()
                .is_ok_and(|rows| rows.iter().all(|row| self.owns_ingress_filter(row)))
            {
                cleanup("tc", &["qdisc", "del", "dev", &self.wan, "ingress"]);
            }
        }
        if self.root_owned
            && json("tc", &["-j", "qdisc", "show", "dev", &self.wan]).is_ok_and(|rows| {
                rows.iter().any(|row| {
                    row["root"] == true && row["kind"] == "cake" && row["handle"] == HANDLE
                })
            })
        {
            cleanup(
                "tc",
                &["qdisc", "del", "dev", &self.wan, "root", "handle", HANDLE],
            );
        }
        if self.ifb_owned {
            cleanup("ip", &["link", "del", "dev", &self.ifb]);
        }
    }
}

impl Shaping {
    fn owns_ingress_filter(&self, row: &Value) -> bool {
        row["kind"] == "matchall"
            && row["pref"] == 1
            && (row["options"].is_null()
                || row["options"]["actions"].as_array().is_some_and(|actions| {
                    actions.iter().any(|action| action["to_dev"] == self.ifb)
                }))
    }
}

fn add_cake(interface: &str, rate: u32, direction: &str, fairness: &str) -> Result<()> {
    let rate = format!("{rate}kbit");
    command(
        "tc",
        &[
            "qdisc",
            "add",
            "dev",
            interface,
            "root",
            "handle",
            HANDLE,
            "cake",
            "bandwidth",
            &rate,
            "diffserv4",
            fairness,
            direction,
            "no-ack-filter",
        ],
    )?;
    Ok(())
}

fn cleanup(program: &str, args: &[&str]) {
    if let Err(err) = command(program, args) {
        eprintln!("Flit shaping cleanup: {err:#}");
    }
}

fn json(program: &str, args: &[&str]) -> Result<Vec<Value>> {
    serde_json::from_slice(&command(program, args)?)
        .with_context(|| format!("decode {program} output"))
}

fn command(program: &str, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("run {program}"))?;
    ensure!(
        output.status.success(),
        "{program} {}: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

const CAKE_DIFFSERV4_TIN_NAMES: [&str; 4] = ["Bulk", "Best Effort", "Video", "Voice"];

pub fn parse_cake_qdisc_stats(raw: &[Value]) -> Vec<Value> {
    raw.iter()
        .filter(|q| q["kind"].as_str() == Some("cake"))
        .map(|q| {
            let raw_tins = q["tins"].as_array().map(Vec::as_slice).unwrap_or(&[]);
            let tins: Vec<Value> = raw_tins
                .iter()
                .enumerate()
                .map(|(idx, tin)| {
                    let name = match raw_tins.len() {
                        4 => CAKE_DIFFSERV4_TIN_NAMES[idx].to_string(),
                        1 if idx == 0 => "Best Effort".to_string(),
                        _ => tin["name"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| format!("Tin {idx}")),
                    };
                    serde_json::json!({
                        "name": name,
                        "pkts": tin["sent_packets"].as_u64().unwrap_or(0),
                        "bytes": tin["sent_bytes"].as_u64().unwrap_or(0),
                        "drops": tin["dropped_packets"].as_u64().unwrap_or(0),
                        "peak_delay_us": tin["peak_delay_us"].as_u64().unwrap_or(0),
                        "avg_delay_us": tin["avg_delay_us"].as_u64().unwrap_or(0),
                        "sparse_flows": tin["sparse_flows"].as_u64().unwrap_or(0),
                        "bulk_flows": tin["bulk_flows"].as_u64().unwrap_or(0),
                    })
                })
                .collect();

            serde_json::json!({
                "dev": q["dev"],
                "handle": q["handle"],
                "bandwidth": q["options"]["bandwidth"],
                "diffserv": q["options"]["diffserv"],
                "tins": tins,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::parse_cake_qdisc_stats;
    use serde_json::json;

    #[test]
    fn parses_cake_diffserv4_tins_and_skips_non_cake_qdiscs() {
        let raw = vec![
            json!({
                "kind": "ingress",
                "dev": "eth0",
                "handle": "ffff:"
            }),
            json!({
                "kind": "cake",
                "dev": "eth0",
                "handle": "f110:",
                "options": {
                    "bandwidth": "100Mbit",
                    "diffserv": "diffserv4"
                },
                "tins": [
                    { "sent_packets": 100, "sent_bytes": 150000, "dropped_packets": 2, "peak_delay_us": 4200, "avg_delay_us": 800, "sparse_flows": 0, "bulk_flows": 1 },
                    { "sent_packets": 240, "sent_bytes": 48000, "dropped_packets": 0, "peak_delay_us": 900, "avg_delay_us": 200, "sparse_flows": 4, "bulk_flows": 0 },
                    { "sent_packets": 12, "sent_bytes": 6000, "dropped_packets": 0, "peak_delay_us": 400, "avg_delay_us": 120, "sparse_flows": 1, "bulk_flows": 0 },
                    { "sent_packets": 44, "sent_bytes": 4400, "dropped_packets": 0, "peak_delay_us": 180, "avg_delay_us": 50, "sparse_flows": 2, "bulk_flows": 0 }
                ]
            }),
        ];

        let parsed = parse_cake_qdisc_stats(&raw);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0]["dev"], "eth0");
        assert_eq!(parsed[0]["diffserv"], "diffserv4");
        let tins = parsed[0]["tins"].as_array().unwrap();
        assert_eq!(tins.len(), 4);
        assert_eq!(tins[0]["name"], "Bulk");
        assert_eq!(tins[0]["drops"], 2);
        assert_eq!(tins[1]["name"], "Best Effort");
        assert_eq!(tins[2]["name"], "Video");
        assert_eq!(tins[3]["name"], "Voice");
        assert_eq!(tins[3]["pkts"], 44);
    }
}

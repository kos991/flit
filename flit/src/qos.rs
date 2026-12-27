#![cfg(target_os = "linux")]

use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::watch;

const HANDLE: &str = "f110:";
const CORE7_QDISC_ID: &str = "core7_prio";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QosConfig {
    pub interface: String,
    pub upload_kbit: u32,
    pub download_kbit: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShapingMode {
    Full,
    EgressOnly,
    IngressOnly,
}

pub fn parse_yaml_str(text: &str) -> Result<QosConfig> {
    serde_yaml::from_str(text).context("parse CAKE yaml")
}

pub fn run(path: &Path) -> Result<()> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("read {}", path.display()))?;
    run_yaml_str(&text)
}

pub fn run_yaml_str(text: &str) -> Result<()> {
    let config = parse_yaml_str(text)?;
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
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let sig_task = tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
            let _ = cancel_tx.send(true);
        });
        let res = run_with_cancel(config, ShapingMode::Full, cancel_rx).await;
        sig_task.abort();
        res
    })
}

pub async fn run_with_cancel(
    config: QosConfig,
    mode: ShapingMode,
    mut cancel: watch::Receiver<bool>,
) -> Result<()> {
    let _shaping = Shaping::install_mode(config, mode)?;
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() {
            break;
        }
    }
    Ok(())
}

pub struct Shaping {
    wan: String,
    ifb: String,
    ifb_owned: bool,
    ingress_owned: bool,
    root_owned: bool,
    root_kind: Option<String>,
}

impl Shaping {
    pub fn new_handle(wan: &str) -> Result<Self> {
        ensure!(!wan.is_empty(), "shaping interface must not be empty");
        ensure!(wan != "lo", "loopback cannot be the shaping interface");
        let interfaces = json("ip", &["-j", "link", "show", "dev", wan])?;
        let index = interfaces
            .first()
            .and_then(|link| link["ifindex"].as_u64())
            .context("read shaping interface index")?;
        Ok(Self {
            ifb: format!("flifb-{index:x}"),
            wan: wan.to_owned(),
            ifb_owned: false,
            ingress_owned: false,
            root_owned: false,
            root_kind: None,
        })
    }

    pub fn install_mode(config: QosConfig, mode: ShapingMode) -> Result<Self> {
        let mut shaping = Self::new_handle(&config.interface)?;
        let wants_ingress = matches!(mode, ShapingMode::Full | ShapingMode::IngressOnly);
        let wants_egress = matches!(mode, ShapingMode::Full | ShapingMode::EgressOnly);

        let qdiscs = json("tc", &["-j", "qdisc", "show", "dev", &shaping.wan])?;
        ensure!(
            qdiscs.iter().all(|qdisc| {
                let ingress = matches!(qdisc["kind"].as_str(), Some("ingress" | "clsact"));
                let configured_root = qdisc["root"] == true && qdisc["handle"] != "0:";
                (!wants_ingress || !ingress) && (shaping.root_owned || !configured_root)
            }),
            "the shaping interface already has an explicitly configured root or ingress qdisc"
        );

        if wants_ingress {
            shaping.install_ingress(config.download_kbit)?;
        }
        if wants_egress {
            shaping.replace_egress_cake(config.upload_kbit)?;
        }

        if mode == ShapingMode::Full {
            println!(
                "Flit CAKE on {} with upload {} kbit/s and download {} kbit/s via {}",
                shaping.wan, config.upload_kbit, config.download_kbit, shaping.ifb
            );
        }
        Ok(shaping)
    }

    pub fn iface(&self) -> &str {
        &self.wan
    }

    pub fn ingress_active(&self) -> bool {
        self.ifb_owned && self.ingress_owned
    }

    pub fn has_owned_resources(&self) -> bool {
        self.ifb_owned || self.ingress_owned || self.root_owned
    }

    pub fn update_ingress_cake(&mut self, download_kbit: u32) -> Result<()> {
        ensure!(download_kbit > 0, "CAKE download rate must be positive");
        if self.ingress_active() {
            replace_cake(&self.ifb, download_kbit, "ingress", "dual-dsthost")?;
            return Ok(());
        }
        if self.ifb_owned || self.ingress_owned {
            self.remove_ingress();
        }
        self.install_ingress(download_kbit)
    }

    fn install_ingress(&mut self, download_kbit: u32) -> Result<()> {
        ensure!(download_kbit > 0, "CAKE download rate must be positive");
        if !self.root_owned {
            self.ensure_no_foreign_root()?;
        }
        let qdiscs = json("tc", &["-j", "qdisc", "show", "dev", &self.wan])?;
        ensure!(
            qdiscs
                .iter()
                .all(|qdisc| !matches!(qdisc["kind"].as_str(), Some("ingress" | "clsact"))),
            "the shaping interface already has an explicitly configured ingress qdisc"
        );

        let res = (|| -> Result<()> {
            command("ip", &["link", "add", &self.ifb, "type", "ifb"])?;
            self.ifb_owned = true;
            command("ip", &["link", "set", "dev", &self.ifb, "up"])?;
            replace_cake(&self.ifb, download_kbit, "ingress", "dual-dsthost")?;
            command(
                "tc",
                &[
                    "qdisc",
                    "add",
                    "dev",
                    &self.wan,
                    "handle",
                    "ffff:",
                    "ingress",
                ],
            )?;
            self.ingress_owned = true;
            command(
                "tc",
                &[
                    "filter",
                    "add",
                    "dev",
                    &self.wan,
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
                    &self.ifb,
                ],
            )?;
            Ok(())
        })();

        if res.is_err() {
            self.remove_ingress();
        }
        res
    }

    pub fn replace_egress_cake(&mut self, upload_kbit: u32) -> Result<()> {
        if !self.root_owned {
            self.ensure_no_foreign_root()?;
        } else if needs_root_delete_before_replace(
            self.root_owned,
            self.root_kind.as_deref(),
            "cake",
        ) {
            self.remove_egress();
        }
        replace_cake(&self.wan, upload_kbit, "egress", "dual-srchost")?;
        self.root_owned = true;
        self.root_kind = Some("cake".to_owned());
        Ok(())
    }

    pub fn replace_egress_core7(&mut self) -> Result<()> {
        if !self.root_owned {
            self.ensure_no_foreign_root()?;
        } else if needs_root_delete_before_replace(
            self.root_owned,
            self.root_kind.as_deref(),
            CORE7_QDISC_ID,
        ) {
            self.remove_egress();
        }
        command(
            "tc",
            &[
                "qdisc",
                "replace",
                "dev",
                &self.wan,
                "root",
                "handle",
                HANDLE,
                CORE7_QDISC_ID,
            ],
        )?;
        self.root_owned = true;
        self.root_kind = Some(CORE7_QDISC_ID.to_owned());
        Ok(())
    }

    pub fn remove_ingress(&mut self) {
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
            self.ingress_owned = false;
        }
        if self.ifb_owned {
            cleanup("ip", &["link", "del", "dev", &self.ifb]);
            self.ifb_owned = false;
        }
    }

    pub fn remove_egress(&mut self) {
        if self.root_owned {
            let expected_kind = self.root_kind.as_deref();
            let owned_present = json("tc", &["-j", "qdisc", "show", "dev", &self.wan]).is_ok_and(
                |rows| {
                    rows.iter().any(|row| {
                        row["root"] == true
                            && row["handle"] == HANDLE
                            && match expected_kind {
                                Some("cake") => row["kind"] == "cake",
                                Some(CORE7_QDISC_ID) => {
                                    matches!(row["kind"].as_str(), Some(CORE7_QDISC_ID | "bpf"))
                                }
                                Some(k) => row["kind"] == k,
                                None => false,
                            }
                    })
                },
            );
            if owned_present {
                cleanup(
                    "tc",
                    &["qdisc", "del", "dev", &self.wan, "root", "handle", HANDLE],
                );
            }
            self.root_owned = false;
            self.root_kind = None;
        }
    }

    fn ensure_no_foreign_root(&self) -> Result<()> {
        let qdiscs = json("tc", &["-j", "qdisc", "show", "dev", &self.wan])?;
        ensure!(
            qdiscs
                .iter()
                .all(|qdisc| !(qdisc["root"] == true && qdisc["handle"] != "0:")),
            "the shaping interface already has an explicitly configured root qdisc"
        );
        Ok(())
    }

    fn owns_ingress_filter(&self, row: &Value) -> bool {
        row["kind"] == "matchall"
            && row["pref"] == 1
            && (row["options"].is_null()
                || row["options"]["actions"].as_array().is_some_and(|actions| {
                    actions.iter().any(|action| action["to_dev"] == self.ifb)
                }))
    }
}

impl Drop for Shaping {
    fn drop(&mut self) {
        self.remove_ingress();
        self.remove_egress();
    }
}

fn needs_root_delete_before_replace(
    root_owned: bool,
    current_kind: Option<&str>,
    target_kind: &str,
) -> bool {
    root_owned && current_kind != Some(target_kind)
}

fn cake_replace_args(interface: &str, rate: u32, direction: &str, fairness: &str) -> Vec<String> {
    let mut args = vec![
        "qdisc".to_owned(),
        "replace".to_owned(),
        "dev".to_owned(),
        interface.to_owned(),
        "root".to_owned(),
        "handle".to_owned(),
        HANDLE.to_owned(),
        "cake".to_owned(),
    ];
    if rate > 0 {
        args.push("bandwidth".to_owned());
        args.push(format!("{rate}kbit"));
    } else {
        args.push("unlimited".to_owned());
    }
    args.push("diffserv4".to_owned());
    args.push(fairness.to_owned());
    args.push(direction.to_owned());
    if direction == "egress" {
        args.push("wash".to_owned());
    }
    args.push("no-ack-filter".to_owned());
    args
}

fn replace_cake(interface: &str, rate: u32, direction: &str, fairness: &str) -> Result<()> {
    let args = cake_replace_args(interface, rate, direction, fairness);
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    command("tc", &refs)?;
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
    use super::{
        CORE7_QDISC_ID, cake_replace_args, needs_root_delete_before_replace, parse_cake_qdisc_stats,
    };
    use serde_json::json;

    #[test]
    fn cake_replace_args_washes_egress_only() {
        let egress_unlim = cake_replace_args("ens192", 0, "egress", "dual-srchost");
        assert!(egress_unlim.contains(&"diffserv4".to_owned()));
        assert!(egress_unlim.contains(&"unlimited".to_owned()));
        assert!(egress_unlim.contains(&"wash".to_owned()));

        let egress_shaped = cake_replace_args("ens192", 50000, "egress", "dual-srchost");
        assert!(egress_shaped.contains(&"diffserv4".to_owned()));
        assert!(egress_shaped.contains(&"50000kbit".to_owned()));
        assert!(egress_shaped.contains(&"wash".to_owned()));

        let ingress = cake_replace_args("flifb-2", 50000, "ingress", "dual-dsthost");
        assert!(ingress.contains(&"diffserv4".to_owned()));
        assert!(!ingress.contains(&"wash".to_owned()));
    }

    #[test]
    fn needs_root_delete_only_on_owned_kind_change() {
        assert!(!needs_root_delete_before_replace(false, None, "cake"));
        assert!(!needs_root_delete_before_replace(
            false,
            Some(CORE7_QDISC_ID),
            "cake"
        ));
        assert!(!needs_root_delete_before_replace(true, Some("cake"), "cake"));
        assert!(!needs_root_delete_before_replace(
            true,
            Some(CORE7_QDISC_ID),
            CORE7_QDISC_ID
        ));
        assert!(needs_root_delete_before_replace(
            true,
            Some(CORE7_QDISC_ID),
            "cake"
        ));
        assert!(needs_root_delete_before_replace(
            true,
            Some("cake"),
            CORE7_QDISC_ID
        ));
        assert!(needs_root_delete_before_replace(true, None, "cake"));
    }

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

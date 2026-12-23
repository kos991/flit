use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::Ipv4Addr,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

const INTERFACES: &str = "/etc/network/interfaces";
const PENDING: &str = "/var/lib/flit/state/network-change.json";
const LOCK: &str = "/var/lib/flit/state/network-change.lock";
const GATEWAY_ENV: &str = "/etc/flit/gateway.env";
const CONFIRM_SECONDS: u64 = 120;

#[derive(Deserialize, Serialize)]
struct Change {
    id: Uuid,
    interface: String,
    previous: String,
    previous_address: String,
    previous_gateway: String,
    previous_metric: u64,
    previous_flit_env: String,
    address: String,
    gateway: Ipv4Addr,
    deadline: u64,
}

pub fn execute(args: &[String]) -> Result<Value> {
    ensure!(
        cfg!(target_os = "linux"),
        "network management requires Debian Linux"
    );
    match args {
        [action] if action == "status" => status(),
        [action, interface, address, gateway] if action == "preview" => {
            let (cidr, gateway) = validate(interface, address, gateway)?;
            ensure!(
                ifupdown(),
                "network writes require an active Debian ifupdown backend"
            );
            let old = fs::read_to_string(INTERFACES)?;
            Ok(json!({ "before": old, "after": render(&old, interface, &cidr, gateway)? }))
        }
        [action, interface, address, gateway] if action == "apply" => {
            apply(interface, address, gateway)
        }
        [action, id] if action == "confirm" => finish(id.parse()?, false, false),
        [action, id] if action == "rollback" => finish(id.parse()?, true, false),
        [action] if action == "recover" => {
            let _lock = lock()?;
            match read_pending()? {
                Some(change) => finish_locked(change, true, true),
                None => Ok(json!({"state":"idle"})),
            }
        }
        _ => bail!(
            "network status | preview/apply <interface> <IPv4/CIDR> <gateway> | confirm/rollback <id>"
        ),
    }
}

pub fn run(args: &[String]) -> Result<()> {
    let result = execute(args)?;
    println!("{result}");
    Ok(())
}

fn status() -> Result<Value> {
    let pending = read_pending()?;
    Ok(json!({
        "ifupdown": ifupdown(),
        "pending": pending.as_ref().map(summarize),
    }))
}

fn summarize(change: &Change) -> Value {
    json!({
        "id": change.id, "interface": change.interface,
        "address": change.address, "gateway": change.gateway,
        "previous_address": change.previous_address, "previous_gateway": change.previous_gateway,
        "deadline": change.deadline,
    })
}

fn validate(interface: &str, cidr: &str, gateway: &str) -> Result<(String, Ipv4Addr)> {
    ensure!(
        !interface.is_empty()
            && interface.len() <= 15
            && !interface.starts_with('-')
            && interface
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte)),
        "invalid interface name"
    );
    let (address, prefix) = cidr
        .split_once('/')
        .context("expected an IPv4 address with CIDR prefix")?;
    let address = address.parse::<Ipv4Addr>()?;
    let prefix = prefix.parse::<u8>()?;
    let gateway = gateway.parse::<Ipv4Addr>()?;
    ensure!(
        (1..=31).contains(&prefix) && address != gateway,
        "invalid prefix or gateway"
    );
    ensure!(
        [address, gateway].iter().all(|value| !value.is_loopback()
            && !value.is_multicast()
            && !value.is_unspecified()
            && !value.is_broadcast()
            && !value.is_link_local()),
        "invalid unicast IPv4"
    );
    let mask = u32::MAX << (32 - prefix);
    let network = u32::from(address) & mask;
    ensure!(
        u32::from(gateway) & mask == network,
        "gateway must be in the interface subnet"
    );
    if prefix < 31 {
        let broadcast = network | !mask;
        ensure!(
            [u32::from(address), u32::from(gateway)]
                .iter()
                .all(|ip| *ip != network && *ip != broadcast),
            "network or broadcast address is not usable"
        );
    }
    Ok((format!("{address}/{prefix}"), gateway))
}

fn render(before: &str, interface: &str, cidr: &str, gateway: Ipv4Addr) -> Result<String> {
    let mut found = false;
    let mut in_target = false;
    let mut rendered = Vec::new();
    for line in before.lines() {
        let uncommented = line.split_once('#').map_or(line, |(value, _)| value);
        let words: Vec<_> = uncommented.split_whitespace().collect();
        let boundary = words.first().is_some_and(|word| {
            matches!(
                *word,
                "iface"
                    | "auto"
                    | "allow-auto"
                    | "allow-hotplug"
                    | "source"
                    | "source-directory"
                    | "mapping"
            )
        });
        if boundary {
            in_target = false;
        }
        if let ["iface", name, "inet", method] = words.as_slice()
            && *name == interface
        {
            ensure!(
                !found && matches!(*method, "static" | "dhcp"),
                "unsupported or duplicate IPv4 interface stanza"
            );
            found = true;
            in_target = true;
            let comment = line
                .split_once('#')
                .map_or_else(String::new, |(_, value)| format!(" #{value}"));
            rendered.push(format!("iface {interface} inet static{comment}"));
            rendered.push(format!("    address {cidr}"));
            rendered.push(format!("    gateway {gateway}"));
        } else if !(in_target
            && words
                .first()
                .is_some_and(|word| matches!(*word, "address" | "netmask" | "gateway")))
        {
            rendered.push(line.to_string());
        }
    }
    ensure!(
        found,
        "IPv4 interface stanza was not found in /etc/network/interfaces"
    );
    Ok(rendered.join("\n") + "\n")
}

fn apply(interface: &str, address: &str, gateway: &str) -> Result<Value> {
    let (address, gateway) = validate(interface, address, gateway)?;
    let _lock = lock()?;
    ensure!(
        ifupdown(),
        "network writes require an active Debian ifupdown backend"
    );
    ensure!(
        read_pending()?.is_none(),
        "a network change is awaiting confirmation"
    );
    let previous = fs::read_to_string(INTERFACES)?;
    let updated = render(&previous, interface, &address, gateway)?;
    let addresses = ip_json(&["-4", "-j", "address", "show", "dev", interface])?;
    let global: Vec<_> = addresses
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| entry["addr_info"].as_array())
        .flatten()
        .filter(|entry| entry["scope"] == "global")
        .collect();
    ensure!(
        global.len() == 1,
        "expected one existing global IPv4 on the interface"
    );
    let previous_address = format!(
        "{}/{}",
        global[0]["local"].as_str().context("missing address")?,
        global[0]["prefixlen"].as_u64().context("missing prefix")?
    );
    let routes = ip_json(&["-4", "-j", "route", "show", "default", "dev", interface])?;
    let routes = routes.as_array().context("invalid default route")?;
    ensure!(
        routes.len() == 1,
        "expected one existing default route on the interface"
    );
    let previous_gateway = routes[0]["gateway"]
        .as_str()
        .context("missing previous gateway")?
        .to_string();
    let previous_metric = routes[0]["metric"].as_u64().unwrap_or(0);
    let previous_flit_env = fs::read_to_string(GATEWAY_ENV)?;
    ensure!(
        previous_flit_env
            .lines()
            .any(|line| line == format!("FLIT_LAN_INTERFACE={interface}")),
        "the selected interface is not the Flit LAN interface"
    );
    ensure!(
        previous_address != address || previous_gateway != gateway.to_string(),
        "network settings are unchanged"
    );
    let id = Uuid::new_v4();
    let change = Change {
        id,
        interface: interface.into(),
        previous,
        previous_address,
        previous_gateway,
        previous_metric,
        previous_flit_env,
        address,
        gateway,
        deadline: now()? + CONFIRM_SECONDS,
    };
    persist(Path::new(PENDING), &serde_json::to_vec(&change)?)?;
    let result = (|| {
        checked(Command::new("systemd-run").args([
            "--quiet",
            &format!("--unit=flit-net-rollback-{id}"),
            "--on-active=120s",
            "--timer-property=AccuracySec=1s",
            "/usr/bin/flit",
            "network",
            "rollback",
            &id.to_string(),
        ]))?;
        persist(Path::new(INTERFACES), updated.as_bytes())?;
        ip(&[
            "-4",
            "addr",
            "replace",
            &change.address,
            "dev",
            &change.interface,
        ])?;
        route(&change.gateway.to_string(), &change)?;
        Ok::<_, anyhow::Error>(())
    })();
    if let Err(err) = result {
        if let Err(rollback) = finish_locked(change, true, false) {
            return Err(err.context(format!("automatic rollback also failed: {rollback:#}")));
        }
        return Err(err);
    }
    Ok(summarize(&change))
}

fn finish(id: Uuid, rollback: bool, startup: bool) -> Result<Value> {
    let _lock = lock()?;
    let Some(change) = read_pending()? else {
        return Ok(json!({"state":"idle"}));
    };
    if change.id != id {
        return Err(anyhow::anyhow!("network change ID no longer matches"));
    }
    finish_locked(change, rollback, startup)
}

fn gateway_env_path() -> &'static Path {
    let runtime = Path::new("/run/flit/runtime/gateway.env");
    if runtime.exists() {
        runtime
    } else {
        Path::new(GATEWAY_ENV)
    }
}

fn finish_locked(change: Change, rollback: bool, startup: bool) -> Result<Value> {
    if rollback {
        persist(Path::new(INTERFACES), change.previous.as_bytes())?;
        persist(gateway_env_path(), change.previous_flit_env.as_bytes())?;
        if !startup {
            ip(&[
                "-4",
                "addr",
                "replace",
                &change.previous_address,
                "dev",
                &change.interface,
            ])?;
            route(&change.previous_gateway, &change)?;
            remove_other(&change.previous_address, &change.address, &change.interface)?;
            ip(&[
                "-4",
                "addr",
                "replace",
                &change.previous_address,
                "dev",
                &change.interface,
            ])?;
            route(&change.previous_gateway, &change)?;
        }
    } else {
        ensure!(now()? < change.deadline, "network confirmation expired");
        remove_other(&change.address, &change.previous_address, &change.interface)?;
        ip(&[
            "-4",
            "addr",
            "replace",
            &change.address,
            "dev",
            &change.interface,
        ])?;
        route(&change.gateway.to_string(), &change)?;
        let new_ip = change
            .address
            .split_once('/')
            .context("invalid pending address")?
            .0;
        let environment = format!(
            "FLIT_LAN_INTERFACE={}\nFLIT_GATEWAY_IPV4={new_ip}\n",
            change.interface
        );
        persist(gateway_env_path(), environment.as_bytes())?;
        if flit_config::supervisor::is_available() {
            let sock = flit_config::supervisor::socket_path();
            let _ = flit_config::supervisor::call(&sock, "vault.seal", json!({}));
            flit_config::supervisor::call(
                &sock,
                "service.restart",
                json!({"component": "flit-core"}),
            )?;
        } else {
            checked(Command::new("systemd-run").args([
                "--quiet",
                "--unit=flit-net-apply",
                "--on-active=2s",
                "--timer-property=AccuracySec=100ms",
                "/usr/bin/systemctl",
                "try-restart",
                "flit-core.service",
            ]))?;
        }
    }
    fs::remove_file(PENDING)?;
    Ok(json!({"state": if rollback { "rolled_back" } else { "confirmed" }}))
}

fn remove_other(keep: &str, remove: &str, interface: &str) -> Result<()> {
    if keep.split_once('/').map(|value| value.0) != remove.split_once('/').map(|value| value.0) {
        let current = ip_json(&["-4", "-j", "address", "show", "dev", interface])?;
        let present = current
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|entry| entry["addr_info"].as_array())
            .flatten()
            .any(|entry| {
                format!(
                    "{}/{}",
                    entry["local"].as_str().unwrap_or_default(),
                    entry["prefixlen"]
                ) == remove
            });
        if present {
            ip(&["-4", "addr", "del", remove, "dev", interface])?;
        }
    }
    Ok(())
}

fn route(gateway: &str, change: &Change) -> Result<()> {
    ip(&[
        "-4",
        "route",
        "replace",
        "default",
        "via",
        gateway,
        "dev",
        &change.interface,
        "metric",
        &change.previous_metric.to_string(),
    ])
}

fn ifupdown() -> bool {
    let active = |unit| {
        Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|status| status.success())
    };
    fs::symlink_metadata(INTERFACES).is_ok_and(|metadata| metadata.is_file())
        && active("networking.service")
        && !active("systemd-networkd.service")
        && !active("NetworkManager.service")
}

fn ip(args: &[&str]) -> Result<()> {
    checked(Command::new("ip").args(args)).map(|_| ())
}

fn ip_json(args: &[&str]) -> Result<Value> {
    let output = checked(Command::new("ip").args(args))?;
    Ok(serde_json::from_slice(&output)?)
}

fn checked(command: &mut Command) -> Result<Vec<u8>> {
    let output = command
        .output()
        .with_context(|| format!("run {command:?}"))?;
    ensure!(
        output.status.success(),
        "{}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn lock() -> Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(LOCK)?;
    file.lock()?;
    Ok(file)
}

fn read_pending() -> Result<Option<Change>> {
    match fs::read(PENDING) {
        Ok(contents) => Ok(Some(serde_json::from_slice(&contents)?)),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn persist(path: &Path, content: &[u8]) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(content)?;
    if let Ok(metadata) = path.symlink_metadata() {
        ensure!(
            metadata.is_file(),
            "refusing to replace a non-regular configuration file"
        );
        staged.as_file().set_permissions(metadata.permissions())?;
    }
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_only_the_selected_ipv4_stanza() {
        let before = "auto ens32\niface ens32 inet dhcp # managed\n    dns-nameservers 192.0.2.1\niface ens32 inet6 auto\niface ens33 inet dhcp\n";
        let (address, gateway) = validate("ens32", "192.0.2.20/24", "192.0.2.1").unwrap();
        let new = render(before, "ens32", &address, gateway).unwrap();
        assert!(new.contains(
            "iface ens32 inet static # managed\n    address 192.0.2.20/24\n    gateway 192.0.2.1\n"
        ));
        assert!(new.ends_with(
            "    dns-nameservers 192.0.2.1\niface ens32 inet6 auto\niface ens33 inet dhcp\n"
        ));
        assert!(validate("ens32", "192.0.2.20/24", "192.0.3.1").is_err());
        assert!(render(before, "ens34", &address, gateway).is_err());
    }
}

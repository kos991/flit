use std::process::Stdio;

use anyhow::{Context, Result, anyhow, bail};
use tokio::process::Command;

#[derive(Debug, Default, Clone)]
pub struct RouteTuneState {
    pub original: Option<String>,
    pub applied: Option<String>,
}

pub fn can_tune_default_route(route_line: &str) -> bool {
    let trimmed = route_line.trim();
    if trimmed.is_empty() || trimmed.contains('\n') {
        return false;
    }
    !["nexthop", "quickack", "fastopen_no_cookie", "expires"]
        .iter()
        .any(|bad| trimmed.contains(bad))
}

async fn show_default_route() -> Result<String> {
    let out = Command::new("ip")
        .args(["-4", "route", "show", "default"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("spawn ip route show")?;
    if !out.status.success() {
        bail!(
            "ip route show failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub async fn apply(state: &mut RouteTuneState) -> Result<()> {
    let current = show_default_route().await?;
    let line = current.trim();
    if !can_tune_default_route(line) {
        bail!("default route not tunable: {line:?}");
    }
    if state.original.is_none() {
        state.original = Some(line.to_owned());
    }
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let mut cmd = Command::new("ip");
    cmd.args(["-4", "route", "change"]);
    cmd.args(&tokens);
    cmd.args(["quickack", "1", "fastopen_no_cookie", "1"]);
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let out = cmd.output().await.context("spawn ip route change")?;
    if !out.status.success() {
        bail!(
            "ip route change failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let after = show_default_route().await?;
    state.applied = Some(after.trim().to_owned());
    Ok(())
}

pub async fn restore(state: &RouteTuneState) -> Result<()> {
    let Some(applied) = state.applied.as_deref() else {
        return Ok(());
    };
    let current = show_default_route().await?;
    if current.trim() != applied {
        return Ok(());
    }
    let Some(original) = state.original.as_deref() else {
        return Ok(());
    };
    let tokens: Vec<&str> = original.split_whitespace().collect();
    if tokens.is_empty() {
        return Err(anyhow!("empty original route"));
    }
    let mut cmd = Command::new("ip");
    cmd.args(["-4", "route", "replace"]);
    cmd.args(&tokens);
    cmd.stdout(Stdio::null()).stderr(Stdio::piped());
    let out = cmd.output().await.context("spawn ip route replace")?;
    if !out.status.success() {
        bail!(
            "ip route replace failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn can_tune_default_route_filters_ambiguous_lines() {
        assert!(can_tune_default_route("default via 192.168.1.1 dev eth0"));
        assert!(!can_tune_default_route(""));
        assert!(!can_tune_default_route("   "));
        assert!(!can_tune_default_route(
            "default via 192.168.1.1 dev eth0 quickack 1"
        ));
        assert!(!can_tune_default_route(
            "default via 192.168.1.1 dev eth0 fastopen_no_cookie 1"
        ));
        assert!(!can_tune_default_route(
            "default via 192.168.1.1 dev eth0 expires 100"
        ));
        assert!(!can_tune_default_route(
            "default nexthop via 192.168.1.1 dev eth0"
        ));
        assert!(!can_tune_default_route(
            "default via 192.168.1.1 dev eth0\ndefault via 10.0.0.1 dev eth1"
        ));
    }
}

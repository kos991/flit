use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::sync::watch;

const ADGUARD_SUBS_STATE_PATH: &str = "/var/lib/flit-panel/adblock-subs.json";
const GUARDIAN_TOKEN_PATH: &str = "/var/lib/flit/state/guardian.token";

fn local_now_secs(now_secs: u64) -> u64 {
    let t = now_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&t, &mut tm).is_null() };
    if ok {
        (now_secs as i64 + tm.tm_gmtoff).max(0) as u64
    } else {
        now_secs
    }
}

fn panel_refresh_endpoint() -> (&'static str, bool) {
    if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from)
        && (dir.join("panel.crt").is_file() || dir.join("panel.key").is_file())
    {
        return ("https://127.0.0.1:443/sys/dns-engine/adblock-subscriptions/refresh", true);
    }
    ("http://127.0.0.1:80/sys/dns-engine/adblock-subscriptions/refresh", false)
}

/// Computes duration until the next 04:05 local-day slot plus deterministic jitter (0..120s).
pub fn duration_until_next_slot(now_secs: u64, jitter_secs: u64) -> Duration {
    const DAY: u64 = 86_400;
    const TARGET: u64 = 4 * 3600 + 5 * 60;
    let tod = now_secs % DAY;
    let wait = if tod < TARGET {
        TARGET - tod
    } else {
        DAY - tod + TARGET
    };
    Duration::from_secs(wait + (jitter_secs % 121))
}

pub async fn trigger_adblock_refresh() {
    let subs = Path::new(ADGUARD_SUBS_STATE_PATH);
    let token_path = Path::new(GUARDIAN_TOKEN_PATH);
    let has_subs = std::fs::metadata(subs).is_ok_and(|m| m.len() > 2);
    if !has_subs {
        return;
    }
    let Ok(tok) = std::fs::read_to_string(token_path) else {
        eprintln!("flitd: adblock refresh skipped: unable to read {GUARDIAN_TOKEN_PATH}");
        return;
    };
    let tok = tok.trim();
    if tok.is_empty() {
        return;
    }
    let (url, use_tls) = panel_refresh_endpoint();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(180));
    if use_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }
    match builder.build() {
        Ok(client) => match client.post(url).bearer_auth(tok).send().await {
            Ok(resp) if resp.status().is_success() => {
                eprintln!("flitd: scheduled adblock refresh succeeded");
            }
            Ok(resp) => {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                eprintln!("flitd: scheduled adblock refresh HTTP {status}: {body}");
            }
            Err(err) => {
                eprintln!("flitd: scheduled adblock refresh request failed: {err}");
            }
        },
        Err(err) => {
            eprintln!("flitd: scheduled adblock refresh client build failed: {err}");
        }
    }
}

pub async fn run_adblock_loop(mut shutdown: watch::Receiver<bool>) {
    loop {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let local_secs = local_now_secs(now_secs);
        let jitter = now_secs.wrapping_mul(2654435761) % 120;
        let wait = duration_until_next_slot(local_secs, jitter);
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(wait) => {
                trigger_adblock_refresh().await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_next_0405_slot_with_bounded_jitter() {
        // 04:00:00 -> 5 min (300s) + jitter 10s = 310s
        assert_eq!(
            duration_until_next_slot(4 * 3600, 10),
            Duration::from_secs(310)
        );
        // 04:10:00 -> next day 04:05:00 = 86100s + jitter 0s
        assert_eq!(
            duration_until_next_slot(4 * 3600 + 600, 0),
            Duration::from_secs(86_100)
        );
    }
}

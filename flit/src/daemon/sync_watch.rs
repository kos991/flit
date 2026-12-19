use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};

pub fn snapshot_hashes(runtime_dir: &Path, rel_paths: &[&str]) -> BTreeMap<String, Option<[u8; 32]>> {
    let mut map = BTreeMap::new();
    for rel in rel_paths {
        let full = runtime_dir.join(rel);
        let hash = std::fs::read(&full).ok().map(|bytes| {
            let out = Sha256::digest(&bytes);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            arr
        });
        map.insert((*rel).to_owned(), hash);
    }
    map
}

pub async fn run_watch_loop(
    runtime_dir: PathBuf,
    rel_paths: Vec<String>,
    debounce: Duration,
    seal_tx: mpsc::Sender<()>,
    mut shutdown: watch::Receiver<bool>,
) {
    let refs: Vec<&str> = rel_paths.iter().map(String::as_str).collect();
    let mut last = snapshot_hashes(&runtime_dir, &refs);
    let mut pending_since: Option<Instant> = None;

    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let cur = snapshot_hashes(&runtime_dir, &refs);
                if cur != last {
                    last = cur;
                    pending_since = Some(Instant::now());
                }
                if let Some(since) = pending_since && since.elapsed() >= debounce {
                    pending_since = None;
                    if seal_tx.send(()).await.is_err() {
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn debounces_burst_edits_into_single_seal_signal() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = dir.path().to_path_buf();
        let file = runtime.join("state.json");
        std::fs::write(&file, b"v0").unwrap();

        let (seal_tx, mut seal_rx) = mpsc::channel::<()>(8);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let handle = tokio::spawn(run_watch_loop(
            runtime,
            vec!["state.json".to_owned()],
            Duration::from_millis(500),
            seal_tx,
            shutdown_rx,
        ));

        for i in 1..=5 {
            std::fs::write(&file, format!("v{i}")).unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let first = tokio::time::timeout(Duration::from_secs(3), seal_rx.recv())
            .await
            .expect("timeout waiting for seal");
        assert!(first.is_some());

        let extra = tokio::time::timeout(Duration::from_millis(700), seal_rx.recv()).await;
        assert!(extra.is_err(), "expected single seal for burst, got extra");

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }
}

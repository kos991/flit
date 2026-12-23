use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::store::ControlStore;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingNetworkConfirm {
    pub id: String,
    pub nonce: String,
    pub token: String,
    pub deadline_epoch: u64,
}

#[derive(Clone)]
pub struct NetworkConfirmStore {
    store: Arc<ControlStore>,
}

impl NetworkConfirmStore {
    pub fn new(store: Arc<ControlStore>) -> Self {
        Self { store }
    }

    pub fn save(&self, record: &PendingNetworkConfirm) -> Result<()> {
        ensure!(!record.id.trim().is_empty(), "pending network id required");
        ensure!(
            !record.nonce.trim().is_empty(),
            "pending network nonce required"
        );
        ensure!(
            !record.token.trim().is_empty(),
            "pending network token required"
        );
        ensure!(
            record.deadline_epoch > 0,
            "pending network deadline_epoch required"
        );
        let val = serde_json::to_value(record)?;
        self.store.save_pending_network(&val)
    }

    pub fn load(&self) -> Result<Option<PendingNetworkConfirm>> {
        let Some(raw) = self.store.load_pending_network()? else {
            return Ok(None);
        };
        Ok(serde_json::from_value::<PendingNetworkConfirm>(raw).ok())
    }

    pub fn clear_if_id(&self, id: &str) -> Result<bool> {
        let id = id.to_owned();
        self.store.update_pending_network_atomic(|cur| {
            let Some(val) = cur else {
                return Ok((None, false));
            };
            let matches = val
                .get("id")
                .and_then(Value::as_str)
                .is_some_and(|stored| ct_eq(stored, &id));
            if matches {
                Ok((Some(None), true))
            } else {
                Ok((None, false))
            }
        })
    }

    pub fn take_confirm_if_matches(&self, id: &str, nonce: &str, token: &str) -> bool {
        let now = now_epoch();
        self.take_confirm_if_matches_at(id, nonce, token, now)
            .unwrap_or(false)
    }

    fn take_confirm_if_matches_at(
        &self,
        id: &str,
        nonce: &str,
        token: &str,
        now_secs: u64,
    ) -> Result<bool> {
        self.store.update_pending_network_atomic(|cur| {
            let Some(val) = cur else {
                return Ok((None, false));
            };
            let Ok(rec) = serde_json::from_value::<PendingNetworkConfirm>(val) else {
                return Ok((Some(None), false));
            };
            if now_secs > rec.deadline_epoch {
                return Ok((Some(None), false));
            }
            if ct_eq(&rec.id, id) && ct_eq(&rec.nonce, nonce) && ct_eq(&rec.token, token) {
                Ok((Some(None), true))
            } else {
                Ok((None, false))
            }
        })
    }

    pub fn take_confirm_by_nonce(
        &self,
        nonce: &str,
        now_secs: u64,
    ) -> Result<Option<PendingNetworkConfirm>> {
        self.store.update_pending_network_atomic(|cur| {
            let Some(val) = cur else {
                return Ok((None, None));
            };
            let Ok(rec) = serde_json::from_value::<PendingNetworkConfirm>(val) else {
                return Ok((Some(None), None));
            };
            if now_secs > rec.deadline_epoch {
                return Ok((Some(None), None));
            }
            if ct_eq(&rec.nonce, nonce) {
                Ok((Some(None), Some(rec)))
            } else {
                Ok((None, None))
            }
        })
    }
}

pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.is_empty() || ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pending_network_confirm_persists_and_consumes_nonce_atomically() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("control.db");
        let rec = PendingNetworkConfirm {
            id: "net-job-1".to_owned(),
            nonce: "secret-nonce-abc".to_owned(),
            token: "tok-xyz".to_owned(),
            deadline_epoch: now_epoch() + 120,
        };

        {
            let store = Arc::new(ControlStore::open(&db_path).unwrap());
            let confirm_store = NetworkConfirmStore::new(store);
            confirm_store.save(&rec).unwrap();
        }

        let reopened = Arc::new(ControlStore::open(&db_path).unwrap());
        let confirm_store = NetworkConfirmStore::new(reopened);

        // Wrong nonce leaves record intact.
        assert!(!confirm_store.take_confirm_if_matches("net-job-1", "wrong-nonce", "tok-xyz"));
        assert_eq!(confirm_store.load().unwrap(), Some(rec));

        // Matching nonce consumes atomically once, then returns false.
        assert!(confirm_store.take_confirm_if_matches("net-job-1", "secret-nonce-abc", "tok-xyz"));
        assert!(!confirm_store.take_confirm_if_matches("net-job-1", "secret-nonce-abc", "tok-xyz"));
        assert_eq!(confirm_store.load().unwrap(), None);
    }

    #[test]
    fn pending_network_confirm_expires_and_supports_nonce_take_and_clear_if_id() {
        let dir = tempdir().unwrap();
        let store = Arc::new(ControlStore::open(&dir.path().join("control.db")).unwrap());
        let confirm_store = NetworkConfirmStore::new(store);
        let now = now_epoch();

        let rec = PendingNetworkConfirm {
            id: "job-2".to_owned(),
            nonce: "nonce-2".to_owned(),
            token: "tok-2".to_owned(),
            deadline_epoch: now + 60,
        };
        confirm_store.save(&rec).unwrap();
        assert!(!confirm_store.clear_if_id("job-1").unwrap());
        assert!(confirm_store.take_confirm_by_nonce("wrong", now).unwrap().is_none());
        assert_eq!(
            confirm_store.take_confirm_by_nonce("nonce-2", now).unwrap(),
            Some(rec.clone())
        );
        assert!(confirm_store.take_confirm_by_nonce("nonce-2", now).unwrap().is_none());

        confirm_store.save(&rec).unwrap();
        assert!(confirm_store.clear_if_id("job-2").unwrap());
        assert_eq!(confirm_store.load().unwrap(), None);

        let expired = PendingNetworkConfirm {
            id: "job-3".to_owned(),
            nonce: "nonce-3".to_owned(),
            token: "tok-3".to_owned(),
            deadline_epoch: now.saturating_sub(1),
        };
        confirm_store.save(&expired).unwrap();
        assert!(!confirm_store.take_confirm_if_matches("job-3", "nonce-3", "tok-3"));
        assert_eq!(confirm_store.load().unwrap(), None);
    }

    #[test]
    fn rpc_host_network_executes_in_process() {
        let rpc_src = include_str!("../rpc.rs");
        assert!(
            !rpc_src.contains("Command::new(exe)"),
            "rpc.rs must not self-fork with Command::new(exe) for host.network/host.admin_op"
        );
    }
}

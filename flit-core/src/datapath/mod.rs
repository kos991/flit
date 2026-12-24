//! Codex-owned datapath modules (UDP reply socket pool, batch I/O, per-device fastpath, QoS classification).

pub mod protection;
pub mod qos_classifier;
#[allow(unused_imports)]
pub use qos_classifier::{QosSnapshot, qos_snapshot};
pub mod udp_batch;
pub mod udp_reply_pool;
pub mod uring_relay;
pub mod uring_state;

use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc::{Sender, error::TrySendError};

static QUEUE_FULL: AtomicU64 = AtomicU64::new(0);
static RESETS: AtomicU64 = AtomicU64::new(0);
static CREATES: AtomicU64 = AtomicU64::new(0);
static HITS: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, serde::Serialize)]
pub struct UdpSnapshot {
    pub udp_queue_full_drops: u64,
    pub udp_session_resets: u64,
    pub udp_reply_socket_creates: u64,
    pub udp_reply_pool_hits: u64,
}

pub fn udp_snapshot() -> UdpSnapshot {
    UdpSnapshot {
        udp_queue_full_drops: QUEUE_FULL.load(Ordering::Relaxed),
        udp_session_resets: RESETS.load(Ordering::Relaxed),
        udp_reply_socket_creates: CREATES.load(Ordering::Relaxed),
        udp_reply_pool_hits: HITS.load(Ordering::Relaxed),
    }
}

// Only a closed receiver returns ownership to the session creation path.
pub fn enqueue(tx: &Sender<Vec<u8>>, packet: Vec<u8>) -> Option<Vec<u8>> {
    match tx.try_send(packet) {
        Ok(()) => None,
        Err(TrySendError::Full(_)) => {
            QUEUE_FULL.fetch_add(1, Ordering::Relaxed);
            None
        }
        Err(TrySendError::Closed(packet)) => {
            RESETS.fetch_add(1, Ordering::Relaxed);
            Some(packet)
        }
    }
}

#[test]
fn full_never_redials_closed_returns_packet() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let before = udp_snapshot();
    assert_eq!(enqueue(&tx, vec![1]), None);
    for _ in 0..256 {
        assert_eq!(enqueue(&tx, vec![2]), None);
    }
    assert_eq!(udp_snapshot().udp_session_resets, before.udp_session_resets);
    assert_eq!(
        udp_snapshot().udp_queue_full_drops,
        before.udp_queue_full_drops + 256
    );
    assert_eq!(rx.try_recv().unwrap(), vec![1]);
    drop(rx);
    assert_eq!(enqueue(&tx, vec![3]), Some(vec![3]));
    assert_eq!(
        udp_snapshot().udp_session_resets,
        before.udp_session_resets + 1
    );
}

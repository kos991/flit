use std::sync::Arc;

use super::{AnyTlsRuntime, CapturedDialAdmission, NodeRuntime, ProtocolRuntime, WarmRetention};
use crate::proxy::transport::xhttp::XhttpRuntime;

trait PooledLifecycle {
    fn sync_warm_retention(&self, retention: u8, was_unretained: bool);
    fn retire(&self);
    fn shutdown(&self);
    fn reap_unretained_idle(&self) -> usize;
    fn live_session_count(&self) -> usize;
    fn is_warm_or_stateless_for(&self, requirement: crate::proxy::WarmRequirement) -> bool;
    fn bind_dial_admission(&self, admission: &CapturedDialAdmission);
    fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        None
    }
    fn warm_pool_rotations(&self) -> u64 {
        0
    }
    fn hint_replenish(&self) {}
}

impl PooledLifecycle for AnyTlsRuntime {
    fn sync_warm_retention(&self, retention: u8, was_unretained: bool) {
        if retention == 0 || was_unretained {
            self.pool.set_warm_retained(retention != 0);
        }
    }
    fn retire(&self) {
        self.pool.retire();
        self.tls.close();
    }
    fn shutdown(&self) {
        self.pool.shutdown();
    }
    fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        self.pool.set_dial_admission(admission.clone());
    }
    fn reap_unretained_idle(&self) -> usize {
        self.pool.reap_unretained_idle()
    }
    fn live_session_count(&self) -> usize {
        self.pool.live_session_count()
    }
    fn is_warm_or_stateless_for(&self, _: crate::proxy::WarmRequirement) -> bool {
        self.pool.has_usable_session()
    }
    fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        Some(self.pool.pool_stats())
    }
}

#[cfg(any(feature = "rprx", test))]
impl PooledLifecycle for super::VlessRuntime {
    fn sync_warm_retention(&self, retention: u8, _: bool) {
        self.sync_warm_retention(retention);
    }
    fn retire(&self) {
        self.retire();
    }
    fn shutdown(&self) {
        self.shutdown();
    }
    fn reap_unretained_idle(&self) -> usize {
        self.reap_unretained_idle()
    }
    fn live_session_count(&self) -> usize {
        self.live_session_count()
    }
    fn is_warm_or_stateless_for(&self, requirement: crate::proxy::WarmRequirement) -> bool {
        self.is_warm_or_stateless_for(requirement)
    }
    fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        self.bind_dial_admission(admission);
    }
    fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        self.warm_pool_stats()
    }
    fn warm_pool_rotations(&self) -> u64 {
        self.warm_pool_rotations()
    }
    fn hint_replenish(&self) {
        self.hint_replenish();
    }
}

#[cfg(any(feature = "rprx", test))]
impl PooledLifecycle for super::VmessRuntime {
    fn sync_warm_retention(&self, retention: u8, _: bool) {
        self.sync_warm_retention(retention);
    }
    fn retire(&self) {
        self.retire();
    }
    fn shutdown(&self) {
        self.shutdown();
    }
    fn reap_unretained_idle(&self) -> usize {
        self.reap_unretained_idle()
    }
    fn live_session_count(&self) -> usize {
        self.live_session_count()
    }
    fn is_warm_or_stateless_for(&self, requirement: crate::proxy::WarmRequirement) -> bool {
        self.is_warm_or_stateless_for(requirement)
    }
    fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        self.bind_dial_admission(admission);
    }
    fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        self.warm_pool_stats()
    }
    fn warm_pool_rotations(&self) -> u64 {
        self.warm_pool_rotations()
    }
    fn hint_replenish(&self) {
        self.hint_replenish();
    }
}

impl PooledLifecycle for super::tls_warm::TlsWarmPool {
    fn sync_warm_retention(&self, retention: u8, _: bool) {
        self.set_warm_retained(retention & WarmRetention::Selector.bit() != 0);
    }
    fn retire(&self) {
        self.retire();
    }
    fn shutdown(&self) {
        self.shutdown();
    }
    fn reap_unretained_idle(&self) -> usize {
        self.reap_unretained_idle()
    }
    fn live_session_count(&self) -> usize {
        self.live_session_count()
    }
    fn is_warm_or_stateless_for(&self, _: crate::proxy::WarmRequirement) -> bool {
        true
    }
    fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        self.set_dial_admission(admission.clone());
    }
    fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        Some(self.pool_stats())
    }
    fn warm_pool_rotations(&self) -> u64 {
        self.rotation_count()
    }
    fn hint_replenish(&self) {
        self.hint_replenish();
    }
}

impl PooledLifecycle for XhttpRuntime {
    fn sync_warm_retention(&self, retention: u8, _: bool) {
        self.set_warm_retained(retention != 0);
    }
    fn retire(&self) {
        self.retire();
    }
    fn shutdown(&self) {
        self.shutdown();
    }
    fn reap_unretained_idle(&self) -> usize {
        self.pools().map(|pool| pool.reap_unretained_idle()).sum()
    }
    fn live_session_count(&self) -> usize {
        self.pools().map(|pool| pool.live_session_count()).sum()
    }
    fn is_warm_or_stateless_for(&self, _: crate::proxy::WarmRequirement) -> bool {
        self.pools().all(|pool| pool.has_usable_session())
    }
    fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        self.set_dial_admission(admission.clone());
    }
}

impl NodeRuntime {
    fn protocol_pool(&self) -> Option<&dyn PooledLifecycle> {
        match &self.runtime {
            ProtocolRuntime::AnyTls(runtime) => Some(runtime),
            #[cfg(any(feature = "rprx", test))]
            ProtocolRuntime::Vless(runtime) => Some(runtime),
            #[cfg(any(feature = "rprx", test))]
            ProtocolRuntime::Vmess(runtime) => Some(runtime),
            ProtocolRuntime::None | ProtocolRuntime::Quic(_) | ProtocolRuntime::Chain(_) => None,
        }
    }

    fn transport_pool(&self) -> Option<&dyn PooledLifecycle> {
        self.xhttp
            .as_deref()
            .map(|runtime| runtime as &dyn PooledLifecycle)
    }

    fn tls_warm_pool(&self) -> Option<&dyn PooledLifecycle> {
        self.tls_warm
            .as_deref()
            .map(|pool| pool as &dyn PooledLifecycle)
    }

    fn pooled_lifecycles(&self) -> impl DoubleEndedIterator<Item = &dyn PooledLifecycle> {
        self.transport_pool()
            .into_iter()
            .chain(self.protocol_pool())
            .chain(self.tls_warm_pool())
    }

    fn sync_pooled_retention(&self, retention: u8, was_unretained: bool) {
        for pool in self.pooled_lifecycles() {
            pool.sync_warm_retention(retention, was_unretained);
        }
    }

    pub(super) fn bind_dial_admission(&self, admission: &CapturedDialAdmission) {
        for pool in self.pooled_lifecycles() {
            pool.bind_dial_admission(admission);
        }
    }

    pub(super) fn shutdown_pools(&self) {
        for pool in self.pooled_lifecycles() {
            pool.shutdown();
        }
    }

    pub(super) fn retire_pools(&self) {
        for pool in self.pooled_lifecycles() {
            pool.retire();
        }
    }

    pub(super) fn pooled_session_count(&self) -> usize {
        self.pooled_lifecycles()
            .rev()
            .map(PooledLifecycle::live_session_count)
            .sum()
    }
    pub(super) fn pools_are_warm_for(&self, requirement: crate::proxy::WarmRequirement) -> bool {
        self.pooled_lifecycles()
            .all(|pool| pool.is_warm_or_stateless_for(requirement))
    }

    /// Snapshot `(floor, live, idle, busy)` from the node's session pool, if any.
    pub fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        self.protocol_pool()
            .and_then(PooledLifecycle::warm_pool_stats)
            .or_else(|| self.tls_warm_pool().and_then(PooledLifecycle::warm_pool_stats))
    }

    /// Cumulative stale idle carrier rotations on this node's session pool.
    pub fn warm_pool_rotations(&self) -> u64 {
        self.protocol_pool()
            .map_or(0, PooledLifecycle::warm_pool_rotations)
            .saturating_add(
                self.tls_warm_pool()
                    .map_or(0, PooledLifecycle::warm_pool_rotations),
            )
    }

    /// Nudge single-stream carrier prewarming when overseas activity is predicted.
    pub fn hint_replenish(&self) {
        if let Some(pool) = self.protocol_pool() {
            pool.hint_replenish();
        }
        if let Some(pool) = self.tls_warm_pool() {
            pool.hint_replenish();
        }
    }
    pub(crate) async fn retain_warm(self: &Arc<Self>, reason: WarmRetention) -> WarmAttempt {
        let mut retention = Arc::clone(&self.warm_retention).lock_owned().await;
        let bit = reason.bit();
        let inserted = *retention & bit == 0;
        let was_unretained = *retention == 0;
        *retention |= bit;
        if inserted {
            self.sync_pooled_retention(*retention, was_unretained);
        }
        WarmAttempt {
            runtime: Arc::clone(self),
            retention: Some(retention),
            reason,
            inserted,
        }
    }

    async fn release_warm_state(&self) {
        self.sync_pooled_retention(0, false);
        if let ProtocolRuntime::Quic(runtime) = &self.runtime {
            runtime.release_warm().await;
        }
    }

    async fn release_warm_locked(
        self: &Arc<Self>,
        mut retention: tokio::sync::OwnedMutexGuard<u8>,
        reason: WarmRetention,
    ) {
        let bit = reason.bit();
        if *retention & bit == 0 {
            return;
        }
        *retention &= !bit;
        self.sync_pooled_retention(*retention, false);
        if *retention != 0 {
            return;
        }
        if matches!(&self.runtime, ProtocolRuntime::Quic(_)) {
            drop(retention);
            let runtime = Arc::clone(self);
            // Spawn before awaiting so cancellation of the releasing caller
            // cannot strand a client after the ownership bit reached zero.
            let (finished, done) = tokio::sync::oneshot::channel();
            let _ = self.task_scope().spawn(async move {
                runtime.release_if_unretained().await;
                let _ = finished.send(());
            });
            let _ = done.await;
        }
    }

    /// Finish cancellation-driven QUIC cleanup after the owned guard drops.
    /// A successor may have retained the runtime meanwhile, so zero is
    /// revalidated under the same lock before releasing the client slot.
    async fn release_if_unretained(self: Arc<Self>) {
        let retention = Arc::clone(&self.warm_retention).lock_owned().await;
        if *retention == 0 {
            self.release_warm_state().await;
        }
    }

    /// Release one policy's warm ownership. A later selection may warm this
    /// runtime again; active logical flows are never cut.
    pub async fn release_warm(self: &Arc<Self>, reason: WarmRetention) {
        let retention = Arc::clone(&self.warm_retention).lock_owned().await;
        self.release_warm_locked(retention, reason).await;
    }

    fn owned_runtimes(&self) -> impl Iterator<Item = &Self> {
        // A generation registry closes its physical entries separately, including
        // when it transfers ownership of an entry across a reload.
        let hops = if self.ephemeral {
            self.chain_hops()
        } else {
            &[]
        };
        std::iter::once(self).chain(hops.iter().map(Arc::as_ref))
    }

    pub(super) fn request_close(&self) {
        #[cfg(feature = "owned-tasks")]
        if let Some(owner) = &self.task_owner {
            owner.abort();
        }
        for runtime in self.owned_runtimes() {
            runtime.shutdown_pools();
        }
    }

    /// Close every session-layer resource this runtime owns: AnyTLS or VLESS
    /// mux pool sessions (connections + drivers), or one cached QUIC client
    /// (connection + endpoint driver). Terminal for the runtime; idempotent.
    pub async fn close(&self) {
        self.request_close();
        for runtime in self.owned_runtimes() {
            match &runtime.runtime {
                ProtocolRuntime::AnyTls(runtime) => runtime.tls.close(),
                ProtocolRuntime::Quic(runtime) => runtime.force_close().await,
                _ => {}
            }
        }
        #[cfg(feature = "owned-tasks")]
        if let Some(owner) = &self.task_owner {
            owner.close().await;
        }
    }
}
/// Warm establishment transaction. Cancellation rolls back only a bit this
/// attempt inserted; QUIC cleanup rechecks the bitmap after reacquiring the
/// lock so it cannot dismantle a successor attempt's client.
pub(crate) struct WarmAttempt {
    runtime: Arc<NodeRuntime>,
    retention: Option<tokio::sync::OwnedMutexGuard<u8>>,
    reason: WarmRetention,
    inserted: bool,
}

impl WarmAttempt {
    pub(crate) fn commit(mut self) {
        self.retention.take();
    }

    pub(crate) async fn rollback(mut self) {
        let retention = self
            .retention
            .take()
            .expect("live warm attempt owns the retention lock");
        if self.inserted {
            self.runtime
                .release_warm_locked(retention, self.reason)
                .await;
        }
    }
}

impl Drop for WarmAttempt {
    fn drop(&mut self) {
        if !self.inserted {
            return;
        }
        let Some(mut retention) = self.retention.take() else {
            return;
        };
        *retention &= !self.reason.bit();
        self.runtime.sync_pooled_retention(*retention, false);
        if *retention == 0 && matches!(&self.runtime.runtime, ProtocolRuntime::Quic(_)) {
            drop(retention);
            if tokio::runtime::Handle::try_current().is_ok() {
                let runtime = Arc::clone(&self.runtime);
                let _ = self
                    .runtime
                    .task_scope()
                    .spawn(async move { runtime.release_if_unretained().await });
            }
        }
    }
}

impl super::OutboundRuntimeRegistry {
    pub(super) fn reap_session_pools(&self) -> usize {
        self.nodes
            .values()
            .flat_map(|runtime| runtime.pooled_lifecycles())
            .map(PooledLifecycle::reap_unretained_idle)
            .sum()
    }
}

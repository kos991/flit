use std::sync::Arc;
use std::time::Duration;

use honk_config::node::{VlessMultiplex, VlessUdpMux, VmessConfig, VmessUdpPath};

use super::WarmRetention;
use crate::proxy::WarmRequirement;

/// Rotate long-lived VMess Mux.Cool carriers proactively even at low chunk rates.
const MAX_VMESS_MUX_SESSION_AGE: Duration = Duration::from_secs(1800);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PoolKind {
    SharedCool,
    SeparateCool,
}

fn vmess_cool_pool_config(
    max_streams_per_session: usize,
    max_session_age: Duration,
) -> crate::session::SessionPoolConfig {
    let mut config = crate::proxy::vless::cool::session_pool_config(max_streams_per_session);
    config.max_session_age = Some(max_session_age);
    config
}

#[derive(Debug)]
pub struct VmessRuntime {
    shared_cool: Option<Arc<crate::proxy::vless::cool::VlessCoolPool>>,
    separate_cool: Option<Arc<crate::proxy::vless::cool::VlessCoolPool>>,
    tcp_warm: Option<PoolKind>,
    udp_warm: Option<PoolKind>,
}

impl VmessRuntime {
    pub(super) fn new(config: &VmessConfig) -> Self {
        let profile = crate::util::proxy_tcp_profile();
        let max_age = if profile == crate::util::ProxyTcpProfile::Configured {
            MAX_VMESS_MUX_SESSION_AGE
        } else {
            profile.vmess_cool_max_session_age()
        };
        let shared_cool = profile.vmess_tcp_mux_concurrency(config).map(|limit| {
            Arc::new(crate::session::SessionPool::new(vmess_cool_pool_config(
                limit, max_age,
            )))
        });
        let separate_cool = match &config.multiplex {
            VlessMultiplex::Xray {
                udp: VlessUdpMux::Separate(limit),
                ..
            } => Some(Arc::new(crate::session::SessionPool::new(
                vmess_cool_pool_config(
                    profile.vmess_udp_mux_concurrency(limit.get() as usize),
                    max_age,
                ),
            ))),
            _ => None,
        };
        let tcp_warm = profile
            .uses_vmess_mux(config)
            .then_some(PoolKind::SharedCool);
        let udp_warm = match profile.vmess_udp_path(config, 0) {
            Some(VmessUdpPath::CoolShared) => Some(PoolKind::SharedCool),
            Some(VmessUdpPath::CoolSeparate) => Some(PoolKind::SeparateCool),
            Some(VmessUdpPath::UotV2) | None => None,
        };
        Self {
            shared_cool,
            separate_cool,
            tcp_warm,
            udp_warm,
        }
    }

    #[cfg(feature = "rprx")]
    pub(crate) fn shared_cool_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::cool::VlessCoolPool>> {
        self.shared_cool
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("VMess shared Cool path has no runtime pool"))
    }

    #[cfg(feature = "rprx")]
    pub(crate) fn separate_cool_pool(
        &self,
    ) -> anyhow::Result<Arc<crate::proxy::vless::cool::VlessCoolPool>> {
        self.separate_cool
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(|| anyhow::anyhow!("VMess separate Cool path has no runtime pool"))
    }

    pub(super) fn sync_warm_retention(&self, retention: u8) {
        let floor_for = |kind| {
            let selector = retention & WarmRetention::Selector.bit() != 0
                && self.tcp_warm == Some(kind);
            let udp = retention & WarmRetention::Udp.bit() != 0
                && self.udp_warm == Some(kind);
            if selector {
                let count = super::mux_warm_carriers();
                if crate::util::proxy_tcp_profile() == crate::util::ProxyTcpProfile::LossTolerant {
                    count.clamp(2, 12)
                } else {
                    count
                }
            } else if udp {
                1
            } else {
                0
            }
        };
        if let Some(pool) = &self.shared_cool {
            pool.set_warm_floor(floor_for(PoolKind::SharedCool));
        }
        if let Some(pool) = &self.separate_cool {
            pool.set_warm_floor(floor_for(PoolKind::SeparateCool));
        }
    }

    pub(super) fn retire(&self) {
        if let Some(pool) = &self.shared_cool {
            pool.retire();
        }
        if let Some(pool) = &self.separate_cool {
            pool.retire();
        }
    }

    pub(super) fn shutdown(&self) {
        if let Some(pool) = &self.shared_cool {
            pool.shutdown();
        }
        if let Some(pool) = &self.separate_cool {
            pool.shutdown();
        }
    }

    pub(super) fn reap_unretained_idle(&self) -> usize {
        self.shared_cool
            .as_ref()
            .map_or(0, |pool| pool.reap_unretained_idle())
            + self
                .separate_cool
                .as_ref()
                .map_or(0, |pool| pool.reap_unretained_idle())
    }

    pub(super) fn live_session_count(&self) -> usize {
        self.shared_cool
            .as_ref()
            .map_or(0, |pool| pool.live_session_count())
            + self
                .separate_cool
                .as_ref()
                .map_or(0, |pool| pool.live_session_count())
    }

    pub(super) fn warm_pool_stats(&self) -> Option<(usize, usize, usize, usize)> {
        if self.tcp_warm == Some(PoolKind::SharedCool) {
            self.shared_cool.as_ref().map(|pool| pool.pool_stats())
        } else {
            None
        }
    }

    pub(super) fn warm_pool_rotations(&self) -> u64 {
        if self.tcp_warm == Some(PoolKind::SharedCool) {
            self.shared_cool
                .as_ref()
                .map_or(0, |pool| pool.rotation_count())
        } else {
            0
        }
    }

    pub(super) fn hint_replenish(&self) {
        if self.tcp_warm == Some(PoolKind::SharedCool)
            && let Some(pool) = &self.shared_cool
        {
            pool.trigger_replenish();
        }
    }

    pub(super) fn bind_dial_admission(&self, admission: &super::CapturedDialAdmission) {
        if let Some(pool) = &self.shared_cool {
            pool.set_dial_admission(admission.clone());
        }
        if let Some(pool) = &self.separate_cool {
            pool.set_dial_admission(admission.clone());
        }
    }

    pub(super) fn is_warm_or_stateless_for(&self, requirement: WarmRequirement) -> bool {
        let kind = match requirement {
            WarmRequirement::Session => self.tcp_warm,
            WarmRequirement::Udp => self.udp_warm,
        };
        match kind {
            None => true,
            Some(PoolKind::SharedCool) => self
                .shared_cool
                .as_ref()
                .is_some_and(|pool| pool.has_usable_session()),
            Some(PoolKind::SeparateCool) => self
                .separate_cool
                .as_ref()
                .is_some_and(|pool| pool.has_usable_session()),
        }
    }
}

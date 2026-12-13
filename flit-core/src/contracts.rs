//! Frozen M0 cross-team contracts shared across datapath (Codex),
//! policy/DNS/health algorithms (DeepSeek), and API/QoS/panel integration (Antigravity).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Canonical `fwmark` bit reserved by `gateway_route` / TPROXY redirect.
pub const QOS_ROUTING_MARK_TPROXY: u32 = 0x200;

/// Operation kind for `ProjectionEventV2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectionOp {
    Upsert,
    Invalidate,
    Flush,
}

/// DNSSEC verification status propagated to routing and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnssecState {
    #[default]
    Unknown,
    Secure,
    Insecure,
    Bogus,
}

/// Canonical projection event shared across HTTP `:9526` compatibility and UDS transport.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionEventV2 {
    pub version: u16,
    pub producer_id: String,
    pub epoch: u64,
    pub sequence: u64,
    pub operation: ProjectionOp,
    pub qname: String,
    pub qtype: u16,
    pub scope_id: String,
    pub policy_generation: u64,
    pub rrset: Vec<IpAddr>,
    pub rcode: String,
    pub remaining_ttl: u32,
    pub dnssec_state: DnssecState,
    pub upstream_id: Option<String>,
}

/// Deterministic kernel fastpath disposition compiled from Honk routing IR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastPathDecision {
    Direct,
    Block,
    Proxy,
    Userspace,
}

/// Per-device/per-CIDR fastpath rule entry inside `FastPathPlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceFastPathRule {
    pub device_key: String,
    pub cidr: Option<String>,
    pub decision: FastPathDecision,
    pub reason: String,
}

/// Compiled fastpath plan consumed by the eBPF/Rust policy bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastPathPlan {
    pub policy_generation: u64,
    pub global_cn_lpm_enabled: bool,
    pub per_device_overrides: Vec<DeviceFastPathRule>,
}

/// Health state for one address-family / transport quadrant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum QuadrantState {
    #[default]
    Unknown,
    Healthy,
    Degraded,
    Failed,
}

/// Independent 4-quadrant node health snapshot (`tcp4`, `tcp6`, `udp4`, `udp6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct QuadrantHealthSnapshot {
    pub tcp4: QuadrantState,
    pub tcp6: QuadrantState,
    pub udp4: QuadrantState,
    pub udp6: QuadrantState,
    pub updated_at_unix: u64,
}

/// Honest 4-state capability reporting exposed via `/api/v1/capabilities`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityState {
    pub name: String,
    pub supported: bool,
    pub compiled: bool,
    pub attached: bool,
    pub active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// CAKE `diffserv4` traffic classification tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QosClass {
    Bulk,
    BestEffort,
    Video,
    Voice,
}

impl QosClass {
    /// Returns the RFC 4594 / CAKE `diffserv4` DSCP code point (6-bit).
    pub const fn dscp_value(&self) -> u8 {
        match self {
            Self::Bulk => 8,       // CS1 (Bulk tin)
            Self::BestEffort => 0, // CS0 (Best Effort tin)
            Self::Video => 34,     // AF41 (Video tin)
            Self::Voice => 46,     // EF (Voice tin)
        }
    }

    /// Returns the shifted `IP_TOS` byte (`dscp << 2`) suitable for `setsockopt(IP_TOS)`.
    pub const fn ip_tos_byte(&self) -> u8 {
        self.dscp_value() << 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn projection_event_v2_round_trips_json() {
        let ev = ProjectionEventV2 {
            version: 2,
            producer_id: "oxidns-main".to_string(),
            epoch: 3,
            sequence: 42,
            operation: ProjectionOp::Upsert,
            qname: "example.cn".to_string(),
            qtype: 1,
            scope_id: "global".to_string(),
            policy_generation: 7,
            rrset: vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))],
            rcode: "NOERROR".to_string(),
            remaining_ttl: 120,
            dnssec_state: DnssecState::Secure,
            upstream_id: Some("dot-cn".to_string()),
        };
        let json = serde_json::to_string(&ev).expect("serialize ProjectionEventV2");
        let back: ProjectionEventV2 = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, ev);
    }

    #[test]
    fn fastpath_and_health_contracts_round_trip() {
        let plan = FastPathPlan {
            policy_generation: 9,
            global_cn_lpm_enabled: true,
            per_device_overrides: vec![DeviceFastPathRule {
                device_key: "mac:aa:bb:cc:dd:ee:ff".to_string(),
                cidr: Some("192.168.0.50/32".to_string()),
                decision: FastPathDecision::Userspace,
                reason: "device_proxy_rule".to_string(),
            }],
        };
        let health = QuadrantHealthSnapshot {
            tcp4: QuadrantState::Healthy,
            tcp6: QuadrantState::Unknown,
            udp4: QuadrantState::Degraded,
            udp6: QuadrantState::Failed,
            updated_at_unix: 1797148800,
        };
        let cap = CapabilityState {
            name: "ebpf_arena".to_string(),
            supported: true,
            compiled: true,
            attached: true,
            active: true,
            note: None,
        };
        assert_eq!(
            serde_json::from_str::<FastPathPlan>(&serde_json::to_string(&plan).unwrap()).unwrap(),
            plan
        );
        assert_eq!(
            serde_json::from_str::<QuadrantHealthSnapshot>(
                &serde_json::to_string(&health).unwrap()
            )
            .unwrap(),
            health
        );
        assert_eq!(
            serde_json::from_str::<CapabilityState>(&serde_json::to_string(&cap).unwrap())
                .unwrap(),
            cap
        );
    }

    #[test]
    fn qos_dscp_and_tproxy_mark_do_not_collide() {
        assert_eq!(QOS_ROUTING_MARK_TPROXY, 0x200);
        assert_eq!(QosClass::Bulk.dscp_value(), 8);
        assert_eq!(QosClass::BestEffort.dscp_value(), 0);
        assert_eq!(QosClass::Video.dscp_value(), 34);
        assert_eq!(QosClass::Voice.dscp_value(), 46);
        assert_eq!(QosClass::Voice.ip_tos_byte(), 46 << 2);
    }
}

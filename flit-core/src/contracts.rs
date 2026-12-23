//! Frozen M0 cross-team contracts shared across datapath (Codex),
//! policy/DNS/health algorithms (DeepSeek), and API/QoS/panel integration (Antigravity).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Canonical `fwmark` bit reserved by `gateway_route` / TPROXY redirect.
pub const QOS_ROUTING_MARK_TPROXY: u32 = 0x200;

/// Disjoint `fwmark` bit range reserved for CAKE QoS tin classification (bits 16..=17).
pub const QOS_MARK_SHIFT: u32 = 16;
pub const QOS_MARK_MASK: u32 = 0x0003_0000;

/// Binary length-framed UDS projection transport constants (Phase 2).
pub const PROJECTION_UDS_DEFAULT_PATH: &str = "/run/flit/projection.sock";
pub const PROJECTION_UDS_MAGIC: [u8; 4] = *b"FLP2";
pub const PROJECTION_UDS_VERSION: u16 = 2;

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
    #[serde(default)]
    pub decision: Option<FastPathDecision>,
    pub reason: String,
    /// 0 = default, 1 = interactive (hi), 2 = normal (med), 3 = bulk (lo).
    #[serde(default)]
    pub qos_tier: u8,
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

    /// Returns the exact CAKE `diffserv4` tin label.
    pub const fn cake_tin_name(&self) -> &'static str {
        match self {
            Self::Bulk => "Bulk",
            Self::BestEffort => "Best Effort",
            Self::Video => "Video",
            Self::Voice => "Voice",
        }
    }

    /// Returns disjoint `fwmark` bits (`QOS_MARK_MASK`) aligned to `QOS_MARK_SHIFT`.
    pub const fn fwmark_bits(&self) -> u32 {
        let code = match self {
            Self::BestEffort => 0,
            Self::Bulk => 1,
            Self::Video => 2,
            Self::Voice => 3,
        };
        code << QOS_MARK_SHIFT
    }

    /// Maps an RFC 4594 DSCP code point into the matching CAKE `diffserv4` tier.
    pub const fn from_dscp(dscp: u8) -> Self {
        match dscp & 0x3f {
            8 | 1 => Self::Bulk, // CS1 / LE
            24 | 26 | 28 | 30 | 32 | 34 | 36 | 38 => Self::Video, // CS3/AF3x/CS4/AF4x
            40 | 44 | 46 | 48 | 56 => Self::Voice, // CS5/Voice-Admit/EF/CS6/CS7
            _ => Self::BestEffort,
        }
    }
}

/// Flow-level QoS classification & kernel socket identity exposed to `/api/v1/connections` & `/sys/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowQosSummary {
    pub qos_class: QosClass,
    pub dscp: u8,
    pub cake_tin: String,
    pub demoted_bulk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket_cookie: Option<u64>,
}

/// Default on-disk path for persisted per-device Fail-Closed protection policies.
pub const PROTECTION_POLICY_DEFAULT_PATH: &str = "/var/lib/flit/state/protection-policy.json";

/// Default bpffs pin path keeping the Fail-Closed LAN TCX link attached across SIGKILL restarts.
pub const BPF_TCX_PIN_DEFAULT_PATH: &str = "/sys/fs/bpf/flit/netkit_peer_link";

/// Failure posture when the userspace gateway core is unhealthy or stops heartbeating.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailMode {
    #[default]
    FailOpen,
    FailClosed,
}

/// Per-device circuit-breaker and strict-DNS rule inside `ProtectionPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProtectionRule {
    pub device_key: String,
    #[serde(default)]
    pub cidr: Option<String>,
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub fail_mode: FailMode,
    #[serde(default)]
    pub strict_dns: bool,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub qos_tier: u8,
}

/// Gateway-wide protection policy enforcing Fail-Closed and LAN management exceptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectionPolicy {
    pub policy_generation: u64,
    pub heartbeat_timeout_ms: u64,
    pub allow_lan_management: bool,
    pub devices: Vec<DeviceProtectionRule>,
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            policy_generation: 0,
            heartbeat_timeout_ms: 5_000,
            allow_lan_management: true,
            devices: Vec::new(),
        }
    }
}

/// Temporary DNS answer override with bounded TTL (Numa semantics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsOverrideEntry {
    pub domain: String,
    pub ips: Vec<IpAddr>,
    pub ttl_secs: u32,
    pub expires_at_unix: u64,
    pub reason: String,
}

/// Explicit security/reliability degradation classification (never silent downgrade).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DegradationKind {
    SilentDowngradeBlocked,
    LocalDomainLeakBlocked,
    DnssecBogusBlocked,
    UpstreamFailure,
}

/// Structured audit event recorded whenever a DNS protection guard triggers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradationEvent {
    pub ts_unix: u64,
    pub scope_id: String,
    pub domain: String,
    pub kind: DegradationKind,
    pub detail: String,
    pub blocked: bool,
}

/// Local domain suffix isolation policy preventing internal queries from leaving LAN.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalDomainPolicy {
    pub suffixes: Vec<String>,
    pub never_forward_upstream: bool,
}

impl Default for LocalDomainPolicy {
    fn default() -> Self {
        Self {
            suffixes: vec![
                ".lan".to_string(),
                ".flit".to_string(),
                ".local".to_string(),
                ".home.arpa".to_string(),
            ],
            never_forward_upstream: true,
        }
    }
}

/// Dual-stack egress parity state evaluated across IPv4 and IPv6 probes (Opusetta semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DualStackStatus {
    Consistent,
    Ipv4Only,
    Ipv6Leak,
    SplitExit,
    #[default]
    Unknown,
}

/// Single upstream probe / geo-intelligence source observation for egress hygiene.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressSourceEvidence {
    pub source: String,
    #[serde(default)]
    pub ip: Option<IpAddr>,
    #[serde(default)]
    pub asn: Option<String>,
    #[serde(default)]
    pub country: Option<String>,
    #[serde(default)]
    pub isp: Option<String>,
    #[serde(default)]
    pub risk_score: Option<u8>,
}

/// Multi-source egress hygiene report; conflict marks degraded without auto-banning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressHygieneReport {
    pub checked_at_unix: u64,
    pub dual_stack: DualStackStatus,
    #[serde(default)]
    pub ipv4_exit: Option<IpAddr>,
    #[serde(default)]
    pub ipv6_exit: Option<IpAddr>,
    #[serde(default)]
    pub dns_leak_detected: Option<bool>,
    pub sources: Vec<EgressSourceEvidence>,
    pub conflict_degraded: bool,
    pub auto_ban_allowed: bool,
    pub notes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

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
                decision: Some(FastPathDecision::Userspace),
                reason: "device_proxy_rule".to_string(),
                qos_tier: 0,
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

        for cls in [
            QosClass::Bulk,
            QosClass::BestEffort,
            QosClass::Video,
            QosClass::Voice,
        ] {
            assert_eq!(cls.fwmark_bits() & QOS_ROUTING_MARK_TPROXY, 0);
            assert_eq!(cls.fwmark_bits() & !QOS_MARK_MASK, 0);
            assert_eq!(QosClass::from_dscp(cls.dscp_value()), cls);
        }

        let summary = FlowQosSummary {
            qos_class: QosClass::Video,
            dscp: QosClass::Video.dscp_value(),
            cake_tin: QosClass::Video.cake_tin_name().to_string(),
            demoted_bulk: false,
            socket_cookie: Some(0x1234_5678),
        };
        let encoded = serde_json::to_string(&summary).unwrap();
        let decoded: FlowQosSummary = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, summary);
        assert_eq!(PROJECTION_UDS_MAGIC, *b"FLP2");
        assert_eq!(PROJECTION_UDS_VERSION, 2);
    }

    #[test]
    fn m3_protection_dns_and_hygiene_contracts_round_trip_and_defaults() {
        let default_policy = ProtectionPolicy::default();
        assert!(default_policy.allow_lan_management);
        assert_eq!(default_policy.heartbeat_timeout_ms, 5_000);
        assert!(default_policy.devices.is_empty());

        let default_local = LocalDomainPolicy::default();
        assert!(default_local.never_forward_upstream);
        assert!(default_local.suffixes.contains(&".lan".to_string()));
        assert!(default_local.suffixes.contains(&".flit".to_string()));

        let policy = ProtectionPolicy {
            policy_generation: 3,
            heartbeat_timeout_ms: 2_500,
            allow_lan_management: true,
            devices: vec![DeviceProtectionRule {
                device_key: "mac:02:00:00:00:00:10".to_string(),
                cidr: Some("192.168.0.10/32".to_string()),
                mac: Some("02:00:00:00:00:10".to_string()),
                fail_mode: FailMode::FailClosed,
                strict_dns: true,
                reason: "strict workstation".to_string(),
                qos_tier: 0,
            }],
        };
        assert_eq!(
            serde_json::from_str::<ProtectionPolicy>(&serde_json::to_string(&policy).unwrap())
                .unwrap(),
            policy
        );

        let ov = DnsOverrideEntry {
            domain: "api.example.com".to_string(),
            ips: vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))],
            ttl_secs: 60,
            expires_at_unix: 1797149000,
            reason: "pin edge".to_string(),
        };
        assert_eq!(
            serde_json::from_str::<DnsOverrideEntry>(&serde_json::to_string(&ov).unwrap())
                .unwrap(),
            ov
        );

        let deg = DegradationEvent {
            ts_unix: 1797149001,
            scope_id: "strict-workstation".to_string(),
            domain: "nas.lan".to_string(),
            kind: DegradationKind::LocalDomainLeakBlocked,
            detail: "blocked upstream forwarding for .lan domain".to_string(),
            blocked: true,
        };
        assert_eq!(
            serde_json::from_str::<DegradationEvent>(&serde_json::to_string(&deg).unwrap())
                .unwrap(),
            deg
        );

        let report = EgressHygieneReport {
            checked_at_unix: 1797149010,
            dual_stack: DualStackStatus::Ipv6Leak,
            ipv4_exit: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
            ipv6_exit: Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            dns_leak_detected: Some(false),
            sources: vec![EgressSourceEvidence {
                source: "ipinfo".to_string(),
                ip: Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))),
                asn: Some("AS13335".to_string()),
                country: Some("US".to_string()),
                isp: Some("Cloudflare".to_string()),
                risk_score: Some(5),
            }],
            conflict_degraded: true,
            auto_ban_allowed: false,
            notes: vec!["provider disagreement".to_string()],
        };
        assert_eq!(
            serde_json::from_str::<EgressHygieneReport>(&serde_json::to_string(&report).unwrap())
                .unwrap(),
            report
        );
        assert_eq!(
            serde_json::from_str::<LocalDomainPolicy>(
                &serde_json::to_string(&default_local).unwrap()
            )
            .unwrap(),
            default_local
        );
    }
}

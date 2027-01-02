use std::collections::BTreeMap;

use super::headers;
use super::validation::ValidationFailure;
use crate::types::NodeProtocol;

use super::vless::{MAX_XRAY_CONCURRENCY, canonical_limit};
use super::{Udp443Policy, VlessConfig, VlessMultiplex, VlessTcpPath, VlessUdpMux, identity_field};

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TlsOptions {
    pub enabled: bool,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub ech_enabled: bool,
    pub ech_config: Option<String>,
    pub ech_config_path: Option<String>,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub reality_spider_x: Option<String>,
    pub pin_sha256: Option<String>,
    pub alpn: Vec<String>,
}

/// DNS can publish an ECHConfigList for a hostname, not an IP literal.
pub fn ech_discovery_name(server_name: &str) -> Option<&str> {
    let name = server_name.trim_end_matches('.');
    let host = name.trim_start_matches('[').trim_end_matches(']');
    (!name.is_empty() && host.parse::<std::net::IpAddr>().is_err()).then_some(name)
}

impl TlsOptions {
    /// Resolve key presence without turning incomplete REALITY intent into ordinary TLS.
    /// Decoding the key and short ID belongs to the outbound handshake parser.
    pub fn effective_reality_public_key(&self) -> Result<Option<&str>, &'static str> {
        match self.reality_public_key.as_deref().map(str::trim) {
            Some(key) if !key.is_empty() => Ok(Some(key)),
            None if self.reality_short_id.is_none() && self.reality_spider_x.is_none() => Ok(None),
            _ => Err("REALITY requires reality_public_key"),
        }
    }

    /// True when the dial speaks TLS or authenticated REALITY.
    pub fn is_secure(&self) -> bool {
        self.enabled || matches!(self.effective_reality_public_key(), Ok(Some(_)))
    }

    pub fn uses_ech_discovery(&self) -> bool {
        self.ech_enabled && self.ech_config.is_none() && self.ech_config_path.is_none()
    }

    pub(super) fn check_xhttp_alpn(&self) -> Result<(), &'static str> {
        if self.alpn == ["h2"] {
            Ok(())
        } else {
            Err("XHTTP requires H2-only ALPN")
        }
    }

    pub(super) fn validate_alpn(&self) -> Result<(), ValidationFailure> {
        let mut encoded_len = 0usize;
        for protocol in &self.alpn {
            let len = protocol.len();
            if !(1..=255).contains(&len) {
                return Err(ValidationFailure::new(
                    Some("tls_alpn"),
                    "TLS ALPN protocol names must be 1..=255 bytes",
                ));
            }
            encoded_len += len + 1;
        }
        if encoded_len > 65_533 {
            return Err(ValidationFailure::new(
                Some("tls_alpn"),
                "TLS ALPN protocol list exceeds 65533 encoded bytes",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StreamTransportOptions {
    pub transport: String,
    pub ws_path: Option<String>,
    pub ws_host: Option<String>,
    /// Additional WebSocket upgrade headers (`Host` stays in [`Self::ws_host`]).
    pub ws_headers: BTreeMap<String, String>,
    pub grpc_service: Option<String>,
    pub xhttp: Option<super::XhttpOptions>,
}

impl Default for StreamTransportOptions {
    fn default() -> Self {
        Self {
            transport: "tcp".to_string(),
            ws_path: None,
            ws_host: None,
            ws_headers: BTreeMap::new(),
            grpc_service: None,
            xhttp: None,
        }
    }
}

impl StreamTransportOptions {
    pub fn is_xhttp(&self) -> bool {
        self.transport == "xhttp"
    }

    pub fn normalize(&mut self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            self.transport = "xhttp".into();
            self.xhttp
                .get_or_insert_with(Default::default)
                .normalize()
                .map_err(|message| ("xhttp", message))?;
        }
        headers::normalize(&mut self.ws_headers).map_err(|message| ("ws_headers", message))?;
        self.check()
    }

    /// Headers tungstenite writes or verifies itself, plus ones that would
    /// alter framing.
    const MANAGED_WS_HEADERS: &[&str] = &[
        "host",
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-version",
        "sec-websocket-extensions",
        "sec-websocket-accept",
        "sec-websocket-protocol",
        "content-length",
        "transfer-encoding",
    ];

    pub(super) fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let kind = crate::options::vocab::xhttp_stream_transport(&self.transport)
            .map_err(|message| ("transport", message))?;
        if kind == "xhttp" {
            if !self.is_xhttp() {
                return Err((
                    "transport",
                    "XHTTP transport must be normalized before admission",
                ));
            }
            self.xhttp
                .as_ref()
                .ok_or(("xhttp", "XHTTP requires canonical options"))?
                .validate()
                .map_err(|message| ("xhttp", message))?;
            if self.ws_path.is_some()
                || self.ws_host.is_some()
                || !self.ws_headers.is_empty()
                || self.grpc_service.is_some()
            {
                return Err(("xhttp", "XHTTP cannot use WebSocket or gRPC options"));
            }
        } else if self.xhttp.is_some() {
            return Err(("xhttp", "XHTTP options require XHTTP transport"));
        }
        if !self.ws_headers.is_empty() {
            if kind != "ws" {
                return Err((
                    "ws_headers",
                    "WebSocket headers require WebSocket transport",
                ));
            }
            headers::validate(&self.ws_headers, Self::MANAGED_WS_HEADERS)
                .map_err(|message| ("ws_headers", message))?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct QuicOptions {
    pub tls: TlsOptions,
    pub mtu: Option<u16>,
    pub disable_mtu_discovery: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ShadowsocksConfig {
    pub password: Option<String>,
    pub encryption: Option<String>,
    pub plugin: Option<String>,
    pub plugin_opts: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Socks5Config {
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TrojanConfig {
    pub password: Option<String>,
    pub network: Option<String>,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmessUdpPath {
    UotV2,
    CoolShared,
    CoolSeparate,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct VmessConfig {
    pub uuid: Option<String>,
    pub encryption: Option<String>,
    pub network: Option<String>,
    pub udp_over_tcp: bool,
    pub multiplex: VlessMultiplex,
    pub transport: StreamTransportOptions,
    pub tls: TlsOptions,
}

impl VmessConfig {
    pub fn network_allows_udp(&self) -> bool {
        self.network.as_deref().is_none_or(|network| {
            matches!(
                crate::options::vocab::packet_network(network),
                Ok(Some(true))
            )
        })
    }

    pub fn tcp_path(&self) -> VlessTcpPath {
        match self.multiplex {
            VlessMultiplex::Xray { tcp: Some(_), .. } => VlessTcpPath::Cool,
            VlessMultiplex::Off
            | VlessMultiplex::H2 { .. }
            | VlessMultiplex::Xray { tcp: None, .. } => VlessTcpPath::Direct,
        }
    }

    pub fn uses_cool_tcp(&self) -> bool {
        self.tcp_path() == VlessTcpPath::Cool
    }

    pub fn udp_path(&self, port: u16) -> Option<VmessUdpPath> {
        if !self.network_allows_udp() {
            return None;
        }
        let protocol_fallback = self.udp_over_tcp.then_some(VmessUdpPath::UotV2);
        if let VlessMultiplex::Xray { udp443, .. } = self.multiplex
            && port == 443
        {
            match udp443 {
                Udp443Policy::Reject => return None,
                Udp443Policy::Skip => return protocol_fallback,
                Udp443Policy::Allow => {}
            }
        }
        match self.multiplex {
            VlessMultiplex::Off | VlessMultiplex::H2 { .. } => protocol_fallback,
            VlessMultiplex::Xray {
                tcp,
                udp: VlessUdpMux::SharedTcp,
                ..
            } if tcp.is_some() => Some(VmessUdpPath::CoolShared),
            VlessMultiplex::Xray {
                udp: VlessUdpMux::Separate(_),
                ..
            } => Some(VmessUdpPath::CoolSeparate),
            VlessMultiplex::Xray { .. } => protocol_fallback,
        }
    }

    pub fn udp_enabled(&self) -> bool {
        if !self.network_allows_udp() {
            return false;
        }
        self.udp_over_tcp
            || matches!(
                self.multiplex,
                VlessMultiplex::Xray {
                    tcp: Some(_),
                    udp: VlessUdpMux::SharedTcp,
                    ..
                } | VlessMultiplex::Xray {
                    udp: VlessUdpMux::Separate(_),
                    ..
                }
            )
    }

    pub fn normalize(&mut self) {
        let allows_udp = self.network_allows_udp();
        if let VlessMultiplex::Xray { tcp, udp, udp443 } = &mut self.multiplex {
            *tcp = tcp.and_then(|limit| canonical_limit(limit.get()));
            match udp {
                VlessUdpMux::SharedTcp if tcp.is_none() => *udp = VlessUdpMux::Protocol,
                VlessUdpMux::Separate(limit) => {
                    *limit = canonical_limit(limit.get()).expect("nonzero concurrency");
                }
                VlessUdpMux::Protocol | VlessUdpMux::SharedTcp => {}
            }
            if matches!(udp, VlessUdpMux::Protocol) && *udp443 == Udp443Policy::Skip {
                *udp443 = Udp443Policy::Allow;
            }
            if !allows_udp {
                *udp = VlessUdpMux::Protocol;
                *udp443 = Udp443Policy::Reject;
                if tcp.is_none() {
                    self.multiplex = VlessMultiplex::Off;
                }
            }
        }
    }

    pub(super) fn validate_fields(&self) -> Result<(), ValidationFailure> {
        match self.multiplex {
            VlessMultiplex::Off => Ok(()),
            VlessMultiplex::H2 { .. } => Err(ValidationFailure::new(
                Some("multiplex"),
                "VMess does not support H2MUX; use mux=xray",
            )),
            VlessMultiplex::Xray { tcp, udp, .. } => {
                if self.transport.is_xhttp() && tcp.is_some() {
                    return Err(ValidationFailure::new(
                        Some("multiplex"),
                        "XHTTP does not support TCP Mux.Cool",
                    ));
                }
                if tcp.is_some_and(|limit| limit.get() > MAX_XRAY_CONCURRENCY)
                    || matches!(udp, VlessUdpMux::Separate(limit) if limit.get() > MAX_XRAY_CONCURRENCY)
                {
                    return Err(ValidationFailure::new(
                        Some("multiplex"),
                        "VMess multiplex concurrency must not exceed 128",
                    ));
                }
                if matches!(udp, VlessUdpMux::SharedTcp) && tcp.is_none() {
                    return Err(ValidationFailure::new(
                        Some("multiplex"),
                        "VMess shared UDP multiplexing requires TCP multiplexing",
                    ));
                }
                Ok(())
            }
        }
    }

    pub(super) fn multiplex_fingerprint(&self) -> String {
        let mut fingerprint = match self.multiplex {
            VlessMultiplex::Off => return String::new(),
            VlessMultiplex::H2 { padding } => format!("h2:{padding}"),
            VlessMultiplex::Xray { tcp, .. } => {
                format!("xray:{}", tcp.map_or(0, std::num::NonZeroU16::get))
            }
        };
        if !self.network_allows_udp() {
            fingerprint.push_str(":udp-disabled");
            return fingerprint;
        }
        if let VlessMultiplex::Xray {
            udp: VlessUdpMux::Separate(limit),
            ..
        } = self.multiplex
        {
            fingerprint.push_str(":separate-");
            fingerprint.push_str(&limit.get().to_string());
        }
        for port in [53, 443] {
            fingerprint.push(':');
            fingerprint.push_str(match self.udp_path(port) {
                None => "none",
                Some(VmessUdpPath::UotV2) => "uot-v2",
                Some(VmessUdpPath::CoolShared) => "cool-shared",
                Some(VmessUdpPath::CoolSeparate) => "cool-separate",
            });
        }
        fingerprint
    }
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Hysteria2Config {
    pub auth: Option<String>,
    pub obfs: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub port_hopping: Option<String>,
    pub hop_interval: Option<u64>,
    pub init_stream_recv_window: Option<u64>,
    pub init_conn_recv_window: Option<u64>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct TuicConfig {
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub congestion: Option<String>,
    pub alpn: Option<String>,
    pub init_stream_recv_window: Option<u64>,
    pub init_conn_recv_window: Option<u64>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct JuicityConfig {
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub quic: QuicOptions,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct AnyTlsConfig {
    pub password: Option<String>,
    pub network: Option<String>,
    pub min_idle_session: Option<usize>,
    pub idle_session_check_interval: Option<u64>,
    pub idle_session_timeout: Option<u64>,
    pub tls: TlsOptions,
}

pub const DEFAULT_FLIT_LANES: u8 = 8;

pub fn parse_flit_hop_range(raw: &str) -> Option<(u16, u16)> {
    let (a, b) = raw.trim().split_once('-')?;
    let lo: u16 = a.trim().parse().ok()?;
    let hi: u16 = b.trim().parse().ok()?;
    (lo > 0 && lo <= hi).then_some((lo, hi))
}

#[derive(Debug, Clone, PartialEq)]
pub struct FlitConfig {
    pub token: Option<String>,
    pub lanes: u8,
    pub tls: TlsOptions,
    pub udp_quic: Option<bool>,
    pub tcp_quic: Option<bool>,
    pub hop_ports: Option<String>,
    pub hop_interval: Option<u64>,
}

impl FlitConfig {
    pub fn parse_hop_range(&self) -> Option<(u16, u16)> {
        self.hop_ports.as_deref().and_then(parse_flit_hop_range)
    }
}

impl Default for FlitConfig {
    fn default() -> Self {
        Self {
            token: None,
            lanes: DEFAULT_FLIT_LANES,
            tls: TlsOptions {
                enabled: true,
                ..TlsOptions::default()
            },
            udp_quic: None,
            tcp_quic: None,
            hop_ports: None,
            hop_interval: None,
        }
    }
}

/// A chain declaration and its snapshot-local binding, both entry first.
#[derive(Debug, Clone, PartialEq)]
pub struct ChainConfig {
    pub(super) hops: Vec<String>,
    pub(super) resolved: Option<std::sync::Arc<[uuid::Uuid]>>,
}

impl ChainConfig {
    pub(super) fn new(hops: Vec<String>) -> Self {
        Self {
            hops,
            resolved: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum OutboundConfig {
    Shadowsocks(ShadowsocksConfig),
    Trojan(TrojanConfig),
    Vmess(VmessConfig),
    Vless(VlessConfig),
    Socks5(Socks5Config),
    Hysteria2(Hysteria2Config),
    Tuic(TuicConfig),
    Juicity(JuicityConfig),
    AnyTls(AnyTlsConfig),
    Flit(FlitConfig),
    Direct,
    Block,
    Chain(ChainConfig),
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self::Shadowsocks(ShadowsocksConfig::default())
    }
}

impl OutboundConfig {
    pub fn from_protocol(protocol: NodeProtocol) -> Self {
        match protocol {
            NodeProtocol::SS => Self::Shadowsocks(ShadowsocksConfig::default()),
            NodeProtocol::Trojan => Self::Trojan(TrojanConfig::default()),
            NodeProtocol::VMess => Self::Vmess(VmessConfig::default()),
            NodeProtocol::VLess => Self::Vless(VlessConfig::default()),
            NodeProtocol::Socks5 => Self::Socks5(Socks5Config::default()),
            NodeProtocol::Hysteria2 => Self::Hysteria2(Hysteria2Config::default()),
            NodeProtocol::Tuic => Self::Tuic(TuicConfig::default()),
            NodeProtocol::Juicity => Self::Juicity(JuicityConfig::default()),
            NodeProtocol::AnyTLS => Self::AnyTls(AnyTlsConfig::default()),
            NodeProtocol::Flit => Self::Flit(FlitConfig::default()),
            NodeProtocol::Direct => Self::Direct,
            NodeProtocol::Block => Self::Block,
            NodeProtocol::Chain => Self::Chain(ChainConfig::new(Vec::new())),
        }
    }

    pub fn protocol(&self) -> NodeProtocol {
        match self {
            Self::Shadowsocks(_) => NodeProtocol::SS,
            Self::Trojan(_) => NodeProtocol::Trojan,
            Self::Vmess(_) => NodeProtocol::VMess,
            Self::Vless(_) => NodeProtocol::VLess,
            Self::Socks5(_) => NodeProtocol::Socks5,
            Self::Hysteria2(_) => NodeProtocol::Hysteria2,
            Self::Tuic(_) => NodeProtocol::Tuic,
            Self::Juicity(_) => NodeProtocol::Juicity,
            Self::AnyTls(_) => NodeProtocol::AnyTLS,
            Self::Flit(_) => NodeProtocol::Flit,
            Self::Direct => NodeProtocol::Direct,
            Self::Block => NodeProtocol::Block,
            Self::Chain(_) => NodeProtocol::Chain,
        }
    }

    pub fn tls(&self) -> Option<&TlsOptions> {
        match self {
            Self::Trojan(config) => Some(&config.tls),
            Self::Vmess(config) => Some(&config.tls),
            Self::Vless(config) => Some(&config.tls),
            Self::Hysteria2(config) => Some(&config.quic.tls),
            Self::Tuic(config) => Some(&config.quic.tls),
            Self::Juicity(config) => Some(&config.quic.tls),
            Self::AnyTls(config) => Some(&config.tls),
            Self::Flit(config) => Some(&config.tls),
            Self::Shadowsocks(_)
            | Self::Socks5(_)
            | Self::Direct
            | Self::Block
            | Self::Chain(_) => None,
        }
    }

    pub fn tls_mut(&mut self) -> Option<&mut TlsOptions> {
        match self {
            Self::Trojan(config) => Some(&mut config.tls),
            Self::Vmess(config) => Some(&mut config.tls),
            Self::Vless(config) => Some(&mut config.tls),
            Self::Hysteria2(config) => Some(&mut config.quic.tls),
            Self::Tuic(config) => Some(&mut config.quic.tls),
            Self::Juicity(config) => Some(&mut config.quic.tls),
            Self::AnyTls(config) => Some(&mut config.tls),
            Self::Flit(config) => Some(&mut config.tls),
            Self::Shadowsocks(_)
            | Self::Socks5(_)
            | Self::Direct
            | Self::Block
            | Self::Chain(_) => None,
        }
    }

    pub fn quic(&self) -> Option<&QuicOptions> {
        match self {
            Self::Hysteria2(config) => Some(&config.quic),
            Self::Tuic(config) => Some(&config.quic),
            Self::Juicity(config) => Some(&config.quic),
            _ => None,
        }
    }

    pub fn quic_mut(&mut self) -> Option<&mut QuicOptions> {
        match self {
            Self::Hysteria2(config) => Some(&mut config.quic),
            Self::Tuic(config) => Some(&mut config.quic),
            Self::Juicity(config) => Some(&mut config.quic),
            _ => None,
        }
    }

    pub fn transport(&self) -> Option<&StreamTransportOptions> {
        match self {
            Self::Trojan(config) => Some(&config.transport),
            Self::Vmess(config) => Some(&config.transport),
            Self::Vless(config) => Some(&config.transport),
            _ => None,
        }
    }

    pub fn transport_mut(&mut self) -> Option<&mut StreamTransportOptions> {
        match self {
            Self::Trojan(config) => Some(&mut config.transport),
            Self::Vmess(config) => Some(&mut config.transport),
            Self::Vless(config) => Some(&mut config.transport),
            _ => None,
        }
    }

    pub fn network(&self) -> Option<&str> {
        match self {
            Self::Trojan(config) => config.network.as_deref(),
            Self::Vmess(config) => config.network.as_deref(),
            Self::Vless(config) => config.network.as_deref(),
            Self::AnyTls(config) => config.network.as_deref(),
            _ => None,
        }
    }

    /// Hop names of a proxy chain, entry first.
    pub fn chain_hops(&self) -> Option<&[String]> {
        match self {
            Self::Chain(config) => Some(&config.hops),
            _ => None,
        }
    }

    pub fn vless(&self) -> Option<&VlessConfig> {
        match self {
            Self::Vless(config) => Some(config),
            _ => None,
        }
    }

    pub fn vless_mut(&mut self) -> Option<&mut VlessConfig> {
        match self {
            Self::Vless(config) => Some(config),
            _ => None,
        }
    }

    pub(crate) fn credential_fingerprint(&self) -> String {
        match self {
            Self::Shadowsocks(config) => identity_join(&[
                config.encryption.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Trojan(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::Vmess(config) => identity_join(&[config.uuid.as_deref().unwrap_or("")]),
            Self::Vless(config) if config.is_encrypted() => identity_join(&[
                config.encryption.as_deref().unwrap_or_default(),
                config.uuid.as_deref().unwrap_or(""),
            ]),
            Self::Vless(config) => identity_join(&[config.uuid.as_deref().unwrap_or("")]),
            Self::Socks5(config) => identity_join(&[
                config.username.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Hysteria2(config) => identity_join(&[config.auth.as_deref().unwrap_or("")]),
            Self::Tuic(config) => identity_join(&[
                config.uuid.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::Juicity(config) => identity_join(&[
                config.uuid.as_deref().unwrap_or(""),
                config.password.as_deref().unwrap_or(""),
            ]),
            Self::AnyTls(config) => identity_join(&[config.password.as_deref().unwrap_or("")]),
            Self::Flit(config) => identity_join(&[config.token.as_deref().unwrap_or("")]),
            Self::Direct | Self::Block | Self::Chain(_) => String::new(),
        }
    }

    pub(crate) fn dial_shape_fingerprint(&self) -> String {
        let tls = self.tls();
        let transport = self.transport();
        let mut fingerprint = [
            tls.and_then(|tls| tls.sni.as_deref()).unwrap_or(""),
            transport.map_or("tcp", |transport| transport.transport.as_str()),
            transport
                .and_then(|transport| transport.ws_path.as_deref())
                .unwrap_or(""),
            transport
                .and_then(|transport| transport.ws_host.as_deref())
                .unwrap_or(""),
            transport
                .and_then(|transport| transport.grpc_service.as_deref())
                .unwrap_or(""),
            match self {
                Self::Hysteria2(config) => config.obfs.as_deref().unwrap_or(""),
                _ => "",
            },
            tls.and_then(|tls| tls.reality_public_key.as_deref())
                .unwrap_or(""),
            tls.and_then(|tls| tls.reality_short_id.as_deref())
                .unwrap_or(""),
            tls.and_then(|tls| tls.reality_spider_x.as_deref())
                .unwrap_or(""),
            match self {
                Self::Vless(config) => config.wire_flow().unwrap_or(""),
                _ => "",
            },
        ]
        .map(identity_field)
        .join("|");
        if let Some(headers) = transport
            .map(|transport| &transport.ws_headers)
            .filter(|headers| !headers.is_empty())
        {
            fingerprint.push_str("|ws-headers:");
            fingerprint
                .push_str(&serde_json::to_string(headers).expect("WebSocket headers serialize"));
        }
        if let Self::Vless(config) = self {
            fingerprint.push('|');
            fingerprint.push_str(&config.identity_fingerprint());
            // Keep TLS-on IDs stable while separating the plaintext dial path.
            if !config.tls.enabled && config.tls.reality_public_key.is_none() {
                fingerprint.push_str("|tls:0");
            }
        }
        if let Some(options) = transport
            .filter(|transport| transport.is_xhttp())
            .and_then(|transport| transport.xhttp.as_ref())
        {
            fingerprint.push_str("|xhttp:");
            fingerprint.push_str(&serde_json::to_string(options).expect("XHTTP options serialize"));
            fingerprint.push_str(if tls.is_some_and(TlsOptions::is_secure) {
                "|xhttp-tls:1"
            } else {
                "|xhttp-tls:0"
            });
        }
        if let Self::Vmess(config) = self {
            if config.udp_over_tcp {
                fingerprint.push_str("|uot:v2");
                if !config.network_allows_udp() {
                    fingerprint.push_str("|net:tcp");
                }
            }
            if config.multiplex != VlessMultiplex::Off {
                fingerprint.push_str("|vmess-mux:");
                fingerprint.push_str(&config.multiplex_fingerprint());
            }
        }
        if let Self::Flit(config) = self {
            fingerprint.push_str(&format!(
                "|flit-lanes:{}|pin:{}",
                config.lanes,
                config.tls.pin_sha256.as_deref().unwrap_or("")
            ));
            if let Some(quic) = config.udp_quic {
                fingerprint.push_str(&format!("|flit-quic:{quic}"));
            }
            if let Some(tcp_quic) = config.tcp_quic {
                fingerprint.push_str(&format!("|flit-tcp-quic:{tcp_quic}"));
            }
            if let Some(ref hop) = config.hop_ports {
                fingerprint.push_str(&format!("|flit-hop:{hop}"));
            }
            if let Some(interval) = config.hop_interval {
                fingerprint.push_str(&format!("|flit-hop-int:{interval}"));
            }
        }
        fingerprint
    }
}

fn identity_join(fields: &[&str]) -> String {
    let capacity =
        fields.iter().map(|field| field.len()).sum::<usize>() + fields.len().saturating_sub(1);
    let mut identity = String::with_capacity(capacity);
    for (index, field) in fields.iter().enumerate() {
        if index != 0 {
            identity.push('|');
        }
        identity.push_str(&identity_field(field));
    }
    identity
}


#[cfg(test)]
mod vmess_mux_tests {
    use super::*;
    use crate::node::Node;
    use base64::Engine;
    use std::num::NonZeroU16;

    const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

    fn encode_b64(json: &str) -> String {
        base64::engine::general_purpose::STANDARD.encode(json.as_bytes())
    }

    #[test]
    fn vmess_json_and_suffix_query_parse_xray_mux() {
        let plain_json = format!(
            r#"{{"v":"2","ps":"dmit","add":"example.com","port":"443","id":"{TEST_UUID}","aid":"0","net":"ws","path":"/p","tls":"tls"}}"#
        );
        let plain_link = format!("vmess://{}", encode_b64(&plain_json));
        let plain = Node::from_share_link(&plain_link).unwrap();
        let plain_cfg = plain.vmess().unwrap();
        assert_eq!(plain_cfg.multiplex, VlessMultiplex::Off);
        assert!(!plain_cfg.uses_cool_tcp());
        assert!(!plain_cfg.udp_enabled());
        assert!(plain.supports_tunneled_dial());

        let json_mux = format!(
            r#"{{"v":"2","ps":"dmit","add":"example.com","port":"443","id":"{TEST_UUID}","aid":"0","net":"ws","path":"/p","tls":"tls","mux":"xray","concurrency":8}}"#
        );
        let node_json = Node::from_share_link(&format!("vmess://{}", encode_b64(&json_mux))).unwrap();
        let cfg_json = node_json.vmess().unwrap();
        assert_eq!(
            cfg_json.multiplex,
            VlessMultiplex::Xray {
                tcp: NonZeroU16::new(8),
                udp: VlessUdpMux::SharedTcp,
                udp443: Udp443Policy::Allow,
            }
        );
        assert!(cfg_json.uses_cool_tcp());
        assert!(cfg_json.udp_enabled());
        assert_eq!(cfg_json.udp_path(53), Some(VmessUdpPath::CoolShared));
        assert_eq!(cfg_json.udp_path(443), Some(VmessUdpPath::CoolShared));
        assert!(!node_json.supports_tunneled_dial());
        assert_ne!(plain.id, node_json.id);

        let query_link = format!("{plain_link}?mux=xray&concurrency=16&xudpProxyUDP443=reject");
        let node_query = Node::from_share_link(&query_link).unwrap();
        let cfg_query = node_query.vmess().unwrap();
        assert_eq!(
            cfg_query.multiplex,
            VlessMultiplex::Xray {
                tcp: NonZeroU16::new(16),
                udp: VlessUdpMux::SharedTcp,
                udp443: Udp443Policy::Reject,
            }
        );
        assert_eq!(cfg_query.udp_path(53), Some(VmessUdpPath::CoolShared));
        assert_eq!(cfg_query.udp_path(443), None);
    }

    #[test]
    fn vmess_wire_roundtrip_and_validation() {
        let plain_json = format!(
            r#"{{"v":"2","ps":"dmit","add":"example.com","port":"443","id":"{TEST_UUID}","aid":"0","net":"ws","path":"/p","tls":"tls"}}"#
        );
        let plain = Node::from_share_link(&format!("vmess://{}", encode_b64(&plain_json))).unwrap();
        let serialized_plain = serde_json::to_value(&plain).unwrap();
        assert!(
            serialized_plain.get("multiplex").is_none(),
            "VMess multiplex=off must omit wire field"
        );

        let mux_node = Node::from_share_link(&format!(
            "vmess://{}?mux=xray&concurrency=8",
            encode_b64(&plain_json)
        ))
        .unwrap();
        let wire = serde_json::to_string(&mux_node).unwrap();
        let roundtripped: Node = serde_json::from_str(&wire).unwrap();
        assert_eq!(roundtripped.vmess().unwrap().multiplex, mux_node.vmess().unwrap().multiplex);

        let mut bad_h2 = plain.clone();
        bad_h2.vmess_mut().unwrap().multiplex = VlessMultiplex::H2 { padding: false };
        assert!(bad_h2.validate().is_err());

        let mut bad_limit = plain;
        bad_limit.vmess_mut().unwrap().multiplex = VlessMultiplex::Xray {
            tcp: NonZeroU16::new(129),
            udp: VlessUdpMux::Protocol,
            udp443: Udp443Policy::Allow,
        };
        assert!(bad_limit.validate().is_err());
    }
}

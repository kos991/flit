use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig as RustlsServerConfig, SignatureScheme};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode_hex_32(hex_str: &str) -> Result<[u8; 32]> {
    let s = hex_str.trim();
    ensure!(s.len() == 64, "expected 64-char hex string, got len {}", s.len());
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("invalid hex byte at offset {}", i * 2))?;
    }
    Ok(out)
}

fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    crate::pqc::pqc_ring_provider()
}

fn parse_hop_range_env() -> Option<(u16, u16)> {
    let raw = std::env::var("FLIT_LANE_UDP_HOP_PORTS").ok()?;
    let (a, b) = raw.trim().split_once('-')?;
    let lo: u16 = a.trim().parse().ok()?;
    let hi: u16 = b.trim().parse().ok()?;
    (lo > 0 && lo <= hi).then_some((lo, hi))
}

fn default_udp_quic_enabled() -> bool {
    !matches!(
        std::env::var("FLIT_LANE_QUIC_UDP").ok().as_deref(),
        Some("0" | "false" | "no" | "off")
    )
}

fn default_tcp_quic_enabled() -> bool {
    matches!(
        std::env::var("FLIT_LANE_QUIC_TCP").ok().as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn default_udp_hop_interval_secs() -> u64 {
    std::env::var("FLIT_LANE_UDP_HOP_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(60)
}

fn default_dscp_ef_enabled() -> bool {
    matches!(
        std::env::var("FLIT_LANE_DSCP_EF").ok().as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone)]
pub struct FlitLaneNodeConfig {
    pub id: Uuid,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub token: [u8; 32],
    pub lanes: usize,
    pub pin_sha256: Option<[u8; 32]>,
    pub skip_cert_verify: bool,
    pub udp_quic_enabled: bool,
    pub tcp_quic_enabled: bool,
    pub udp_hop_ports: Option<(u16, u16)>,
    pub udp_hop_interval_secs: u64,
    pub dscp_ef: bool,
}

impl FlitLaneNodeConfig {
    pub fn from_honk_node(node: &honk_config::node::Node) -> Result<Self> {
        let flit = node
            .flit()
            .ok_or_else(|| anyhow::anyhow!("node '{}' is not a flit:// node", node.name))?;
        let token_hex = flit
            .token
            .as_deref()
            .ok_or_else(|| anyhow::anyhow!("flit node '{}' missing token", node.name))?;
        let token = decode_hex_32(token_hex)
            .with_context(|| format!("invalid token in flit node '{}'", node.name))?;
        let pin_sha256 = match flit.tls.pin_sha256.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(decode_hex_32(p)?),
            _ => None,
        };
        let host = node.host().to_string();
        ensure!(!host.is_empty() && node.port != 0, "flit node '{}' missing host/port", node.name);
        let sni = flit
            .tls
            .sni
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| host.trim_matches(['[', ']']).to_string());
        let udp_quic_enabled = flit.udp_quic.unwrap_or_else(default_udp_quic_enabled);
        let tcp_quic_enabled = flit.tcp_quic.unwrap_or_else(default_tcp_quic_enabled);
        let udp_hop_ports = flit.parse_hop_range().or_else(parse_hop_range_env);
        let udp_hop_interval_secs = flit
            .hop_interval
            .filter(|&v| v > 0)
            .unwrap_or_else(default_udp_hop_interval_secs);
        Ok(Self {
            id: node.id,
            name: node.name.clone(),
            host,
            port: node.port,
            sni,
            token,
            lanes: usize::from(flit.lanes.clamp(1, 8)),
            pin_sha256,
            skip_cert_verify: flit.tls.skip_cert_verify,
            udp_quic_enabled,
            tcp_quic_enabled,
            udp_hop_ports,
            udp_hop_interval_secs,
            dscp_ef: default_dscp_ef_enabled(),
        })
    }

    pub fn parse_share_link(link: &str) -> Result<Self> {
        let node = honk_config::node::Node::from_share_link(link)
            .map_err(|e| anyhow::anyhow!("invalid flit:// share link: {e}"))?;
        Self::from_honk_node(&node)
    }

    pub fn build_tls_connector(&self) -> Result<TlsConnector> {
        self.build_tls_connector_with_provider(ring_provider())
    }

    #[allow(deprecated)]
    pub fn build_quic_client_config(&self) -> Result<ClientConfig> {
        // Use compact X25519 (single-packet 1200B QUIC Initial) with pure-Rust ring provider
        // to avoid 2-packet Initial fragmentation loss on lossy lines.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut cfg = if let Some(pin) = self.pin_sha256 {
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                    expected_sha256: pin,
                    provider,
                }))
                .with_no_client_auth()
        } else if self.skip_cert_verify {
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier { provider }))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        cfg.alpn_protocols = vec![b"h3".to_vec()];
        cfg.enable_sni = self.sni.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_err();
        Ok(cfg)
    }

    pub(crate) fn build_tls_connector_with_provider(
        &self,
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Result<TlsConnector> {
        let mut cfg = if let Some(pin) = self.pin_sha256 {
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(PinnedCertVerifier {
                    expected_sha256: pin,
                    provider,
                }))
                .with_no_client_auth()
        } else if self.skip_cert_verify {
            ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier { provider }))
                .with_no_client_auth()
        } else {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(roots)
                .with_no_client_auth()
        };
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        cfg.enable_sni = self.sni.trim_matches(['[', ']']).parse::<std::net::IpAddr>().is_err();
        Ok(TlsConnector::from(Arc::new(cfg)))
    }
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: [u8; 32],
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let actual = digest(&SHA256, end_entity.as_ref());
        let diff = actual
            .as_ref()
            .iter()
            .zip(self.expected_sha256.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if diff == 0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate SHA-256 pin mismatch".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[derive(Debug)]
struct InsecureCertVerifier {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn default_max_skew_secs() -> u64 {
    120
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub listen_addr: SocketAddr,
    #[serde(default)]
    pub cert_pem: String,
    #[serde(default)]
    pub key_pem: String,
    #[serde(default)]
    pub cert_file: Option<String>,
    #[serde(default)]
    pub key_file: Option<String>,
    pub tokens_hex: Vec<String>,
    #[serde(default)]
    pub fallback_addr: Option<SocketAddr>,
    #[serde(default = "default_max_skew_secs")]
    pub max_skew_secs: u64,
    #[serde(default = "default_true")]
    pub enable_quic_udp: bool,
    #[serde(default)]
    pub quic_udp_addr: Option<SocketAddr>,
    #[serde(default)]
    pub enable_dscp_ef: bool,
}

impl ServerConfig {
    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read server config {}", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)
            .with_context(|| format!("parse server config {}", path.display()))?;
        Ok(cfg)
    }

    pub fn decoded_tokens(&self) -> Result<Vec<[u8; 32]>> {
        ensure!(!self.tokens_hex.is_empty(), "server requires at least one 64-hex token");
        self.tokens_hex.iter().map(|s| decode_hex_32(s)).collect()
    }
}

const CERT_RELOAD_DEBOUNCE: Duration = Duration::from_secs(30);

type FileStamp = (SystemTime, u64);

fn read_file_stamp(path: &str) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok()?;
    Some((modified, meta.len()))
}

fn parse_certified_key_from_pem(
    cert_text: &str,
    key_text: &str,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    let mut cert_reader = BufReader::new(cert_text.as_bytes());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("parse server certificate PEM")?;
    ensure!(!certs.is_empty(), "no certificates found in server PEM");

    let mut key_reader = BufReader::new(key_text.as_bytes());
    let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .context("parse server private key PEM")?
        .ok_or_else(|| anyhow::anyhow!("no private key found in server PEM"))?;
    let ck = CertifiedKey::from_der(certs, key, provider)
        .map_err(|e| anyhow::anyhow!("build CertifiedKey: {e}"))?;
    ck.keys_match()
        .map_err(|e| anyhow::anyhow!("server certificate and private key mismatch: {e}"))?;
    Ok(Arc::new(ck))
}

struct CertCacheState {
    certified_key: Arc<CertifiedKey>,
    cert_stamp: Option<FileStamp>,
    key_stamp: Option<FileStamp>,
    last_checked: Instant,
    reload_count: u64,
}

/// Zero-downtime TLS certificate resolver shared across TCP TLS 1.3 and QUIC/H3 UDP.
/// Automatically detects renewed `cert_file` / `key_file` (debounced every 30s) and supports
/// immediate `SIGHUP` reloads via [`Self::reload_now`], retaining the previous valid certificate
/// if a reload encounters a half-written or invalid PEM file.
pub struct ReloadableCertResolver {
    cert_file: Option<String>,
    key_file: Option<String>,
    provider: Arc<rustls::crypto::CryptoProvider>,
    state: RwLock<CertCacheState>,
}

impl std::fmt::Debug for ReloadableCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReloadableCertResolver")
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .finish()
    }
}

impl ReloadableCertResolver {
    pub fn from_server_config(cfg: &ServerConfig) -> Result<Arc<Self>> {
        let provider = crate::pqc::server_pqc_ring_provider();
        let (cert_text, cert_file) = if !cfg.cert_pem.trim().is_empty() {
            (cfg.cert_pem.clone(), None)
        } else if let Some(ref p) = cfg.cert_file {
            (
                std::fs::read_to_string(p).with_context(|| format!("read cert_file {p}"))?,
                Some(p.clone()),
            )
        } else {
            bail!("ServerConfig requires cert_pem or cert_file");
        };
        let (key_text, key_file) = if !cfg.key_pem.trim().is_empty() {
            (cfg.key_pem.clone(), None)
        } else if let Some(ref p) = cfg.key_file {
            (
                std::fs::read_to_string(p).with_context(|| format!("read key_file {p}"))?,
                Some(p.clone()),
            )
        } else {
            bail!("ServerConfig requires key_pem or key_file");
        };
        let ck = parse_certified_key_from_pem(&cert_text, &key_text, &provider)?;
        let cert_stamp = cert_file.as_deref().and_then(read_file_stamp);
        let key_stamp = key_file.as_deref().and_then(read_file_stamp);
        Ok(Arc::new(Self {
            cert_file,
            key_file,
            provider,
            state: RwLock::new(CertCacheState {
                certified_key: ck,
                cert_stamp,
                key_stamp,
                last_checked: Instant::now(),
                reload_count: 0,
            }),
        }))
    }

    pub fn reload_now(&self) -> Result<bool> {
        let (Some(cf), Some(kf)) = (self.cert_file.as_deref(), self.key_file.as_deref()) else {
            return Ok(false);
        };
        let cert_text = std::fs::read_to_string(cf).with_context(|| format!("read cert_file {cf}"))?;
        let key_text = std::fs::read_to_string(kf).with_context(|| format!("read key_file {kf}"))?;
        let next_ck = parse_certified_key_from_pem(&cert_text, &key_text, &self.provider)?;
        let next_cert_stamp = read_file_stamp(cf);
        let next_key_stamp = read_file_stamp(kf);
        let mut w = self.state.write().unwrap();
        w.certified_key = next_ck;
        w.cert_stamp = next_cert_stamp;
        w.key_stamp = next_key_stamp;
        w.last_checked = Instant::now();
        w.reload_count = w.reload_count.saturating_add(1);
        Ok(true)
    }

    pub fn reload_count(&self) -> u64 {
        self.state.read().unwrap().reload_count
    }

    fn maybe_auto_reload(&self) {
        let (Some(cf), Some(kf)) = (self.cert_file.as_deref(), self.key_file.as_deref()) else {
            return;
        };
        {
            let r = self.state.read().unwrap();
            if r.last_checked.elapsed() < CERT_RELOAD_DEBOUNCE {
                return;
            }
        }
        let next_cert_stamp = read_file_stamp(cf);
        let next_key_stamp = read_file_stamp(kf);
        let changed = {
            let mut w = self.state.write().unwrap();
            if w.last_checked.elapsed() < CERT_RELOAD_DEBOUNCE {
                return;
            }
            w.last_checked = Instant::now();
            next_cert_stamp != w.cert_stamp || next_key_stamp != w.key_stamp
        };
        if changed && let Err(err) = self.reload_now() {
            eprintln!("flit-lane-server cert auto-reload failed (keeping previous cert): {err:#}");
        }
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.maybe_auto_reload();
        Some(Arc::clone(&self.state.read().unwrap().certified_key))
    }
}

impl ServerConfig {
    pub fn build_cert_resolver(&self) -> Result<Arc<ReloadableCertResolver>> {
        ReloadableCertResolver::from_server_config(self)
    }

    pub fn build_tls_acceptor_with_resolver(
        &self,
        resolver: Arc<ReloadableCertResolver>,
    ) -> Result<TlsAcceptor> {
        let mut tls_cfg =
            RustlsServerConfig::builder_with_provider(crate::pqc::server_pqc_ring_provider())
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
                .with_no_client_auth()
                .with_cert_resolver(resolver);
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
    }

    pub fn build_tls_acceptor(&self) -> Result<TlsAcceptor> {
        let resolver = self.build_cert_resolver()?;
        self.build_tls_acceptor_with_resolver(resolver)
    }

    #[allow(deprecated)]
    pub fn build_quic_server_config_with_resolver(
        &self,
        resolver: Arc<ReloadableCertResolver>,
    ) -> Result<quinn::ServerConfig> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = RustlsServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        tls_cfg.max_early_data_size = 0;

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| anyhow::anyhow!("quinn server rustls config: {e}"))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport.max_concurrent_bidi_streams(256u32.into());
        transport.stream_receive_window((4 * 1024 * 1024u32).into());
        transport.receive_window((16 * 1024 * 1024u32).into());
        transport.send_window(16 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
        transport.max_idle_timeout(Some(std::time::Duration::from_secs(60).try_into().unwrap()));
        server_cfg.transport_config(Arc::new(transport));
        Ok(server_cfg)
    }

    pub fn build_quic_server_config(&self) -> Result<quinn::ServerConfig> {
        let resolver = self.build_cert_resolver()?;
        self.build_quic_server_config_with_resolver(resolver)
    }
}

#[derive(Debug, Clone)]
pub struct KeygenOptions {
    pub host: String,
    pub port: u16,
    pub sni: String,
    pub node_name: String,
    pub lanes: u8,
}

#[derive(Debug, Clone)]
pub struct GeneratedServerBundle {
    pub server_config: ServerConfig,
    pub share_link: String,
    pub token_hex: String,
    pub cert_pin_sha256_hex: String,
}

impl GeneratedServerBundle {
    pub fn with_hop(mut self, hop: Option<(u16, u16)>, interval: Option<u64>) -> Self {
        if let Some((lo, hi)) = hop {
            let mut extra = format!("&hop={lo}-{hi}");
            if let Some(secs) = interval.filter(|&v| v > 0) {
                extra.push_str(&format!("&hop_interval={secs}"));
            }
            if let Some(hash_idx) = self.share_link.find('#') {
                self.share_link.insert_str(hash_idx, &extra);
            } else {
                self.share_link.push_str(&extra);
            }
        }
        self
    }
}

pub fn generate_server_bundle(opts: &KeygenOptions) -> Result<GeneratedServerBundle> {
    let rng = SystemRandom::new();
    let mut token = [0u8; 32];
    rng.fill(&mut token).map_err(|_| anyhow::anyhow!("CSPRNG failure"))?;
    let token_hex = encode_hex(&token);

    let mut sans = vec![opts.sni.clone()];
    if !opts.host.eq_ignore_ascii_case(&opts.sni) {
        sans.push(opts.host.clone());
    }
    let certified = rcgen::generate_simple_self_signed(sans)
        .context("generate self-signed ECDSA P-256 TLS certificate")?;
    let cert_der = certified.cert.der();
    let pin_digest = digest(&SHA256, cert_der.as_ref());
    let cert_pin_sha256_hex = encode_hex(pin_digest.as_ref());
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    let lanes = opts.lanes.clamp(1, 8);
    let host_authority = if opts.host.contains(':') && !opts.host.starts_with('[') {
        format!("[{}]", opts.host)
    } else {
        opts.host.clone()
    };
    let share_link = format!(
        "flit://{token_hex}@{host_authority}:{}?sni={}&lanes={lanes}&pin={cert_pin_sha256_hex}#{}",
        opts.port,
        url::form_urlencoded::byte_serialize(opts.sni.as_bytes()).collect::<String>(),
        url::form_urlencoded::byte_serialize(opts.node_name.as_bytes()).collect::<String>(),
    );

    let listen_addr: SocketAddr = format!("[::]:{}", opts.port).parse()?;
    let server_config = ServerConfig {
        listen_addr,
        cert_pem,
        key_pem,
        cert_file: None,
        key_file: None,
        tokens_hex: vec![token_hex.clone()],
        fallback_addr: None,
        max_skew_secs: default_max_skew_secs(),
        enable_quic_udp: true,
        quic_udp_addr: None,
        enable_dscp_ef: false,
    };
    Ok(GeneratedServerBundle {
        server_config,
        share_link,
        token_hex,
        cert_pin_sha256_hex,
    })
}

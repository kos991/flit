use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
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

fn default_udp_hop_interval_secs() -> u64 {
    std::env::var("FLIT_LANE_UDP_HOP_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(60)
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
    pub udp_hop_ports: Option<(u16, u16)>,
    pub udp_hop_interval_secs: u64,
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
            udp_quic_enabled: default_udp_quic_enabled(),
            udp_hop_ports: parse_hop_range_env(),
            udp_hop_interval_secs: default_udp_hop_interval_secs(),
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

    fn load_cert_and_key(&self) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let cert_text = if !self.cert_pem.trim().is_empty() {
            self.cert_pem.clone()
        } else if let Some(ref p) = self.cert_file {
            std::fs::read_to_string(p).with_context(|| format!("read cert_file {p}"))?
        } else {
            bail!("ServerConfig requires cert_pem or cert_file");
        };
        let key_text = if !self.key_pem.trim().is_empty() {
            self.key_pem.clone()
        } else if let Some(ref p) = self.key_file {
            std::fs::read_to_string(p).with_context(|| format!("read key_file {p}"))?
        } else {
            bail!("ServerConfig requires key_pem or key_file");
        };

        let mut cert_reader = BufReader::new(cert_text.as_bytes());
        let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("parse server certificate PEM")?;
        ensure!(!certs.is_empty(), "no certificates found in server PEM");

        let mut key_reader = BufReader::new(key_text.as_bytes());
        let key: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
            .context("parse server private key PEM")?
            .ok_or_else(|| anyhow::anyhow!("no private key found in server PEM"))?;
        Ok((certs, key))
    }

    pub fn build_tls_acceptor(&self) -> Result<TlsAcceptor> {
        let (certs, key) = self.load_cert_and_key()?;
        let mut tls_cfg =
            RustlsServerConfig::builder_with_provider(crate::pqc::server_pqc_ring_provider())
                .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .context("configure server TLS identity")?;
        tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(TlsAcceptor::from(Arc::new(tls_cfg)))
    }

    #[allow(deprecated)]
    pub fn build_quic_server_config(&self) -> Result<quinn::ServerConfig> {
        let (certs, key) = self.load_cert_and_key()?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls_cfg = RustlsServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .context("configure server QUIC TLS identity")?;
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        tls_cfg.max_early_data_size = 0;

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)
            .map_err(|e| anyhow::anyhow!("quinn server rustls config: {e}"))?;
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
        transport.max_idle_timeout(Some(std::time::Duration::from_secs(90).try_into().unwrap()));
        server_cfg.transport_config(Arc::new(transport));
        Ok(server_cfg)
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
    };
    Ok(GeneratedServerBundle {
        server_config,
        share_link,
        token_hex,
        cert_pin_sha256_hex,
    })
}

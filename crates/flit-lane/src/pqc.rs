//! Pure-Rust hybrid Post-Quantum key exchange `X25519MLKEM768` (`0x11ec`, FIPS 203 ML-KEM-768 + X25519)
//! backed by formally-verified `libcrux-ml-kem` + `ring`, zero C/C++ TLS dependencies.

use std::sync::Arc;

use anyhow::Result;
use libcrux_ml_kem::mlkem768::{
    MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey, decapsulate, encapsulate,
    generate_key_pair, validate_public_key,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use tokio_rustls::TlsConnector;

use crate::config::FlitLaneNodeConfig;

const MLKEM768_EK_LEN: usize = 1184;
const MLKEM768_CT_LEN: usize = 1088;
const X25519_PUB_LEN: usize = 32;
const CLIENT_SHARE_LEN: usize = MLKEM768_EK_LEN + X25519_PUB_LEN;
const SERVER_SHARE_LEN: usize = MLKEM768_CT_LEN + X25519_PUB_LEN;

#[derive(Debug)]
pub struct X25519MlKem768Group;

pub static X25519MLKEM768: X25519MlKem768Group = X25519MlKem768Group;

struct ActiveX25519MlKem768 {
    classical: Box<dyn ActiveKeyExchange>,
    pq_sk: Box<MlKem768PrivateKey>,
    combined_pub_key: Vec<u8>,
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, Error> {
        let classical = rustls::crypto::ring::kx_group::X25519.start()?;
        let rng = SystemRandom::new();
        let mut seed = [0u8; 64];
        rng.fill(&mut seed)
            .map_err(|_| Error::from(rustls::crypto::GetRandomFailed))?;
        let kp = generate_key_pair(seed);

        let mut combined_pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(kp.public_key().as_ref());
        combined_pub_key.extend_from_slice(classical.pub_key());

        Ok(Box::new(ActiveX25519MlKem768 {
            classical,
            pq_sk: Box::new(kp.private_key().clone()),
            combined_pub_key,
        }))
    }

    fn start_and_complete(
        &self,
        client_share: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_share, cl_share) = client_share.split_at(MLKEM768_EK_LEN);

        let pk = MlKem768PublicKey::try_from(pq_share)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;
        if !validate_public_key(&pk) {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }

        let cl = rustls::crypto::ring::kx_group::X25519.start_and_complete(cl_share)?;
        let rng = SystemRandom::new();
        let mut encaps_rand = [0u8; 32];
        rng.fill(&mut encaps_rand)
            .map_err(|_| Error::from(rustls::crypto::GetRandomFailed))?;
        let (ct, pq_ss) = encapsulate(&pk, encaps_rand);

        let mut combined_pub = Vec::with_capacity(SERVER_SHARE_LEN);
        combined_pub.extend_from_slice(ct.as_ref());
        combined_pub.extend_from_slice(&cl.pub_key);

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(pq_ss.as_ref());
        combined_secret.extend_from_slice(cl.secret.secret_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: combined_pub,
            secret: SharedSecret::from(combined_secret),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn fips(&self) -> bool {
        false
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare));
        }
        let (pq_ct_bytes, cl_share) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let ct = MlKem768Ciphertext::try_from(pq_ct_bytes)
            .map_err(|_| Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))?;

        let cl_ss = self.classical.complete(cl_share)?;
        let pq_ss = decapsulate(&self.pq_sk, &ct);

        let mut combined_secret = Vec::with_capacity(64);
        combined_secret.extend_from_slice(pq_ss.as_ref());
        combined_secret.extend_from_slice(cl_ss.secret_bytes());
        Ok(SharedSecret::from(combined_secret))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((self.classical.group(), self.classical.pub_key()))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, Error> {
        self.classical.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[allow(deprecated)]
fn chrome_order_tls13_ciphers() -> Vec<rustls::SupportedCipherSuite> {
    use rustls::crypto::ring::cipher_suite;
    vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ]
}

#[allow(deprecated)]
pub fn pqc_ring_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = chrome_order_tls13_ciphers();
    provider.kx_groups = vec![
        &X25519MLKEM768,
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

#[allow(deprecated)]
pub fn server_pqc_ring_provider() -> Arc<CryptoProvider> {
    use rustls::crypto::ring::cipher_suite;
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = vec![
        &X25519MLKEM768,
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

#[allow(deprecated)]
pub fn classical_ring_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = chrome_order_tls13_ciphers();
    provider.kx_groups = vec![
        rustls::crypto::ring::kx_group::X25519,
        rustls::crypto::ring::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

pub fn build_classical_only_test_connector(cfg: &FlitLaneNodeConfig) -> Result<TlsConnector> {
    cfg.build_tls_connector_with_provider(classical_ring_provider())
}

//! BoringSSL TLS client with native and Chrome-oriented profiles plus ECH.
//!
//! The emulation configures GREASE, permuted extensions, hybrid key shares,
//! ALPS and certificate compression; it does not promise exact browser identity.
//!
//! ECH: when a node carries an ECHConfigList (`ech_config` / `ech_config_path`)
//! the connector offers real ECH via `SSL_set1_ech_config_list`; `ech_enabled`
//! without a static config triggers DNS HTTPS-RR discovery (RFC 9460) at
//! connect time; when no supported ECHConfig is selected, Chrome mode sends
//! ECH GREASE like a real browser.
//!
//! Controlled by global config: tls_implementation ("tls"|"utls"), utls_imitate
//! (only the Chrome profile exists; other values warn and fall back).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};

use anyhow::Context as _;
use boring::error::ErrorStack;
use boring::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, ConnectConfiguration, SslConnector,
    SslContextBuilder, SslMethod, SslVerifyMode, SslVersion,
};
use boring::x509::X509;
use boring::x509::store::X509StoreBuilder;
use foreign_types::ForeignTypeRef;
use honk_config::node::{
    Node, decode_and_validate_ech_config_list, ech_discovery_name, validate_ech_config_list,
};

mod record;
pub use record::RecordReader;

/// TLS client stream produced by [`TlsConnector::connect`].
pub type TlsStream<S> = tokio_boring::SslStream<RecordReader<S>>;

// BoringSSL's SSL_CTX_set_read_ahead is a compatibility stub. Coalesce the
// record header and ciphertext below SSL_read. Vision may lend the raw fd
// immediately after a record, so even one byte of lookahead would be lost.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RecordReads {
    Buffered,
    Exact,
}

impl RecordReads {
    pub(crate) fn for_node(node: &Node) -> Self {
        if node.vless().is_some_and(|v| v.is_vision()) {
            Self::Exact
        } else {
            Self::Buffered
        }
    }

    pub(crate) fn wrap<S>(self, stream: S) -> RecordReader<S> {
        RecordReader::new(stream, self)
    }
}

type RelayWrite<S> =
    fn(&mut S, &mut std::task::Context<'_>, &[u8]) -> std::task::Poll<io::Result<usize>>;

/// Greedy-read wrapper for TLS streams.
///
/// BoringSSL `SSL_read` returns at most one record (~16 KiB) per call, so
/// a relay loop with a larger buffer would otherwise run a full
/// read→write iteration per record. Drain the inner stream until the
/// caller's buffer is full or the inner stream pends, delivering one
/// batch per wakeup. Only established relay streams opt into bulk writes.
#[derive(Debug)]
pub struct BatchRead<S> {
    inner: S,
    pending_error: Option<io::Error>,
    write: Option<RelayWrite<S>>,
}

impl<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> BatchRead<TlsStream<S>> {
    pub(crate) fn relay(inner: TlsStream<S>) -> Self {
        Self {
            write: Some(record::relay_write),
            ..Self::new(inner)
        }
    }
}

impl<S> BatchRead<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            pending_error: None,
            write: None,
        }
    }

    pub(crate) fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for BatchRead<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        let start = buf.filled().len();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if let Some(error) = self.pending_error.take() {
                return Poll::Ready(Err(error));
            }
            let before = buf.filled().len();
            match std::pin::Pin::new(&mut self.inner).poll_read(cx, buf) {
                Poll::Ready(Ok(())) => {
                    if buf.filled().len() == before {
                        return Poll::Ready(Ok(())); // EOF: deliver what we have
                    }
                }
                Poll::Ready(Err(error)) => {
                    if buf.filled().len() > start {
                        self.pending_error = Some(error);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(error));
                }
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for BatchRead<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        if let Some(write) = self.write {
            return write(&mut self.inner, cx, buf);
        }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> std::task::Poll<io::Result<usize>> {
        if self.write.is_some() {
            let first = bufs
                .iter()
                .find(|s| !s.is_empty())
                .map_or(&[][..], |s| &s[..]);
            return self.poll_write(cx, first);
        }
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

// Chrome's TLS 1.3 signature-algorithm list (order matters).
pub(crate) const CHROME_SIGALGS: &str = "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
     ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:\
     rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
// Chrome 131+: MLKEM hybrid first. Requires boring's `mlkem` feature.
pub(crate) const CHROME_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384";
pub(crate) const CHROME_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";
const HTTP11_ALPN_WIRE: &[u8] = b"\x08http/1.1";

/// Chrome's TLS 1.2 cipher list (TLS 1.3 ciphers are implicit and always
/// lead). Order is irrelevant to JA4 (it sorts), the set is not.
pub(crate) const CHROME_CIPHER_LIST: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:\
     ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:\
     ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
     ECDHE-RSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:\
     AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

// BoringSSL group IDs (ssl.h) for SSL_set1_client_key_shares: Chrome sends
// exactly two shares, MLKEM hybrid then X25519.
const SSL_GROUP_X25519_MLKEM768: u16 = 0x11ec;
const SSL_GROUP_X25519: u16 = 29;

/// Brotli certificate-compression algorithm (RFC 8879), as advertised by Chrome.
pub(crate) struct BrotliCertCompression;

impl CertificateCompressor for BrotliCertCompression {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        // write_all + drop finalizes the brotli stream (same pattern as
        // boring's own cert-compression tests).
        let mut writer = brotli::CompressorWriter::new(output, 4096, 5, 22);
        io::Write::write_all(&mut writer, input)
    }

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = brotli::Decompressor::new(input, 4096);
        io::copy(&mut reader, output)?;
        Ok(())
    }
}

/// Env toggle for the BoringSSL TCP client TLS 1.3 session ticket cache.
/// Defaults to enabled (`true`); set `FLIT_TLS_SESSION_CACHE=0|false|off` to disable.
pub fn tls_session_cache_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| match std::env::var("FLIT_TLS_SESSION_CACHE") {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off"
        ),
        Err(_) => true,
    })
}

/// Hard cap on cached TCP TLS session tickets (insertion-order eviction).
const TCP_SESSION_TICKETS_CAP: usize = 64;

#[derive(Default)]
struct TcpTicketCache {
    slots: HashMap<String, usize>,
    order: VecDeque<String>,
}

impl TcpTicketCache {
    fn get_up_ref(&self, key: &str) -> Option<*mut boring_sys::SSL_SESSION> {
        let &raw = self.slots.get(key)?;
        let session = raw as *mut boring_sys::SSL_SESSION;
        unsafe { boring_sys::SSL_SESSION_up_ref(session) };
        Some(session)
    }

    fn insert(&mut self, key: String, session: usize) {
        if let Some(old) = self.slots.insert(key.clone(), session) {
            self.order.retain(|k| k != &key);
            unsafe { boring_sys::SSL_SESSION_free(old as *mut boring_sys::SSL_SESSION) };
        }
        self.order.push_back(key);
        while self.slots.len() > TCP_SESSION_TICKETS_CAP {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.slots.remove(&oldest) {
                unsafe { boring_sys::SSL_SESSION_free(old as *mut boring_sys::SSL_SESSION) };
            }
        }
    }

    fn remove_if_current(&mut self, key: &str, expected: usize) -> bool {
        if self.slots.get(key).copied() != Some(expected) {
            return false;
        }
        if let Some(old) = self.slots.remove(key) {
            self.order.retain(|k| k != key);
            unsafe { boring_sys::SSL_SESSION_free(old as *mut boring_sys::SSL_SESSION) };
            return true;
        }
        false
    }
}

static TCP_SESSION_TICKETS: LazyLock<parking_lot::Mutex<TcpTicketCache>> =
    LazyLock::new(Default::default);

static TCP_TICKET_KEY_INDEX: LazyLock<boring::ex_data::Index<boring::ssl::Ssl, String>> =
    LazyLock::new(|| {
        boring::ssl::Ssl::new_ex_index::<String>()
            .expect("allocate BoringSSL ex_data index for TCP ticket key")
    });

unsafe extern "C" fn on_tcp_new_session_cb(
    ssl: *mut boring_sys::SSL,
    session: *mut boring_sys::SSL_SESSION,
) -> i32 {
    if !tls_session_cache_enabled() || ssl.is_null() || session.is_null() {
        return 0;
    }
    let key = unsafe {
        let ssl_ref = boring::ssl::SslRef::from_ptr(ssl);
        ssl_ref.ex_data(*TCP_TICKET_KEY_INDEX).cloned()
    };
    if let Some(key) = key {
        unsafe { boring_sys::SSL_SESSION_up_ref(session) };
        TCP_SESSION_TICKETS.lock().insert(key, session as usize);
    }
    0
}

fn enable_client_session_cache(builder: &mut SslContextBuilder) {
    unsafe {
        boring_sys::SSL_CTX_set_session_cache_mode(
            builder.as_ptr(),
            boring_sys::SSL_SESS_CACHE_CLIENT,
        );
        boring_sys::SSL_CTX_sess_set_new_cb(builder.as_ptr(), Some(on_tcp_new_session_cb));
    }
}

fn format_ticket_scope(skip_verify: bool, chrome: bool, alpn_wire: Option<&[u8]>) -> Arc<str> {
    let mut alpn_hex = String::with_capacity(alpn_wire.map_or(0, |wire| wire.len() * 2));
    if let Some(wire) = alpn_wire {
        use std::fmt::Write as _;
        for byte in wire {
            let _ = write!(&mut alpn_hex, "{byte:02x}");
        }
    }
    Arc::from(format!(
        "skip_cert_verify={skip_verify}|chrome={chrome}|alpn={alpn_hex}"
    ))
}

/// BoringSSL connector carrying per-node ECH settings and the global
/// fingerprint mode. Clone-cheap (Arc inside); build once per node.
#[derive(Clone, Debug)]
pub struct TlsConnector {
    reads: RecordReads,
    connector: SslConnector,
    chrome: bool,
    alps: bool,
    allow_resumption: bool,
    ticket_scope: Arc<str>,
    ech_config_list: Option<Arc<Vec<u8>>>,
    /// `ech_enabled` without a static config: discover via DNS HTTPS RR at
    /// connect time (best-effort, fail-open).
    ech_discovery: bool,
}

impl TlsConnector {
    /// Per-connection `Ssl` configuration: applies the parts of the Chrome
    /// profile that only exist per-SSL (permuted extensions, key shares,
    /// ALPS, ECH) — BoringSSL has no ctx-level API for these.
    fn configuration(
        &self,
        ech: Option<&[u8]>,
        ticket_identity: Option<&str>,
    ) -> anyhow::Result<(ConnectConfiguration, Option<(String, usize)>)> {
        let mut cfg = self.connector.configure()?;
        if self.chrome {
            cfg.set_permute_extensions(true);
            set_chrome_key_shares_ssl_ref(&cfg)?;
            // BoringSSL sends ECH GREASE only when no supported ECHConfig is selected.
            cfg.set_enable_ech_grease(true);
            if self.alps {
                add_chrome_alps(&mut cfg)?;
            }
        }
        if let Some(list) = ech {
            cfg.set_ech_config_list(list)?;
        }
        let mut offered = None;
        if self.allow_resumption
            && tls_session_cache_enabled()
            && let Some(identity) = ticket_identity
        {
            let has_ech = ech.is_some();
            let ticket_key = format!("{identity}|ech={has_ech}|{}", self.ticket_scope);
            cfg.set_ex_data(*TCP_TICKET_KEY_INDEX, ticket_key.clone());
            if let Some(session) = TCP_SESSION_TICKETS.lock().get_up_ref(&ticket_key) {
                offered = Some((ticket_key, session as usize));
                unsafe {
                    boring_sys::SSL_set_session((&*cfg).as_ptr(), session);
                    boring_sys::SSL_SESSION_free(session);
                }
            }
        }
        Ok((cfg, offered))
    }

    /// Whether `connect` to `domain` may query DNS for its ECHConfigList.
    pub(crate) fn discovers_ech(&self, domain: &str) -> bool {
        self.ech_discovery && ech_discovery_name(domain).is_some()
    }

    #[cfg(test)]
    pub(crate) fn context_ptr(&self) -> usize {
        self.connector.context().as_ptr() as usize
    }

    #[cfg(test)]
    pub(crate) fn is_chrome(&self) -> bool {
        self.chrome
    }

    /// TLS client handshake over `stream`, verifying the peer against
    /// `domain` (unless the node skips verification).
    pub async fn connect<S>(&self, domain: &str, stream: S) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        self.connect_with_ticket_key(domain, domain, stream).await
    }

    /// TLS client handshake over `stream` using `ticket_identity` to scope
    /// TLS 1.3 session resumption tickets independently from SNI verification.
    pub async fn connect_with_ticket_key<S>(
        &self,
        domain: &str,
        ticket_identity: &str,
        stream: S,
    ) -> anyhow::Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let ((cfg, offered_ticket), has_ech) = match &self.ech_config_list {
            Some(list) => (
                self.configuration(Some(list.as_slice()), Some(ticket_identity))?,
                true,
            ),
            None if self.ech_discovery => {
                let ech = discover_ech_config(domain).await;
                let has_ech = ech.is_some();
                (
                    self.configuration(ech.as_deref(), Some(ticket_identity))?,
                    has_ech,
                )
            }
            None => (self.configuration(None, Some(ticket_identity))?, false),
        };
        match tokio_boring::connect(cfg, domain, self.reads.wrap(stream)).await {
            Ok(stream) => {
                if has_ech {
                    tracing::debug!(
                        ech_accepted = stream.ssl().ech_accepted(),
                        sni = domain,
                        "TLS handshake completed"
                    );
                }
                Ok(stream)
            }
            Err(e) => {
                // Evict the offered session ticket on handshake failure so a rotated
                // server key or incompatible backend never poisons subsequent dials.
                if let Some((key, ptr)) = offered_ticket {
                    TCP_SESSION_TICKETS.lock().remove_if_current(&key, ptr);
                }
                // ECH rejection: the server may hand us fresh retry configs.
                // NB: SSL_get0_ech_retry_configs asserts unless the failure
                // reason really is ECH_REJECTED — gate on the error text.
                let rejected = e.to_string().contains("ECH_REJECTED");
                if rejected
                    && let Some(ssl) = e.ssl()
                    && ssl.get_ech_retry_configs().is_some()
                {
                    tracing::debug!(
                        sni = domain,
                        "ECH rejected; server offered retry ECH configs (not persisted)"
                    );
                }
                if let Some(cause) = e
                    .as_io_error()
                    .and_then(crate::proxy::retain_typed_io_error)
                {
                    return Err(anyhow::Error::new(cause)
                        .context(format!("TLS handshake with {domain} failed")));
                }
                Err(anyhow::anyhow!("TLS handshake with {domain} failed: {e}"))
            }
        }
    }
}

/// Chrome sends X25519MLKEM768 and X25519 key shares, in that order.
/// BoringSSL exposes this only through FFI.
pub(crate) fn set_chrome_key_shares_ssl_ref(ssl: &boring::ssl::SslRef) -> anyhow::Result<()> {
    let shares = [SSL_GROUP_X25519_MLKEM768, SSL_GROUP_X25519];
    let ok = unsafe {
        boring_sys::SSL_set1_client_key_shares(ssl.as_ptr(), shares.as_ptr(), shares.len())
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_set1_client_key_shares");
    }
    Ok(())
}

/// Add h2 ALPS using the historical 0x4469 codepoint. The current uTLS
/// Chrome_133 profile uses 0x44cd; this compatibility choice is not parity.
pub(crate) fn add_chrome_alps(cfg: &mut ConnectConfiguration) -> anyhow::Result<()> {
    let ssl: &boring::ssl::SslRef = cfg;
    let ok = unsafe {
        boring_sys::SSL_set_alps_use_new_codepoint(ssl.as_ptr(), 0);
        boring_sys::SSL_add_application_settings(
            ssl.as_ptr(),
            b"h2".as_ptr(),
            2,
            std::ptr::null(),
            0,
        )
    };
    if ok != 1 {
        return Err(ErrorStack::get()).context("SSL_add_application_settings");
    }
    Ok(())
}

/// Mozilla root CAs (full DER certs) loaded into a BoringSSL store.
///
/// The store is built once per process (~150 parsed certs, ~0.8 MiB) and
/// every caller gets a refcounted clone (`X509_STORE_up_ref`) — with a
/// per-node-per-probe-cycle call pattern, building it fresh each time would
/// pin hundreds of megabytes in connector caches.
pub(crate) fn root_store() -> Result<boring::x509::store::X509Store, ErrorStack> {
    static ROOT_STORE: LazyLock<Option<boring::x509::store::X509Store>> =
        LazyLock::new(|| build_root_store().ok());
    match &*ROOT_STORE {
        Some(store) => Ok(store.clone()),
        None => build_root_store(),
    }
}

fn build_root_store() -> Result<boring::x509::store::X509Store, ErrorStack> {
    let mut builder = X509StoreBuilder::new()?;
    for der in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
        if let Ok(cert) = X509::from_der(der.as_ref()) {
            builder.add_cert(cert)?;
        }
    }
    Ok(builder.build())
}

/// Resolve the node's ECHConfigList, if any. Explicit `ech_config` wins over
/// `ech_config_path`. `ech_enabled` without configs is handled separately at
/// connect time via DNS HTTPS-RR discovery ([`discover_ech_config`]).
pub fn load_ech_config_list(node: &Node) -> anyhow::Result<Option<Vec<u8>>> {
    load_ech_config_list_with_reader(node, |path| read_dependency(node, path))
}

fn read_dependency(node: &Node, path: &str) -> anyhow::Result<String> {
    let path = honk_config::paths::resolve_dependency_path(path);
    std::fs::read_to_string(&path)
        .with_context(|| format!("node {}: read {}", node.name, path.display()))
}

fn load_ech_config_list_with_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let Some(tls) = node.tls() else {
        return Ok(None);
    };
    if let Some(encoded) = &tls.ech_config {
        return decode_and_validate_ech_config_list(encoded)
            .map_err(anyhow::Error::msg)
            .map(Some)
            .with_context(|| format!("node {}: ech_config", node.name));
    }
    if let Some(path) = &tls.ech_config_path {
        let contents = read(path)?;
        return decode_and_validate_ech_config_list(&contents)
            .map_err(anyhow::Error::msg)
            .map(Some)
            .with_context(|| format!("node {}: ech_config_path", node.name));
    }
    Ok(None)
}
/// Validate fail-closed per-node TLS inputs without allocating an SSL_CTX or
/// root store. Runtime registries use this before publication; connectors are
/// built lazily when a node first enters the active working set.
pub fn validate_connector_config(node: &Node) -> anyhow::Result<()> {
    validate_connector_config_with_ech_reader(node, |path| read_dependency(node, path))
}

/// Validate the same TLS inputs using caller-authorized, captured ECH bytes.
/// Inline ECH takes precedence; this never performs discovery or constructs a connector.
pub fn validate_connector_config_with_ech_reader(
    node: &Node,
    read: impl FnOnce(&str) -> anyhow::Result<String>,
) -> anyhow::Result<()> {
    if node.tls().is_some_and(|tls| !tls.alpn.is_empty()) {
        node.validate_protocol()?;
    }
    load_ech_config_list_with_reader(node, read)?;
    if let Some(pin) = node.tls().and_then(|tls| tls.pin_sha256.as_deref())
        && parse_pin_sha256(pin).is_none()
    {
        anyhow::bail!(
            "node '{}': invalid tls_pin_sha256 (expected 64 hex chars)",
            node.name
        );
    }
    Ok(())
}

static USE_CHROME_TLS: LazyLock<AtomicBool> = LazyLock::new(|| AtomicBool::new(false));

/// Called from ControlPlane startup with GlobalConfig.tls_implementation.
pub fn set_tls_mode(implementation: &str) {
    let chrome = implementation.eq_ignore_ascii_case("utls");
    USE_CHROME_TLS.store(chrome, Ordering::Release);
    tracing::info!(
        "TLS mode: {} (Chrome fingerprint={})",
        implementation,
        chrome
    );
}

/// Called from ControlPlane startup with GlobalConfig.utls_imitate.
///
/// Only the Chrome profile exists today; any other requested value warns and
/// falls back to it (dae accepts `chrome*`/`firefox`/`safari`/... here).
pub fn set_utls_imitate(imitate: &str) {
    let requested = imitate.trim();
    if requested.is_empty() || requested.starts_with("chrome") {
        return;
    }
    tracing::warn!(
        "utls_imitate '{}' is not implemented; only the Chrome profile is available, using it",
        requested
    );
}

/// Chrome fingerprint active (global `tls_implementation: utls`).
pub fn chrome_mode() -> bool {
    USE_CHROME_TLS.load(Ordering::Acquire)
}

/// Process-wide cache for DNS-discovered ECHConfigLists (RFC 9460 HTTPS RR).
struct EchCacheEntry {
    config: Option<Vec<u8>>,
    expires: std::time::Instant,
}

const MAX_ECH_CACHE_ENTRIES: usize = 256;

static ECH_DISCOVERY_CACHE: LazyLock<
    parking_lot::Mutex<std::collections::HashMap<String, EchCacheEntry>>,
> = LazyLock::new(Default::default);

fn insert_ech_cache_entry(
    cache: &mut std::collections::HashMap<String, EchCacheEntry>,
    key: String,
    entry: EchCacheEntry,
    now: std::time::Instant,
) {
    if !cache.contains_key(&key) && cache.len() >= MAX_ECH_CACHE_ENTRIES {
        cache.retain(|_, existing| existing.expires > now);
        while cache.len() >= MAX_ECH_CACHE_ENTRIES {
            let Some(evict) = cache
                .iter()
                .min_by(|(k1, e1), (k2, e2)| e1.expires.cmp(&e2.expires).then_with(|| k1.cmp(k2)))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            cache.remove(&evict);
        }
    }
    cache.insert(key, entry);
}

/// Discover a domain's ECHConfigList via DNS HTTPS records (RFC 9460),
/// cached per domain (positive: record TTL clamped to 60s..1d; negative:
/// 5 min). Best-effort and fail-open: any failure yields `None`, unlike
/// explicit `ech_config` which is fail-closed.
pub async fn discover_ech_config(domain: &str) -> Option<Vec<u8>> {
    let key = ech_discovery_name(domain)?.to_ascii_lowercase();
    if let Some(hit) = ECH_DISCOVERY_CACHE.lock().get(&key)
        && hit.expires > std::time::Instant::now()
    {
        return hit.config.clone();
    }
    let (config, ttl) = match tokio::time::timeout(
        std::time::Duration::from_secs(3),
        crate::bootstrap::query_ech_config(&key),
    )
    .await
    {
        Ok(Ok(Some((ech, ttl)))) => match validate_ech_config_list(&ech) {
            Ok(()) => (Some(ech), ttl.clamp(60, 86400)),
            Err(_) => {
                tracing::debug!(
                    domain = %key,
                    "ignoring malformed ECHConfigList from DNS HTTPS RR"
                );
                (None, 300)
            }
        },
        _ => (None, 300),
    };
    if config.is_some() {
        tracing::debug!(domain = %key, "discovered ECH config via DNS HTTPS RR");
    }
    let now = std::time::Instant::now();
    insert_ech_cache_entry(
        &mut ECH_DISCOVERY_CACHE.lock(),
        key,
        EchCacheEntry {
            config: config.clone(),
            expires: now + std::time::Duration::from_secs(ttl as u64),
        },
        now,
    );
    config
}

/// Build the shared BoringSSL trust and protocol defaults.
///
/// `SslConnector::builder` parses the OS CA bundle into the context's own
/// cert store (~0.8 MiB of C heap) and `set_verify_cert_store` would only
/// override it for verification, leaving that copy resident. Replacing the
/// store itself frees the copy and shares the process-wide one.
fn base_builder(skip_cert_verify: bool) -> anyhow::Result<boring::ssl::SslConnectorBuilder> {
    let mut builder = SslConnector::builder(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_cert_store(root_store()?);
    builder.set_verify(if skip_cert_verify {
        SslVerifyMode::NONE
    } else {
        SslVerifyMode::PEER
    });
    Ok(builder)
}

/// Everything that shapes an `SslConnector` context. Building one costs the
/// OS CA bundle parse (several ms of CPU, transient C heap), so dials share
/// contexts per shape instead of building one per connection.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ConnectorKey {
    reality: bool,
    skip_verify: bool,
    pin: Option<[u8; 32]>,
    alpn: Option<Vec<u8>>,
    chrome: bool,
}

/// Shapes only multiply with distinct pins or ALPN overrides; past this the
/// cache restarts empty. Handshakes in flight keep their own context clone.
// ponytail: restart-on-full instead of an LRU; add one if pinned fleets thrash it.
const MAX_SHARED_CONNECTORS: usize = 128;

fn shared_connector(
    key: ConnectorKey,
    build: impl FnOnce() -> anyhow::Result<SslConnector>,
) -> anyhow::Result<SslConnector> {
    static CACHE: LazyLock<
        parking_lot::Mutex<std::collections::HashMap<ConnectorKey, SslConnector>>,
    > = LazyLock::new(Default::default);
    let mut cache = CACHE.lock();
    if let Some(connector) = cache.get(&key) {
        return Ok(connector.clone());
    }
    let connector = build()?;
    if cache.len() >= MAX_SHARED_CONNECTORS {
        cache.clear();
    }
    cache.insert(key, connector.clone());
    Ok(connector)
}

/// Parse a `pinSHA256` value (hex, optionally colon-separated) into 32 bytes.
pub fn parse_pin_sha256(s: &str) -> Option<[u8; 32]> {
    let hex: String = s
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .collect();
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Custom verify callback matching the peer leaf certificate's SHA-256
/// against a configured pin (`pinSHA256` semantics: replaces PKI chain and
/// hostname verification entirely).
pub fn pin_sha256_custom_verify(
    pin: [u8; 32],
) -> impl Fn(&mut boring::ssl::SslRef) -> Result<(), boring::ssl::SslVerifyError> + Send + Sync + 'static
{
    move |ssl| {
        let matches = ssl
            .peer_certificate()
            .and_then(|cert| cert.digest(boring::hash::MessageDigest::sha256()).ok())
            .is_some_and(|digest| digest.as_ref() == pin);
        if matches {
            Ok(())
        } else {
            Err(boring::ssl::SslVerifyError::Invalid(
                boring::ssl::SslAlert::BAD_CERTIFICATE,
            ))
        }
    }
}

pub(crate) fn apply_chrome_ctx(builder: &mut SslContextBuilder) -> anyhow::Result<()> {
    builder.set_grease_enabled(true);
    builder.set_sigalgs_list(CHROME_SIGALGS)?;
    builder.set_curves_list(CHROME_CURVES)?;
    builder.add_certificate_compression_algorithm(BrotliCertCompression)?;
    Ok(())
}

pub fn build_connector(node: &Node) -> anyhow::Result<TlsConnector> {
    let tls = node.tls().ok_or_else(|| {
        anyhow::anyhow!(
            "internal configuration error: node '{}' protocol '{}' has no TLS options",
            node.name,
            node.protocol().as_str()
        )
    })?;
    let chrome = chrome_mode();
    let ech_config_list = load_ech_config_list(node)?;

    let pin = match tls.pin_sha256.as_deref() {
        Some(s) => Some(parse_pin_sha256(s).ok_or_else(|| {
            // pinSHA256 is a security assertion: an unparseable pin
            // must fail closed, never degrade to plain PKI.
            anyhow::anyhow!(
                "node '{}': invalid tls_pin_sha256 (expected 64 hex chars)",
                node.name
            )
        })?),
        None => None,
    };
    let custom_alpn = if tls.alpn.is_empty() {
        None
    } else {
        node.validate_protocol()?;
        let mut wire = Vec::with_capacity(tls.alpn.iter().map(|proto| 1 + proto.len()).sum());
        for proto in &tls.alpn {
            wire.push(proto.len() as u8);
            wire.extend_from_slice(proto.as_bytes());
        }
        Some(wire)
    };
    let websocket = node
        .transport()
        .is_some_and(|transport| transport.transport == "ws");
    let alps = chrome
        && if tls.alpn.is_empty() {
            !websocket
        } else {
            tls.alpn.iter().any(|protocol| protocol == "h2")
        };
    let default_alpn = if node
        .transport()
        .is_some_and(|transport| matches!(transport.transport.as_str(), "grpc" | "xhttp"))
    {
        Some(b"\x02h2".as_slice())
    } else {
        chrome.then_some(if websocket {
            HTTP11_ALPN_WIRE
        } else {
            CHROME_ALPN_WIRE
        })
    };
    let alpn_wire = custom_alpn.as_deref().or(default_alpn);
    let skip_verify = tls.skip_cert_verify || pin.is_some();
    let key = ConnectorKey {
        reality: false,
        skip_verify,
        pin,
        alpn: alpn_wire.map(<[u8]>::to_vec),
        chrome,
    };
    let connector = shared_connector(key, || {
        let mut builder = base_builder(skip_verify)?;
        if let Some(pin) = pin {
            builder.set_custom_verify_callback(SslVerifyMode::PEER, pin_sha256_custom_verify(pin));
        } else {
            enable_client_session_cache(&mut builder);
        }
        if chrome {
            apply_chrome_ctx(&mut builder)?;
        }
        if let Some(alpn_wire) = alpn_wire {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;

    Ok(TlsConnector {
        reads: RecordReads::for_node(node),
        connector,
        chrome,
        alps,
        allow_resumption: pin.is_none(),
        ticket_scope: format_ticket_scope(skip_verify, chrome, alpn_wire),
        ech_discovery: tls.uses_ech_discovery(),
        ech_config_list: ech_config_list.map(Arc::new),
    })
}

/// BoringSSL connector for DNS upstreams (DoT/DoH): caller-chosen ALPN,
/// webpki verification, the global Chrome fingerprint mode applies.
pub fn build_dns_connector(
    skip_cert_verify: bool,
    alpn_wire: &[u8],
) -> anyhow::Result<TlsConnector> {
    let chrome = chrome_mode();
    let key = ConnectorKey {
        reality: false,
        skip_verify: skip_cert_verify,
        pin: None,
        alpn: (!alpn_wire.is_empty()).then(|| alpn_wire.to_vec()),
        chrome,
    };
    let connector = shared_connector(key, || {
        let mut builder = base_builder(skip_cert_verify)?;
        enable_client_session_cache(&mut builder);
        if chrome {
            apply_chrome_ctx(&mut builder)?;
        }
        if !alpn_wire.is_empty() {
            builder.set_alpn_protos(alpn_wire)?;
        }
        Ok(builder.build())
    })?;
    Ok(TlsConnector {
        reads: RecordReads::Buffered,
        connector,
        chrome,
        alps: chrome && alpn_wire.windows(3).any(|proto| proto == b"\x02h2"),
        allow_resumption: true,
        ticket_scope: format_ticket_scope(
            skip_cert_verify,
            chrome,
            (!alpn_wire.is_empty()).then_some(alpn_wire),
        ),
        ech_config_list: None,
        ech_discovery: false,
    })
}

/// ALPN wire offering HTTP/2 with HTTP/1.1 fallback (Chrome / Go-client
/// style: the server picks).
const PROBE_ALPN_WIRE: &[u8] = b"\x02h2\x08http/1.1";

/// Connector for urltest-style latency probes. Offers `h2,http/1.1` — the
/// probe dispatches on the negotiated protocol (HTTP/1.1 HEAD or a real H2
/// session), so h2-only and h2-preferring endpoints (gstatic & co.) work,
/// and in Chrome mode the offer matches the browser fingerprint anyway.
pub fn build_http_probe_connector(skip_cert_verify: bool) -> anyhow::Result<TlsConnector> {
    build_dns_connector(skip_cert_verify, PROBE_ALPN_WIRE)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod ech_tests;

#[cfg(test)]
mod pin_tests;

#[cfg(test)]
mod batch_read_tests;

/// REALITY's TLS-1.3-only connector; authentication runs post-handshake in
/// `reality::verify_server_certificate`. Chrome mode configures the ctx-level
/// emulation fields. REALITY callers never restore a cached SSL session.
pub fn build_reality_connector(chrome: bool) -> anyhow::Result<SslConnector> {
    let key = ConnectorKey {
        reality: true,
        skip_verify: true,
        pin: None,
        alpn: None,
        chrome,
    };
    shared_connector(key, || {
        let mut builder = base_builder(true)?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
        if chrome {
            apply_chrome_ctx(&mut builder)?;
            builder.set_cipher_list(CHROME_CIPHER_LIST)?;
            builder.set_alpn_protos(CHROME_ALPN_WIRE)?;
            builder.enable_ocsp_stapling();
            builder.enable_signed_cert_timestamps();
        }
        Ok(builder.build())
    })
}

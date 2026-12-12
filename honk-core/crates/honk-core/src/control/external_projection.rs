//! Loopback-only external DNS projection receiver, 168h scoped domain registry,
//! atomic snapshot persistence, and read-only SQLite hydrator.
//!
//! Allows an independent front-end DNS engine (such as OxiDNS on `:53`) to feed
//! resolved `(domain, scope -> IPs, ttl)` observations asynchronously into
//! honk-core's eBPF `RoutingProjection` without sharing a process or blocking
//! DNS queries. Scoped entries (`scope` / `outbound_group`) are isolated in the
//! 168h registry and union-projected into eBPF so cross-region resolutions never
//! evict sibling scopes.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use super::dns_control::DnsController;

const MAX_HTTP_REQ_BYTES: usize = 32 * 1024;
const DEFAULT_EXTERNAL_TTL_SECS: u64 = 7200;
const SEED_MAX_RECORDS: usize = 20000;
/// 168 hours (7 days) retention window aligned with OxiDNS query_recorder.
const REGISTRY_RETENTION_HOURS: u64 = 168;
const REGISTRY_RETENTION_MS: i64 = (REGISTRY_RETENTION_HOURS as i64) * 60 * 60 * 1000;
const SEED_LOOKBACK_MS: i64 = REGISTRY_RETENTION_MS;
const REGISTRY_MAX_ENTRIES: usize = 20000;
const SNAPSHOT_FLUSH_INTERVAL: Duration = Duration::from_secs(60);
const SNAPSHOT_FORMAT_VERSION: u32 = 1;
const DEFAULT_SCOPE: &str = "global";

pub(crate) fn snapshot_path_for_data_dir(data_dir: &str) -> Option<PathBuf> {
    let trimmed = data_dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(Path::new(trimmed).join("state").join("domain_registry.snapshot"))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn normalize_domain(raw: &str) -> Option<String> {
    let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    (!normalized.is_empty()).then_some(normalized)
}

fn normalize_scope(raw: Option<&str>) -> String {
    match raw.map(str::trim) {
        None | Some("") => DEFAULT_SCOPE.to_string(),
        Some(s) if s.eq_ignore_ascii_case(DEFAULT_SCOPE) => DEFAULT_SCOPE.to_string(),
        Some(s) => s.to_string(),
    }
}

#[derive(Default)]
pub(crate) struct ExternalProjectionStats {
    requests: AtomicU64,
    injected_ips: AtomicU64,
    seeded_domains: AtomicU64,
    seeded_ips: AtomicU64,
    snapshot_domains: AtomicU64,
    snapshot_ips: AtomicU64,
    errors: AtomicU64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RegistryRecord {
    domain: String,
    #[serde(default = "default_scope_string")]
    scope: String,
    #[serde(default)]
    v4: Vec<IpAddr>,
    #[serde(default)]
    v6: Vec<IpAddr>,
    #[serde(default = "default_ttl_secs")]
    ttl_secs: u64,
    observed_at_ms: i64,
}

fn default_scope_string() -> String {
    DEFAULT_SCOPE.to_string()
}

fn default_ttl_secs() -> u64 {
    DEFAULT_EXTERNAL_TTL_SECS
}

#[derive(Debug, Serialize, Deserialize)]
struct RegistrySnapshotFile {
    version: u32,
    saved_at_ms: i64,
    entries: Vec<RegistryRecord>,
}

#[derive(Default)]
struct LiveProjection {
    v4: Vec<IpAddr>,
    v6: Vec<IpAddr>,
    ttl: Duration,
}

/// In-memory 168h scoped domain registry backed by atomic disk snapshots.
#[derive(Default)]
pub(crate) struct DomainRegistry {
    /// Keyed by `(scope, domain)` so sibling outbound scopes never overwrite
    /// each other's resolved IP sets.
    entries: HashMap<(String, String), RegistryRecord>,
    dirty: bool,
}

impl DomainRegistry {
    pub(crate) fn new_shared() -> Arc<RwLock<Self>> {
        Arc::new(RwLock::new(Self::default()))
    }

    fn prune_expired_and_cap(&mut self, now_ms: i64) {
        let cutoff = now_ms.saturating_sub(REGISTRY_RETENTION_MS);
        let before = self.entries.len();
        self.entries
            .retain(|_, rec| rec.observed_at_ms >= cutoff && (!rec.v4.is_empty() || !rec.v6.is_empty()));
        if self.entries.len() > REGISTRY_MAX_ENTRIES {
            let mut order: Vec<((String, String), i64)> = self
                .entries
                .iter()
                .map(|(k, rec)| (k.clone(), rec.observed_at_ms))
                .collect();
            order.sort_by_key(|(_, ts)| *ts);
            let remove_count = self.entries.len().saturating_sub(REGISTRY_MAX_ENTRIES);
            for (key, _) in order.into_iter().take(remove_count) {
                self.entries.remove(&key);
            }
        }
        if self.entries.len() != before {
            self.dirty = true;
        }
    }

    /// Record a `(scope, domain -> v4, v6)` observation and return the merged
    /// non-expired `(v4, v6)` union across all active scopes for `domain` so
    /// eBPF `domain_routing_map` never loses sibling-scope IPs.
    fn record_and_merge(
        &mut self,
        scope: &str,
        domain: &str,
        v4: &[IpAddr],
        v6: &[IpAddr],
        ttl_secs: u64,
        observed_at_ms: i64,
        now_ms: i64,
    ) -> LiveProjection {
        let scope_norm = normalize_scope(Some(scope));
        let key = (scope_norm.clone(), domain.to_string());
        let entry = RegistryRecord {
            domain: domain.to_string(),
            scope: scope_norm,
            v4: v4.to_vec(),
            v6: v6.to_vec(),
            ttl_secs: ttl_secs.min(DEFAULT_EXTERNAL_TTL_SECS),
            observed_at_ms,
        };
        let replace = match self.entries.get(&key) {
            Some(prev) => observed_at_ms >= prev.observed_at_ms,
            None => true,
        };
        if replace {
            self.entries.insert(key, entry);
            self.dirty = true;
            if self.entries.len() > REGISTRY_MAX_ENTRIES + 512 {
                self.prune_expired_and_cap(now_ms);
            }
        }
        self.merged_ips_for_domain(domain, now_ms)
    }

    fn merged_ips_for_domain(&self, domain: &str, now_ms: i64) -> LiveProjection {
        let mut v4_set = BTreeSet::new();
        let mut v6_set = BTreeSet::new();
        let mut earliest_expiry = None::<i64>;
        for ((_, dom), rec) in &self.entries {
            let ttl_ms = rec.ttl_secs.min(DEFAULT_EXTERNAL_TTL_SECS) as i64 * 1000;
            let expiry = rec.observed_at_ms.saturating_add(ttl_ms);
            if dom == domain && rec.observed_at_ms <= now_ms && expiry > now_ms {
                v4_set.extend(rec.v4.iter().copied());
                v6_set.extend(rec.v6.iter().copied());
                earliest_expiry = Some(earliest_expiry.map_or(expiry, |first| first.min(expiry)));
            }
        }
        LiveProjection {
            v4: v4_set.into_iter().collect(),
            v6: v6_set.into_iter().collect(),
            ttl: Duration::from_millis(earliest_expiry.map_or(0, |expiry| (expiry - now_ms) as u64)),
        }
    }

    fn counts(&self) -> (usize, usize) {
        let total = self.entries.len();
        let scoped = self
            .entries
            .keys()
            .filter(|(scope, _)| scope != DEFAULT_SCOPE)
            .count();
        (total, scoped)
    }

    fn lookup_scopes(
        &self,
        domain: Option<&str>,
        ip: Option<IpAddr>,
        scope_filter: Option<&str>,
        now_ms: i64,
    ) -> (Vec<String>, Vec<IpAddr>, Vec<String>) {
        let cutoff = now_ms.saturating_sub(REGISTRY_RETENTION_MS);
        let filter_norm = scope_filter.map(|s| normalize_scope(Some(s)));
        let canonical_ip = ip.map(|a| a.to_canonical());
        let mut scopes = BTreeSet::new();
        let mut ips = BTreeSet::new();
        let mut owners = BTreeSet::new();

        for ((scope, dom), rec) in &self.entries {
            if rec.observed_at_ms < cutoff {
                continue;
            }
            if let Some(ref wanted) = filter_norm
                && scope != wanted
            {
                continue;
            }
            let dom_matches = domain.is_some_and(|d| d == dom);
            let ip_matches = canonical_ip.is_some_and(|q| {
                rec.v4.iter().any(|a| a.to_canonical() == q)
                    || rec.v6.iter().any(|a| a.to_canonical() == q)
            });
            if dom_matches || ip_matches {
                scopes.insert(scope.clone());
                owners.insert(dom.clone());
                if dom_matches {
                    for a in &rec.v4 {
                        ips.insert(*a);
                    }
                    for a in &rec.v6 {
                        ips.insert(*a);
                    }
                } else if let Some(q) = canonical_ip {
                    ips.insert(q);
                }
            }
        }

        (
            scopes.into_iter().collect(),
            ips.into_iter().collect(),
            owners.into_iter().collect(),
        )
    }

    fn snapshot_records(&mut self, now_ms: i64) -> Option<RegistrySnapshotFile> {
        if !self.dirty {
            return None;
        }
        self.prune_expired_and_cap(now_ms);
        let entries: Vec<RegistryRecord> = self.entries.values().cloned().collect();
        self.dirty = false;
        Some(RegistrySnapshotFile {
            version: SNAPSHOT_FORMAT_VERSION,
            saved_at_ms: now_ms,
            entries,
        })
    }
}

fn write_snapshot_atomic(path: &Path, snapshot: &RegistrySnapshotFile) -> anyhow::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension("snapshot.tmp");
    let serialized = serde_json::to_vec(snapshot)?;
    std::fs::write(&tmp_path, serialized)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp_path, path)?;
    Ok(())
}

fn read_snapshot_file(path: &Path, now_ms: i64) -> anyhow::Result<Vec<RegistryRecord>> {
    let raw = std::fs::read(path)?;
    let parsed: RegistrySnapshotFile = serde_json::from_slice(&raw)?;
    if parsed.version != SNAPSHOT_FORMAT_VERSION {
        anyhow::bail!("unsupported snapshot version {}", parsed.version);
    }
    let cutoff = now_ms.saturating_sub(REGISTRY_RETENTION_MS);
    Ok(parsed
        .entries
        .into_iter()
        .filter(|rec| {
            rec.observed_at_ms >= cutoff
                && !rec.domain.trim().is_empty()
                && (!rec.v4.is_empty() || !rec.v6.is_empty())
        })
        .collect())
}

#[derive(Debug, Deserialize)]
struct ProjectionPayload {
    #[serde(alias = "domain")]
    qname: Option<String>,
    #[serde(default)]
    resp_ip: Option<String>,
    #[serde(default)]
    ips: Vec<String>,
    #[serde(default)]
    rcode: Option<String>,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default, alias = "outbound_group")]
    scope: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScopedLookupResponse {
    found: bool,
    domain: Option<String>,
    ips: Vec<String>,
    owners: Vec<String>,
    applied_in_ebpf: bool,
    remaining_ttl_secs: u64,
    has_domain_bitmap: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    scopes: Vec<String>,
}

fn rcode_is_ok(rcode: Option<&str>) -> bool {
    match rcode.map(str::trim) {
        None | Some("") => true,
        Some(code) => {
            let compact: String = code
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != '_')
                .collect();
            compact.eq_ignore_ascii_case("noerror") || compact == "0"
        }
    }
}

fn parse_ips(payload: &ProjectionPayload) -> (Vec<IpAddr>, Vec<IpAddr>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut push_raw = |raw: &str| {
        for part in raw.split(|c| c == ',' || c == ';' || c == ' ') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
                    IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
                    _ => {}
                }
            }
        }
    };
    if let Some(ref s) = payload.resp_ip {
        push_raw(s);
    }
    for s in &payload.ips {
        push_raw(s);
    }
    (v4, v6)
}

fn parse_lookup_query(
    query: &str,
) -> Result<(Option<String>, Option<IpAddr>, Option<String>), &'static str> {
    let mut domain: Option<String> = None;
    let mut ip: Option<IpAddr> = None;
    let mut scope: Option<String> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_encoding::percent_decode_str(raw_key)
            .decode_utf8()
            .map_err(|_| "invalid query encoding")?;
        let val = percent_encoding::percent_decode_str(raw_val)
            .decode_utf8()
            .map_err(|_| "invalid query encoding")?;
        match key.as_ref() {
            "domain" => {
                domain = normalize_domain(&val);
            }
            "ip" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    ip = Some(trimmed.parse::<IpAddr>().map_err(|_| "invalid ip parameter")?);
                }
            }
            "scope" | "outbound_group" => {
                let trimmed = val.trim();
                if !trimmed.is_empty() {
                    scope = Some(normalize_scope(Some(trimmed)));
                }
            }
            _ => {}
        }
    }
    Ok((domain, ip, scope))
}

async fn handle_client(
    mut stream: TcpStream,
    controller: Arc<DnsController>,
    stats: Arc<ExternalProjectionStats>,
    registry: Arc<RwLock<DomainRegistry>>,
) {
    let mut buf = vec![0u8; 4096];
    let mut raw = Vec::with_capacity(1024);
    let mut header_end: Option<usize> = None;
    let mut content_length: usize = 0;

    let read_result = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let n = stream.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            if raw.len() > MAX_HTTP_REQ_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request too large",
                ));
            }
            if header_end.is_none()
                && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
            {
                let end = pos + 4;
                header_end = Some(end);
                if let Ok(hdrs) = std::str::from_utf8(&raw[..pos]) {
                    for line in hdrs.lines().skip(1) {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("content-length")
                        {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
            if let Some(end) = header_end
                && raw.len() >= end + content_length
            {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    })
    .await;

    if read_result.is_err() || matches!(read_result, Ok(Err(_))) {
        stats.errors.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let Some(end) = header_end else {
        return;
    };
    let head = std::str::from_utf8(&raw[..end]).unwrap_or("");
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("");
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

    let (status, body) = match (method, path) {
        ("GET", "/stats") | ("GET", "/health") => {
            let (registry_entries, scoped_entries) = registry.read().counts();
            let json = format!(
                "{{\"requests\":{},\"injected_ips\":{},\"seeded_domains\":{},\"seeded_ips\":{},\"snapshot_domains\":{},\"snapshot_ips\":{},\"registry_entries\":{},\"scoped_entries\":{},\"retention_hours\":{},\"errors\":{}}}",
                stats.requests.load(Ordering::Relaxed),
                stats.injected_ips.load(Ordering::Relaxed),
                stats.seeded_domains.load(Ordering::Relaxed),
                stats.seeded_ips.load(Ordering::Relaxed),
                stats.snapshot_domains.load(Ordering::Relaxed),
                stats.snapshot_ips.load(Ordering::Relaxed),
                registry_entries,
                scoped_entries,
                REGISTRY_RETENTION_HOURS,
                stats.errors.load(Ordering::Relaxed),
            );
            ("200 OK", json)
        }
        ("GET", "/lookup") => match parse_lookup_query(query) {
            Ok((domain, ip, scope_filter)) => {
                let live = controller.lookup_projection(domain.as_deref(), ip);
                let (scopes, reg_ips, reg_owners) = registry.read().lookup_scopes(
                    domain.as_deref(),
                    ip,
                    scope_filter.as_deref(),
                    now_unix_ms(),
                );
                let response = if let Some(ref wanted_scope) = scope_filter {
                    let found = !reg_ips.is_empty() || !reg_owners.is_empty();
                    ScopedLookupResponse {
                        found,
                        domain: live.domain.or(domain),
                        ips: reg_ips.into_iter().map(|a| a.to_string()).collect(),
                        owners: reg_owners,
                        applied_in_ebpf: found && live.applied_in_ebpf,
                        remaining_ttl_secs: if found { live.remaining_ttl_secs } else { 0 },
                        has_domain_bitmap: found && live.has_domain_bitmap,
                        scope: Some(wanted_scope.clone()),
                        scopes,
                    }
                } else {
                    ScopedLookupResponse {
                        found: live.found,
                        domain: live.domain,
                        ips: live.ips,
                        owners: live.owners,
                        applied_in_ebpf: live.applied_in_ebpf,
                        remaining_ttl_secs: live.remaining_ttl_secs,
                        has_domain_bitmap: live.has_domain_bitmap,
                        scope: (scopes.len() == 1).then(|| scopes[0].clone()),
                        scopes,
                    }
                };
                match serde_json::to_string(&response) {
                    Ok(json) => ("200 OK", json),
                    Err(_) => (
                        "500 Internal Server Error",
                        "{\"error\":\"serialization failed\"}".to_string(),
                    ),
                }
            }
            Err(msg) => ("400 Bad Request", format!("{{\"error\":\"{msg}\"}}")),
        },
        ("POST", "/projection") => {
            stats.requests.fetch_add(1, Ordering::Relaxed);
            let body_slice = &raw[end..raw.len().min(end + content_length)];
            match serde_json::from_slice::<ProjectionPayload>(body_slice) {
                Ok(payload) => {
                    if !rcode_is_ok(payload.rcode.as_deref()) {
                        ("204 No Content", String::new())
                    } else if let Some(qname) = payload.qname.as_deref().and_then(normalize_domain)
                    {
                        let (v4, v6) = parse_ips(&payload);
                        if v4.is_empty() && v6.is_empty() {
                            ("204 No Content", String::new())
                        } else {
                            let ttl_secs = payload.ttl.unwrap_or(DEFAULT_EXTERNAL_TTL_SECS);
                            let scope = normalize_scope(payload.scope.as_deref());
                            let now_ms = now_unix_ms();
                            let merged = registry.write().record_and_merge(
                                &scope,
                                &qname,
                                &v4,
                                &v6,
                                ttl_secs,
                                now_ms,
                                now_ms,
                            );
                            let injected = controller
                                .inject_external_projection(&qname, &merged.v4, &merged.v6, merged.ttl)
                                .await;
                            stats
                                .injected_ips
                                .fetch_add(injected as u64, Ordering::Relaxed);
                            (
                                "200 OK",
                                serde_json::json!({"injected": injected, "scope": scope}).to_string(),
                            )
                        }
                    } else {
                        ("204 No Content", String::new())
                    }
                }
                Err(err) => {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    debug!(%err, "Invalid external DNS projection payload");
                    ("400 Bad Request", "{\"error\":\"invalid json\"}".to_string())
                }
            }
        }
        _ => ("404 Not Found", "{\"error\":\"not found\"}".to_string()),
    };

    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
}

/// Bind and serve loopback-only external DNS projection pushes until cancelled.
pub(crate) async fn serve(
    listen_addr: SocketAddr,
    controller: Arc<DnsController>,
    stats: Arc<ExternalProjectionStats>,
    registry: Arc<RwLock<DomainRegistry>>,
) {
    if !listen_addr.ip().is_loopback() {
        warn!(%listen_addr, "Refusing non-loopback external_dns_projection_listen");
        return;
    }
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => {
            info!(%listen_addr, "External DNS projection bridge listening (loopback-only)");
            l
        }
        Err(err) => {
            warn!(%listen_addr, %err, "Failed to bind external DNS projection bridge");
            return;
        }
    };
    loop {
        match listener.accept().await {
            Ok((stream, _peer)) => {
                let controller = Arc::clone(&controller);
                let stats = Arc::clone(&stats);
                let registry = Arc::clone(&registry);
                tokio::spawn(handle_client(stream, controller, stats, registry));
            }
            Err(err) => {
                debug!(%err, "External DNS projection accept error");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct RecorderPayload {
    #[serde(default)]
    answers_json: Vec<RecorderAnswer>,
}

#[derive(Debug, Deserialize)]
struct RecorderAnswer {
    #[serde(default)]
    name: String,
    #[serde(default)]
    rr_type: String,
    #[serde(default)]
    ttl: u64,
    #[serde(default)]
    payload: Option<serde_json::Value>,
}

struct SeedEntry {
    v4: Vec<IpAddr>,
    v6: Vec<IpAddr>,
    ttl_secs: u64,
    observed_at_ms: i64,
}

fn read_oxidns_seed_entries(db_path: &Path) -> anyhow::Result<HashMap<String, SeedEntry>> {
    use rusqlite::{Connection, OpenFlags};

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(db_path, flags)?;
    let _ = conn.busy_timeout(Duration::from_millis(250));

    let records_table: String = conn.query_row(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%_records' LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    if !records_table
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        anyhow::bail!("unexpected recorder table name");
    }

    let now_ms = now_unix_ms();
    let cutoff_ms = now_ms.saturating_sub(SEED_LOOKBACK_MS);

    let sql = format!(
        "SELECT payload, created_at_ms FROM {records_table} WHERE created_at_ms >= ?1 AND has_response = 1 AND answer_count > 0 AND payload_codec = 0 AND (rcode = 'No Error' OR rcode = 'NoError' OR rcode = '0') ORDER BY id DESC LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(rusqlite::params![cutoff_ms, SEED_MAX_RECORDS as i64], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, i64>(1)?))
    })?;

    let mut entries: HashMap<String, SeedEntry> = HashMap::new();
    for (row, created_at_ms) in rows.flatten() {
        let Ok(parsed) = serde_json::from_slice::<RecorderPayload>(&row) else {
            continue;
        };
        if parsed.answers_json.is_empty() {
            continue;
        }
        // First answer name is the queried domain (or CNAME source).
        let Some(primary_domain) = normalize_domain(&parsed.answers_json[0].name) else {
            continue;
        };
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut min_ttl = u64::MAX;
        for ans in &parsed.answers_json {
            if !ans.rr_type.eq_ignore_ascii_case("A") && !ans.rr_type.eq_ignore_ascii_case("AAAA") {
                continue;
            }
            let ip_str = ans
                .payload
                .as_ref()
                .and_then(|p| p.get("ip"))
                .and_then(|v| v.as_str());
            if let Some(ip) = ip_str.and_then(|s| s.parse::<IpAddr>().ok()) {
                match ip {
                    IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
                    IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
                    _ => {}
                }
                if ans.ttl > 0 {
                    min_ttl = min_ttl.min(ans.ttl);
                }
            }
        }
        if v4.is_empty() && v6.is_empty() {
            continue;
        }
        entries.entry(primary_domain).or_insert(SeedEntry {
            v4,
            v6,
            ttl_secs: if min_ttl == u64::MAX {
                DEFAULT_EXTERNAL_TTL_SECS
            } else {
                min_ttl.max(DEFAULT_EXTERNAL_TTL_SECS)
            },
            observed_at_ms: created_at_ms,
        });
    }
    Ok(entries)
}

async fn flush_snapshot_if_dirty(snapshot_path: &Path, registry: &Arc<RwLock<DomainRegistry>>) {
    let maybe_snapshot = registry.write().snapshot_records(now_unix_ms());
    let Some(snapshot) = maybe_snapshot else {
        return;
    };
    let count = snapshot.entries.len();
    let path = snapshot_path.to_path_buf();
    match tokio::task::spawn_blocking(move || write_snapshot_atomic(&path, &snapshot)).await {
        Ok(Ok(())) => {
            debug!(path = %snapshot_path.display(), entries = count, "Flushed 168h domain registry snapshot");
        }
        Ok(Err(err)) => {
            warn!(path = %snapshot_path.display(), %err, "Failed to persist domain registry snapshot");
        }
        Err(err) => {
            warn!(path = %snapshot_path.display(), %err, "Domain registry snapshot task failed");
        }
    }
}

/// Hydrate immediately from the 168h snapshot file (millisecond cold start),
/// then supplement with any newer records from OxiDNS SQLite query DB, and
/// periodically persist dirty updates back to `<data_dir>/state/domain_registry.snapshot`.
pub(crate) async fn hydrate_and_persist(
    snapshot_path: Option<PathBuf>,
    db_path: String,
    controller: Arc<DnsController>,
    stats: Arc<ExternalProjectionStats>,
    registry: Arc<RwLock<DomainRegistry>>,
) {
    // Stage 1: Instant millisecond hydration from our 168h persistent snapshot.
    if let Some(ref snap_path) = snapshot_path
        && snap_path.exists()
    {
        let path_clone = snap_path.clone();
        let now_ms = now_unix_ms();
        match tokio::task::spawn_blocking(move || read_snapshot_file(&path_clone, now_ms)).await {
            Ok(Ok(records)) => {
                let mut domains = 0u64;
                let mut ips = 0u64;
                for rec in records {
                    let Some(dom) = normalize_domain(&rec.domain) else {
                        continue;
                    };
                    let merged = registry.write().record_and_merge(
                        &rec.scope,
                        &dom,
                        &rec.v4,
                        &rec.v6,
                        rec.ttl_secs,
                        rec.observed_at_ms,
                        now_ms,
                    );
                    let injected = controller
                        .inject_external_projection(
                            &dom,
                            &merged.v4,
                            &merged.v6,
                            merged.ttl,
                        )
                        .await;
                    if injected > 0 {
                        domains += 1;
                        ips += injected as u64;
                    }
                }
                registry.write().dirty = false;
                stats.snapshot_domains.fetch_add(domains, Ordering::Relaxed);
                stats.snapshot_ips.fetch_add(ips, Ordering::Relaxed);
                info!(
                    path = %snap_path.display(),
                    domains,
                    ips,
                    retention_hours = REGISTRY_RETENTION_HOURS,
                    "Hydrated eBPF domain routing projection from 168h persistent snapshot"
                );
            }
            Ok(Err(err)) => {
                warn!(path = %snap_path.display(), %err, "Failed to load 168h domain registry snapshot; falling back to query DB");
            }
            Err(err) => {
                warn!(path = %snap_path.display(), %err, "Domain registry snapshot load task failed");
            }
        }
    }

    // Stage 2: Supplement from OxiDNS SQLite query_recorder DB (168h window).
    if !db_path.is_empty() {
        let path = PathBuf::from(&db_path);
        if path.exists() {
            let result = tokio::task::spawn_blocking(move || read_oxidns_seed_entries(&path)).await;
            match result {
                Ok(Ok(entries)) => {
                    let now_ms = now_unix_ms();
                    let mut domains = 0u64;
                    let mut ips = 0u64;
                    for (domain, entry) in entries {
                        let merged = registry.write().record_and_merge(
                            DEFAULT_SCOPE,
                            &domain,
                            &entry.v4,
                            &entry.v6,
                            entry.ttl_secs,
                            entry.observed_at_ms,
                            now_ms,
                        );
                        let injected = controller
                            .inject_external_projection(
                                &domain,
                                &merged.v4,
                                &merged.v6,
                                merged.ttl,
                            )
                            .await;
                        if injected > 0 {
                            domains += 1;
                            ips += injected as u64;
                        }
                    }
                    stats.seeded_domains.fetch_add(domains, Ordering::Relaxed);
                    stats.seeded_ips.fetch_add(ips, Ordering::Relaxed);
                    info!(
                        path = %db_path,
                        domains,
                        ips,
                        retention_hours = REGISTRY_RETENTION_HOURS,
                        "Hydrated eBPF domain routing projection from external DNS query DB"
                    );
                }
                Ok(Err(err)) => {
                    warn!(path = %db_path, %err, "External DNS projection seed hydration skipped");
                }
                Err(err) => {
                    warn!(path = %db_path, %err, "External DNS projection seed task failed");
                }
            }
        } else {
            debug!(path = %db_path, "External DNS projection seed DB not present; skipping hydration");
        }
    }

    // Stage 3: Initial flush + periodic 60s dirty persistence loop.
    let Some(snap_path) = snapshot_path else {
        return;
    };
    flush_snapshot_if_dirty(&snap_path, &registry).await;

    let mut tick = tokio::time::interval(SNAPSHOT_FLUSH_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tick.tick().await; // consume immediate tick
    loop {
        tick.tick().await;
        flush_snapshot_if_dirty(&snap_path, &registry).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_comma_separated_oxidns_resp_ip_payload() {
        let json = r#"{"qname":"www.baidu.com","qtype":"A","rcode":"NoError","resp_ip":"180.101.49.44,180.101.51.73"}"#;
        let payload: ProjectionPayload = serde_json::from_str(json).unwrap();
        assert!(rcode_is_ok(payload.rcode.as_deref()));
        assert!(payload.scope.is_none());
        let (v4, v6) = parse_ips(&payload);
        assert_eq!(v4.len(), 2);
        assert!(v6.is_empty());
        assert_eq!(v4[0], "180.101.49.44".parse::<IpAddr>().unwrap());
        assert_eq!(v4[1], "180.101.51.73".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parses_optional_scope_and_outbound_group_alias() {
        let p1: ProjectionPayload = serde_json::from_str(
            r#"{"qname":"netflix.com","ips":["52.1.2.3"],"scope":"G_tw_nat_vless"}"#,
        )
        .unwrap();
        assert_eq!(normalize_scope(p1.scope.as_deref()), "G_tw_nat_vless");

        let p2: ProjectionPayload = serde_json::from_str(
            r#"{"qname":"netflix.com","ips":["52.9.9.9"],"outbound_group":"Proxy"}"#,
        )
        .unwrap();
        assert_eq!(normalize_scope(p2.scope.as_deref()), "Proxy");
    }

    #[test]
    fn skips_nxdomain_and_handles_no_error_variants() {
        assert!(rcode_is_ok(Some("NoError")));
        assert!(rcode_is_ok(Some("No Error")));
        assert!(rcode_is_ok(Some("0")));
        assert!(rcode_is_ok(None));
        assert!(!rcode_is_ok(Some("NXDomain")));
        assert!(!rcode_is_ok(Some("SERVFAIL")));
    }

    #[test]
    fn test_parse_lookup_query_handles_domain_ip_and_scope() {
        let (dom, ip, scope) =
            parse_lookup_query("domain=WWW.Netflix.com.&ip=52.1.2.3&scope=G_tw_nat_vless").unwrap();
        assert_eq!(dom.as_deref(), Some("www.netflix.com"));
        assert_eq!(ip, Some("52.1.2.3".parse::<IpAddr>().unwrap()));
        assert_eq!(scope.as_deref(), Some("G_tw_nat_vless"));

        let (dom6, ip6, scope6) =
            parse_lookup_query("ip=2001%3A4860%3A4860%3A%3A8888&domain=&outbound_group=Proxy")
                .unwrap();
        assert!(dom6.is_none());
        assert_eq!(ip6, Some("2001:4860:4860::8888".parse::<IpAddr>().unwrap()));
        assert_eq!(scope6.as_deref(), Some("Proxy"));

        assert!(parse_lookup_query("ip=not-an-ip").is_err());
    }

    #[test]
    fn scoped_projection_preserves_sibling_scope_ips_without_eviction() {
        let mut reg = DomainRegistry::default();
        let now = 1_700_000_000_000i64;
        let ip_global: IpAddr = "52.1.1.1".parse().unwrap();
        let ip_tw: IpAddr = "203.69.1.2".parse().unwrap();

        let global = reg.record_and_merge("global", "netflix.com", &[ip_global], &[], 7200, now, now);
        assert_eq!(global.v4, vec![ip_global]);

        // Recording a second outbound scope must union IPs for eBPF while keeping scopes isolated.
        let both = reg.record_and_merge("G_tw_nat_vless", "netflix.com", &[ip_tw], &[], 1, now, now);
        assert_eq!(both.v4, vec![ip_global, ip_tw]);
        assert_eq!(both.ttl, Duration::from_secs(1));
        let after = reg.merged_ips_for_domain("netflix.com", now + 1000);
        assert_eq!(after.v4, vec![ip_global]);
        assert_eq!(after.ttl, Duration::from_secs(7199));
        assert_eq!(reg.counts(), (2, 1));

        let (scopes_tw, ips_tw, _) = reg.lookup_scopes(Some("netflix.com"), None, Some("G_tw_nat_vless"), now);
        assert_eq!(scopes_tw, vec!["G_tw_nat_vless".to_string()]);
        assert_eq!(ips_tw, vec![ip_tw]);

        let (scopes_g, ips_g, _) = reg.lookup_scopes(Some("netflix.com"), None, Some("global"), now);
        assert_eq!(scopes_g, vec!["global".to_string()]);
        assert_eq!(ips_g, vec![ip_global]);
    }

    #[test]
    fn snapshot_roundtrip_persists_and_prunes_expired_168h_entries() {
        let now = 1_700_000_000_000i64;
        let fresh_ts = now - 24 * 60 * 60 * 1000; // 24h ago (within 168h)
        let expired_ts = now - 169 * 60 * 60 * 1000; // 169h ago (expired)

        let mut reg = DomainRegistry::default();
        let ip_fresh: IpAddr = "1.1.1.1".parse().unwrap();
        let ip_old: IpAddr = "8.8.8.8".parse().unwrap();
        reg.record_and_merge("global", "fresh.example", &[ip_fresh], &[], 7200, fresh_ts, now);
        reg.record_and_merge("Proxy", "old.example", &[ip_old], &[], 7200, expired_ts, now);

        let snap = reg.snapshot_records(now).expect("dirty registry produces snapshot");
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].domain, "fresh.example");

        let dir = std::env::temp_dir().join(format!("honk-snap-test-{}", std::process::id()));
        let path = dir.join("domain_registry.snapshot");
        write_snapshot_atomic(&path, &snap).unwrap();

        let loaded = read_snapshot_file(&path, now).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].domain, "fresh.example");
        assert_eq!(loaded[0].v4, vec![ip_fresh]);
        assert!(reg.merged_ips_for_domain("fresh.example", now).v4.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

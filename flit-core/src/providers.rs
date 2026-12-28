use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use honk_config::{Config, node::Node, subscription::Subscription};
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

const ROOT: &str = "/var/lib/flit/state/providers";
const MAX_SUBSCRIPTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_SUBSCRIPTION_REDIRECTS: usize = 5;
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize, Deserialize)]
struct Cache {
    updated: u64,
    nodes: Vec<Node>,
}

#[derive(Serialize)]
pub struct Provider {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    pub cached_nodes: usize,
    pub updated_unix: Option<u64>,
}

pub fn id(subscription: &Subscription) -> Uuid {
    let identity = serde_json::to_vec(&(
        &subscription.name,
        &subscription.url,
        &subscription.user_agent,
        &subscription.headers,
        &subscription.download_detour,
        &subscription.sub_type,
    ))
    .expect("serialize subscription identity");
    Uuid::new_v5(&Uuid::NAMESPACE_URL, &identity)
}

pub fn list(subscriptions: Vec<Subscription>, store: bool) -> Vec<Provider> {
    subscriptions
        .into_iter()
        .map(|subscription| {
            let cache =
                (store && subscription.cache).then(|| read_cache(id(&subscription))).flatten();
            Provider {
                id: id(&subscription),
                name: subscription.name,
                enabled: subscription.enabled,
                cached_nodes: cache.as_ref().map_or(0, |cache| cache.nodes.len()),
                updated_unix: cache.map(|cache| cache.updated),
            }
        })
        .collect()
}

pub async fn populate(config: &mut Config) {
    if !config.subscriptions.iter().any(|source| source.enabled) {
        return;
    }
    let mut pending = tokio::task::JoinSet::new();
    let concurrent = Arc::new(tokio::sync::Semaphore::new(4));
    let mut results = HashMap::new();
    for (position, subscription) in config
        .subscriptions
        .iter()
        .filter(|source| source.enabled)
        .cloned()
        .enumerate()
    {
        let cache = (config.global.store_subscribe && subscription.cache)
            .then(|| read_cache(id(&subscription)))
            .flatten();
        if let Some(cache) = cache {
            results.insert(position, cache.nodes);
            continue;
        }
        let concurrent = concurrent.clone();
        let store = config.global.store_subscribe;
        pending.spawn(async move {
            let _permit = concurrent
                .acquire_owned()
                .await
                .expect("provider semaphore remains open");
            let result = fetch(subscription, store).await;
            (position, result)
        });
    }
    while let Some(result) = pending.join_next().await {
        match result {
            Ok((position, Ok(nodes))) => {
                results.insert(position, nodes);
            }
            Ok((position, Err(err))) => {
                eprintln!("Flit could not load subscription {}: {err:#}", position + 1);
            }
            Err(err) => eprintln!("Flit provider task: {err}"),
        }
    }
    let mut known: HashSet<_> = config.nodes.iter().map(|node| node.id).collect();
    let mut results: Vec<_> = results.into_iter().collect();
    results.sort_unstable_by_key(|(position, _)| *position);
    let mut added = false;
    for (_, nodes) in results {
        for node in nodes {
            if known.insert(node.id) {
                config.nodes.push(node);
                added = true;
            }
        }
    }
    if added {
        for sub in &mut config.subscriptions {
            sub.id = id(sub);
        }
        honk_config::parser::resolve_group_filters(
            &mut config.groups,
            &config.nodes,
            &config.subscriptions,
        );
    }
}

pub async fn refresh(subscription: Subscription, config: Config) -> Result<Vec<Node>> {
    fetch(subscription, config.global.store_subscribe).await
}

async fn fetch(mut subscription: Subscription, store: bool) -> Result<Vec<Node>> {
    ensure!(subscription.enabled, "subscription is disabled");
    subscription.id = id(&subscription);
    let body = tokio::time::timeout(SUBSCRIPTION_TIMEOUT, download_subscription_body(&subscription))
        .await
        .context("subscription fetch timed out")??;
    let nodes = parse_subscription_body(&body, subscription.id)?;
    if store && subscription.cache {
        let dir = Path::new(ROOT);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(dir)?;
        let mut cache = tempfile::NamedTempFile::new_in(dir)?;
        let content = Cache {
            updated: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            nodes: nodes.clone(),
        };
        serde_json::to_writer(cache.as_file_mut(), &content)?;
        cache.flush()?;
        cache.as_file().sync_all()?;
        cache
            .persist(cache_path(subscription.id))
            .context("store Flit provider cache")?;
    }
    Ok(nodes)
}

fn webpki_tls_connector() -> TlsConnector {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

async fn download_subscription_body(subscription: &Subscription) -> Result<String> {
    let mut current_url = url::Url::parse(subscription.url.trim())
        .with_context(|| format!("invalid subscription URL '{}'", subscription.url))?;
    let initial_origin = (
        current_url.scheme().to_string(),
        current_url.host_str().unwrap_or("").to_ascii_lowercase(),
        current_url.port_or_known_default().unwrap_or(0),
    );

    for _ in 0..=MAX_SUBSCRIPTION_REDIRECTS {
        let scheme = current_url.scheme();
        ensure!(
            matches!(scheme, "http" | "https"),
            "unsupported subscription scheme '{scheme}'"
        );
        let host = current_url
            .host_str()
            .context("subscription URL missing host")?
            .to_string();
        let port = current_url
            .port_or_known_default()
            .context("subscription URL missing port")?;
        let path_and_query = match current_url.query() {
            Some(q) => format!("{}?{q}", current_url.path()),
            None => {
                let p = current_url.path();
                if p.is_empty() { "/".to_string() } else { p.to_string() }
            }
        };
        let authority = match current_url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.clone(),
        };

        let mut req = format!(
            "GET {path_and_query} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n",
            subscription.user_agent.as_deref().unwrap_or("flit-core/0.2")
        );
        let same_origin = (scheme.to_string(), host.to_ascii_lowercase(), port) == initial_origin;
        if same_origin {
            for hdr in &subscription.headers {
                if !hdr.key.contains(['\r', '\n']) && !hdr.value.contains(['\r', '\n']) {
                    req.push_str(&format!("{}: {}\r\n", hdr.key, hdr.value));
                }
            }
        }
        req.push_str("\r\n");

        let connect_host = host.trim_matches(['[', ']']);
        let tcp = TcpStream::connect((connect_host, port))
            .await
            .with_context(|| format!("connect to {host}:{port}"))?;
        let _ = tcp.set_nodelay(true);

        let (status, headers, raw_body) = if scheme == "https" {
            let connector = webpki_tls_connector();
            let sni = ServerName::try_from(host.trim_matches(['[', ']']).to_string())
                .map_err(|_| anyhow::anyhow!("invalid TLS ServerName '{host}'"))?;
            let tls = connector
                .connect(sni, tcp)
                .await
                .context("subscription TLS handshake failed")?;
            exchange_http1_get(tls, req.as_bytes()).await?
        } else {
            exchange_http1_get(tcp, req.as_bytes()).await?
        };

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let loc = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                .map(|(_, v)| v.as_str())
                .context("HTTP redirect missing Location header")?;
            current_url = current_url
                .join(loc)
                .with_context(|| format!("invalid redirect Location '{loc}'"))?;
            continue;
        }
        ensure!(
            (200..300).contains(&status),
            "subscription HTTP status {status}"
        );
        let body_bytes = if headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"))
        {
            decode_chunked(&raw_body)?
        } else {
            raw_body
        };
        return String::from_utf8(body_bytes).context("subscription response is not valid UTF-8");
    }
    bail!("subscription exceeded {MAX_SUBSCRIPTION_REDIRECTS} redirects")
}

async fn exchange_http1_get<S>(
    mut stream: S,
    request_bytes: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request_bytes).await?;
    stream.flush().await?;

    let mut raw = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        ensure!(
            raw.len() + n <= MAX_SUBSCRIPTION_BYTES + 65536,
            "subscription response exceeds 8 MiB limit"
        );
        raw.extend_from_slice(&chunk[..n]);
    }

    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        bail!("malformed HTTP response header");
    };
    let head_str = std::str::from_utf8(&raw[..hdr_end]).context("non-UTF8 HTTP headers")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().context("missing HTTP status line")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing HTTP status code")?
        .parse()
        .context("invalid HTTP status code")?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let body = raw[hdr_end + 4..].to_vec();
    ensure!(
        body.len() <= MAX_SUBSCRIPTION_BYTES,
        "subscription body exceeds 8 MiB limit"
    );
    Ok((status, headers, body))
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let Some(line_end) = input.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_hex = std::str::from_utf8(&input[..line_end])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16).context("invalid chunk size")?;
        input = &input[line_end + 2..];
        if size == 0 {
            break;
        }
        ensure!(input.len() >= size + 2, "truncated HTTP chunk");
        ensure!(
            out.len() + size <= MAX_SUBSCRIPTION_BYTES,
            "chunked body exceeds 8 MiB limit"
        );
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

pub(crate) fn parse_subscription_body(raw: &str, subscription_id: Uuid) -> Result<Vec<Node>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let decoded_cow = if !trimmed.contains("://") {
        let compact: String = trimmed.chars().filter(|c| !c.is_whitespace()).collect();
        decode_base64_flexible(&compact)
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|s| s.contains("://"))
    } else {
        None
    };
    let text = decoded_cow.as_deref().unwrap_or(trimmed);

    let mut nodes = Vec::new();
    let mut seen = HashSet::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || !line.contains("://") {
            continue;
        }
        if let Ok(mut node) = Node::from_share_link(line) {
            node.subscription_id = Some(subscription_id);
            node.id = node.derive_id();
            if seen.insert(node.id) {
                nodes.push(node);
            }
        }
    }
    Ok(nodes)
}

fn decode_base64_flexible(s: &str) -> Option<Vec<u8>> {
    let std_norm = s.replace('-', "+").replace('_', "/");
    let padded = match std_norm.len() % 4 {
        0 => std_norm,
        2 => format!("{std_norm}=="),
        3 => format!("{std_norm}="),
        _ => return None,
    };
    base64::engine::general_purpose::STANDARD.decode(padded).ok()
}

fn cache_path(id: Uuid) -> PathBuf {
    Path::new(ROOT).join(format!("{id}.json"))
}

fn read_cache(id: Uuid) -> Option<Cache> {
    let mut file = std::fs::File::open(cache_path(id))
        .ok()?
        .take(16 * 1024 * 1024 + 1);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    if bytes.len() > 16 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::types::NodeProtocol;

    #[test]
    fn parse_subscription_body_decodes_raw_and_base64_flit_share_links() {
        let tok1 = "11".repeat(32);
        let tok2 = "22".repeat(32);
        let raw = format!(
            "# comment\nflit://{tok1}@bwg.wwa.im:8443?sni=bwg.wwa.im&lanes=5#bwg_lane\nflit://{tok2}@dmit.wwa.im:8443?sni=dmit.wwa.im&lanes=4#dmit_lane\n"
        );
        let sub_id = Uuid::from_u128(0x1234);
        let parsed_raw = parse_subscription_body(&raw, sub_id).unwrap();
        assert_eq!(parsed_raw.len(), 2);
        assert_eq!(parsed_raw[0].protocol(), NodeProtocol::Flit);
        assert_eq!(parsed_raw[0].name, "bwg_lane");
        assert_eq!(parsed_raw[0].subscription_id, Some(sub_id));
        assert_eq!(parsed_raw[1].name, "dmit_lane");

        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_bytes());
        let parsed_b64 = parse_subscription_body(&b64, sub_id).unwrap();
        assert_eq!(parsed_b64.len(), 2);
        assert_eq!(parsed_b64[0].id, parsed_raw[0].id);
        assert_eq!(parsed_b64[1].id, parsed_raw[1].id);
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_custom_headers_and_parses_flit_nodes() {
        use tokio::net::TcpListener;

        let target_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_lis.local_addr().unwrap();
        let tok = "ab".repeat(32);
        let body_link = format!("flit://{tok}@bwg.wwa.im:8443?sni=bwg.wwa.im#bwg_lane\n");
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_lis.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = std::str::from_utf8(&buf[..n]).unwrap().to_ascii_lowercase();
            assert!(
                !req_text.contains("authorization:"),
                "cross-origin redirect leaked Authorization header: {req_text}"
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body_link.len(),
                body_link
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let origin_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_lis.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = origin_lis.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = std::str::from_utf8(&buf[..n]).unwrap().to_ascii_lowercase();
            assert!(req_text.contains("authorization: bearer secret-sub-token"));
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/sub\r\nConnection: close\r\n\r\n",
                target_addr.port()
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let mut sub = Subscription {
            name: "redir_sub".into(),
            url: format!("http://127.0.0.1:{}/start", origin_addr.port()),
            enabled: true,
            ..Default::default()
        };
        sub.headers
            .push(honk_config::subscription::SubscriptionHeader {
                key: "Authorization".into(),
                value: "Bearer secret-sub-token".into(),
            });
        let downloaded = download_subscription_body(&sub).await.unwrap();
        target_task.await.unwrap();
        let nodes = parse_subscription_body(&downloaded, Uuid::from_u128(1)).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].name, "bwg_lane");
    }
}

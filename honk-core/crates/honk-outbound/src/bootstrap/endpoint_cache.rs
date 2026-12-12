use std::io;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lru::LruCache;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;

use super::{BootstrapResolver, QueryFamilies, resolve_with_inner};

const MAX_ENDPOINTS: NonZeroUsize = NonZeroUsize::new(256).unwrap();
const MAX_TTL: Duration = Duration::from_secs(300);

type CacheKey = (Option<BootstrapResolver>, String);
type LookupSlot = Arc<AsyncMutex<Option<CachedAddresses>>>;

struct CachedAddresses {
    ips: Vec<IpAddr>,
    expires: Instant,
}

pub(super) struct EndpointCache {
    entries: Mutex<LruCache<CacheKey, LookupSlot>>,
}

impl EndpointCache {
    pub(super) fn new() -> Self {
        Self {
            entries: Mutex::new(LruCache::new(MAX_ENDPOINTS)),
        }
    }

    pub(super) async fn resolve(
        &self,
        resolver: Option<BootstrapResolver>,
        host: &str,
    ) -> io::Result<Vec<IpAddr>> {
        let key = (resolver, host.to_ascii_lowercase());
        let slot = self
            .entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_or_insert(key, || Arc::new(AsyncMutex::new(None)))
            .clone();

        // Let a single lookup refresh an expired endpoint for concurrent dials.
        let mut entry = slot.lock().await;
        let started = Instant::now();
        if let Some(value) = entry.as_ref().filter(|value| value.expires > started) {
            return Ok(value.ips.clone());
        }
        let records = resolve_with_inner(
            resolver,
            host,
            QueryFamilies::Both { prefer_v6: false },
            None,
            || std::future::ready(Ok(())),
        )
        .await?;
        let ips = records.ips;
        *entry = records
            .min_ttl
            .filter(|ttl| *ttl > 0)
            .map(|ttl| CachedAddresses {
                ips: ips.clone(),
                expires: started + Duration::from_secs(ttl.into()).min(MAX_TTL),
            });
        Ok(ips)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU8, Ordering};

    use tokio::net::UdpSocket;

    use super::*;

    #[tokio::test]
    async fn concurrent_dials_share_the_node_address_until_dns_ttl_expires() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let resolver = Some(BootstrapResolver {
            server: server.local_addr().unwrap(),
            use_tcp: false,
        });
        let queries = Arc::new(AtomicU8::new(0));
        let a_queries = Arc::clone(&queries);
        let mock = tokio::spawn(async move {
            let mut packet = [0_u8; 512];
            loop {
                let (len, peer) = server.recv_from(&mut packet).await.unwrap();
                let is_a = packet[len - 4..len - 2] == [0, 1];
                let mut response = packet[..len].to_vec();
                response[2..4].copy_from_slice(&[0x81, 0x80]);
                if is_a {
                    response[7] = 1;
                    let index = a_queries.fetch_add(1, Ordering::Relaxed) + 1;
                    response.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]);
                    response.extend_from_slice(&[192, 0, 2, index]);
                }
                server.send_to(&response, peer).await.unwrap();
            }
        });

        let cache = EndpointCache::new();
        let (first, concurrent) = tokio::join!(
            cache.resolve(resolver, "node.test"),
            cache.resolve(resolver, "node.test")
        );
        assert_eq!(first.unwrap(), concurrent.unwrap());
        assert_eq!(queries.load(Ordering::Relaxed), 1);

        tokio::time::sleep(Duration::from_millis(1_050)).await;
        let refreshed = cache.resolve(resolver, "node.test").await.unwrap();
        assert_eq!(refreshed, vec!["192.0.2.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(queries.load(Ordering::Relaxed), 2);
        mock.abort();
    }
}

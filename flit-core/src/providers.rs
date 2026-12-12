use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use honk_config::{Config, node::Node, subscription::Subscription};
use honk_core::subscription::SubscriptionManager;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const ROOT: &str = "/var/lib/flit/state/providers";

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
        &subscription.name, &subscription.url, &subscription.user_agent, &subscription.headers,
        &subscription.download_detour, &subscription.sub_type,
    )).expect("serialize subscription identity");
    Uuid::new_v5(&Uuid::NAMESPACE_URL, &identity)
}

pub fn list(subscriptions: Vec<Subscription>, store: bool) -> Vec<Provider> {
    subscriptions.into_iter().map(|subscription| {
        let cache = (store && subscription.cache).then(|| read_cache(id(&subscription))).flatten();
        Provider {
            id: id(&subscription),
            name: subscription.name,
            enabled: subscription.enabled,
            cached_nodes: cache.as_ref().map_or(0, |cache| cache.nodes.len()),
            updated_unix: cache.map(|cache| cache.updated),
        }
    }).collect()
}

pub async fn populate(config: &mut Config) {
    if !config.subscriptions.iter().any(|source| source.enabled) {
        return;
    }
    let mut pending = tokio::task::JoinSet::new();
    let concurrent = std::sync::Arc::new(tokio::sync::Semaphore::new(4));
    let mut results = HashMap::new();
    let routed = config.subscriptions.iter().any(needs_routing);
    let manager = if routed {
        let mut bootstrap = config.clone();
        include_cached_nodes(&mut bootstrap);
        SubscriptionManager::for_gateway(bootstrap)
    } else {
        SubscriptionManager::new()
    };
    let Ok(manager) = manager.map(Arc::new) else {
        eprintln!("Flit could not initialize subscription downloads");
        include_cached_nodes(config);
        return;
    };
    for (position, subscription) in config.subscriptions.iter().filter(|source| source.enabled).cloned().enumerate() {
        let cache = (config.global.store_subscribe && subscription.cache)
            .then(|| read_cache(id(&subscription))).flatten();
        if let Some(cache) = cache {
            results.insert(position, cache.nodes);
            continue;
        }
        let concurrent = concurrent.clone();
        let manager = manager.clone();
        let store = config.global.store_subscribe;
        pending.spawn(async move {
            let _permit = concurrent.acquire_owned().await.expect("provider semaphore remains open");
            let result = fetch(&manager, subscription, store).await;
            (position, result)
        });
    }
    while let Some(result) = pending.join_next().await {
        match result {
            Ok((position, Ok(nodes))) => { results.insert(position, nodes); }
            Ok((position, Err(_))) => eprintln!("Flit could not load subscription {}", position + 1),
            Err(err) => eprintln!("Flit provider task: {err}"),
        }
    }
    let mut known: HashSet<_> = config.nodes.iter().map(|node| node.id).collect();
    let mut results: Vec<_> = results.into_iter().collect();
    results.sort_unstable_by_key(|(position, _)| *position);
    for (_, nodes) in results {
        config.nodes.extend(nodes.into_iter().filter(|node| known.insert(node.id)));
    }
}

pub async fn refresh(subscription: Subscription, mut config: Config) -> Result<Vec<Node>> {
    let store = config.global.store_subscribe;
    let manager = if needs_routing(&subscription) {
        include_cached_nodes(&mut config);
        SubscriptionManager::for_gateway(config)?
    } else {
        SubscriptionManager::new()?
    };
    fetch(&manager, subscription, store).await
}

fn needs_routing(subscription: &Subscription) -> bool {
    subscription.enabled && !matches!(subscription.download_detour.as_str(), "" | "direct")
}

fn include_cached_nodes(config: &mut Config) {
    if !config.global.store_subscribe {
        return;
    }
    let mut known: HashSet<_> = config.nodes.iter().map(|node| node.id).collect();
    for subscription in config.subscriptions.iter().filter(|source| source.enabled && source.cache) {
        if let Some(cache) = read_cache(id(subscription)) {
            config.nodes.extend(cache.nodes.into_iter().filter(|node| known.insert(node.id)));
        }
    }
}

async fn fetch(manager: &SubscriptionManager, mut subscription: Subscription, store: bool) -> Result<Vec<Node>> {
    ensure!(subscription.enabled, "subscription is disabled");
    subscription.id = id(&subscription);
    if subscription.download_detour.is_empty() {
        subscription.download_detour = "direct".into();
    }
    let nodes = manager.fetch(&subscription).await?;
    if store && subscription.cache {
        let dir = Path::new(ROOT);
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let mut cache = tempfile::NamedTempFile::new_in(dir)?;
        let content = Cache { updated: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(), nodes: nodes.clone() };
        serde_json::to_writer(cache.as_file_mut(), &content)?;
        cache.flush()?;
        cache.as_file().sync_all()?;
        cache.persist(cache_path(subscription.id)).context("store Flit provider cache")?;
    }
    Ok(nodes)
}

fn cache_path(id: Uuid) -> PathBuf {
    Path::new(ROOT).join(format!("{id}.json"))
}

fn read_cache(id: Uuid) -> Option<Cache> {
    let mut file = std::fs::File::open(cache_path(id)).ok()?.take(16 * 1024 * 1024 + 1);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    if bytes.len() > 16 * 1024 * 1024 {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

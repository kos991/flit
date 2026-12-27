use std::{
    collections::HashMap,
    fs::{File, OpenOptions},
    io::Write,
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use honk_config::parser::{
    LoadedConfig, SourceLimits, load_dae_sources,
    source_edit::{
        SubscriptionOptions, append_node_source, append_subscription_source, remove_node_source,
        remove_subscription_source,
    },
};
use honk_config::subscription::Subscription;
use honk_config::types::NodeProtocol;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod app_catalog;
pub mod backup;
#[cfg(target_os = "linux")]
mod restore;
#[cfg(unix)]
pub mod supervisor;
pub mod vault;

#[derive(Clone, Serialize, Deserialize)]
pub struct Source {
    pub path: String,
    pub revision: String,
    pub content: Arc<str>,
}

#[derive(Serialize, Deserialize)]
pub struct Backup {
    pub format: String,
    pub sources: Vec<Source>,
}

pub fn revision(sources: &[Source]) -> String {
    let mut rows: Vec<_> = sources
        .iter()
        .map(|source| (&source.path, &source.revision))
        .collect();
    rows.sort_unstable();
    let mut hash = Sha256::new();
    for (path, revision) in rows {
        hash.update(path.len().to_le_bytes());
        hash.update(path.as_bytes());
        hash.update(revision.as_bytes());
    }
    format!("{:x}", hash.finalize())
}

pub type SealCallback = Arc<dyn Fn() -> Result<(), EditError> + Send + Sync>;

pub struct ConfigFiles {
    entry: PathBuf,
    writes: Mutex<()>,
    seal_hook: Option<SealCallback>,
}

impl ConfigFiles {
    pub fn open(entry: &Path) -> Result<Self> {
        Ok(Self {
            entry: entry.canonicalize()?,
            writes: Mutex::new(()),
            seal_hook: None,
        })
    }

    pub fn with_seal_hook(mut self, hook: SealCallback) -> Self {
        self.seal_hook = Some(hook);
        self
    }

    pub(crate) fn notify_seal(&self) -> Result<(), EditError> {
        if let Some(hook) = &self.seal_hook {
            hook()?;
        }
        Ok(())
    }

    pub fn subscriptions(&self) -> Result<(Vec<Subscription>, bool)> {
        let config = self.load()?.config;
        Ok((config.subscriptions, config.global.store_subscribe))
    }

    pub fn add_subscription(&self, name: &str, url: &str) -> Result<Source, EditError> {
        let loaded = self.load().map_err(|_| EditError::Storage)?;
        if name.is_empty()
            || loaded
                .config
                .subscriptions
                .iter()
                .any(|source| source.name == name)
        {
            return Err(EditError::Invalid(
                "the subscription name is empty or already in use".into(),
            ));
        }
        let target = loaded
            .sources
            .iter()
            .find(|source| source.path.ends_with("config.d/10-nodes.dae"))
            .or_else(|| loaded.sources.first())
            .ok_or(EditError::UnknownSource)?;
        let content =
            append_subscription_source(target, name, url, &SubscriptionOptions::default())
                .map_err(|_| {
                    EditError::Invalid("the subscription URL or name is invalid".into())
                })?;
        let path = self
            .relative_path(&target.path)
            .map_err(|_| EditError::Storage)?;
        self.write(&path, &digest(&target.content), &content)
    }

    pub fn remove_subscription(&self, requested: &Subscription) -> Result<Source, EditError> {
        let loaded = self.load().map_err(|_| EditError::Storage)?;
        let mut change = None;
        for target in &loaded.sources {
            if let Some(candidate) =
                remove_subscription_source(target, requested, &loaded.config.assets).map_err(
                    |_| EditError::Invalid("could not remove the subscription declaration".into()),
                )?
            {
                if change.is_some() {
                    return Err(EditError::Conflict);
                }
                change = Some((target, candidate));
            }
        }
        let (target, candidate) = change.ok_or(EditError::UnknownSource)?;
        let path = self
            .relative_path(&target.path)
            .map_err(|_| EditError::Storage)?;
        self.write(&path, &digest(&target.content), &candidate)
    }

    pub fn read(&self) -> Result<Vec<Source>> {
        self.load()?
            .sources
            .into_iter()
            .map(|source| {
                let path = self.relative_path(&source.path)?;
                Ok(Source {
                    path,
                    revision: digest(&source.content),
                    content: source.content,
                })
            })
            .collect()
    }

    pub fn load(&self) -> Result<LoadedConfig> {
        load_dae_sources(
            &self.entry,
            &HashMap::new(),
            SourceLimits::DEFAULT,
            &mut Vec::new(),
        )
        .context("cannot load Flit configuration")
    }

    fn relative_path(&self, path: &Path) -> Result<String> {
        let root = self
            .entry
            .parent()
            .context("invalid configuration directory")?;
        Ok(path
            .strip_prefix(root)?
            .components()
            .map(|part| {
                part.as_os_str()
                    .to_str()
                    .context("non-UTF-8 configuration path")
            })
            .collect::<Result<Vec<_>>>()?
            .join("/"))
    }

    pub fn add_node(&self, name: &str, link: &str) -> Result<Source, EditError> {
        let loaded = self.load().map_err(|_| EditError::Storage)?;
        if name.is_empty() || loaded.config.nodes.iter().any(|node| node.name == name) {
            return Err(EditError::Invalid(
                "the node name is empty or already in use".into(),
            ));
        }
        let target = loaded
            .sources
            .iter()
            .find(|source| source.path.ends_with("config.d/10-nodes.dae"))
            .or_else(|| loaded.sources.first())
            .ok_or(EditError::UnknownSource)?;
        let candidate = append_node_source(target, name, link)
            .map_err(|_| EditError::Invalid("the node link or name is invalid".into()))?;
        let path = self
            .relative_path(&target.path)
            .map_err(|_| EditError::Storage)?;
        self.write(&path, &digest(&target.content), &candidate)
    }

    pub fn remove_node(&self, id: uuid::Uuid) -> Result<Source, EditError> {
        let loaded = self.load().map_err(|_| EditError::Storage)?;
        if !loaded.config.nodes.iter().any(|node| {
            node.id != id && !matches!(node.protocol(), NodeProtocol::Direct | NodeProtocol::Block)
        }) {
            return Err(EditError::Invalid(
                "the gateway needs at least one proxy node".into(),
            ));
        }
        let mut change = None;
        for target in &loaded.sources {
            if let Some(candidate) = remove_node_source(target, id)
                .map_err(|_| EditError::Invalid("could not remove the node declaration".into()))?
            {
                if change.is_some() {
                    return Err(EditError::Conflict);
                }
                change = Some((target, candidate));
            }
        }
        let (target, candidate) = change.ok_or(EditError::UnknownSource)?;
        let path = self
            .relative_path(&target.path)
            .map_err(|_| EditError::Storage)?;
        self.write(&path, &digest(&target.content), &candidate)
    }

    pub fn write(&self, path: &str, revision: &str, text: &str) -> Result<Source, EditError> {
        self.write_checked(path, revision, text, None)
    }

    pub fn preview_write(&self, path: &str, expected: &str, text: &str) -> Result<(LoadedConfig, String), EditError> {
        let files = self.read().map_err(|_| EditError::Storage)?;
        let (_, config) = self.prepare_source(path, expected, text, &files)?;
        Ok((config, revision(&files)))
    }

    pub fn write_checked(&self, path: &str, expected: &str, text: &str, bundle: Option<&str>) -> Result<Source, EditError> {
        let _lock = self.writes.lock().map_err(|_| EditError::Storage)?;
        let _process_lock = self.lock_for_write()?;
        let files = self.read().map_err(|_| EditError::Storage)?;
        if bundle.is_some_and(|expected| revision(&files) != expected) {
            return Err(EditError::Conflict);
        }
        let (target, _) = self.prepare_source(path, expected, text, &files)?;
        let current_text = std::fs::read_to_string(&target).map_err(|_| EditError::Storage)?;
        if digest(&current_text) != expected {
            return Err(EditError::Conflict);
        }
        persist(&target, text).map_err(|_| EditError::Storage)?;
        self.notify_seal()?;
        Ok(Source {
            path: path.into(),
            revision: digest(text),
            content: Arc::from(text),
        })
    }

    fn prepare_source(&self, path: &str, expected: &str, text: &str, files: &[Source]) -> Result<(PathBuf, LoadedConfig), EditError> {
        let target = self.source_path(path).ok_or(EditError::UnknownSource)?;
        let current = files
            .iter()
            .find(|source| source.path == path)
            .ok_or(EditError::UnknownSource)?;
        if current.revision != expected {
            return Err(EditError::Conflict);
        }
        if text.len() > 1024 * 1024 {
            return Err(EditError::TooLarge);
        }
        let overlay = HashMap::from([(target.clone(), Arc::from(text))]);
        let candidate = load_dae_sources(
            &self.entry,
            &overlay,
            SourceLimits::DEFAULT,
            &mut Vec::new(),
        )
        .map_err(|err| EditError::Invalid(err.to_string()))?;
        if !candidate.sources.iter().any(|source| source.path == target) {
            return Err(EditError::UnknownSource);
        }
        Ok((target, candidate))
    }

    fn source_path(&self, source: &str) -> Option<PathBuf> {
        if source.contains(['\\', ':']) {
            return None;
        }
        let relative = Path::new(source);
        if relative
            .extension()
            .is_none_or(|extension| extension != "dae")
            || !relative
                .components()
                .all(|part| matches!(part, Component::Normal(_)))
        {
            return None;
        }
        let intended = self.entry.parent()?.join(relative);
        let canonical = intended.canonicalize().ok()?;
        (intended == canonical && canonical.is_file()).then_some(canonical)
    }

    fn lock_for_write(&self) -> Result<File, EditError> {
        let config = self.entry.parent().ok_or(EditError::Storage)?;
        let lock_path = if config == Path::new("/etc/flit") {
            PathBuf::from("/etc/.flit-config.lock")
        } else if config == Path::new("/run/flit/runtime") {
            PathBuf::from("/run/flit/.flit-config.lock")
        } else {
            config.join(".flit-config.lock")
        };
        let mut options = OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = options.open(lock_path).map_err(|_| EditError::Storage)?;
        lock.lock().map_err(|_| EditError::Storage)?;
        Ok(lock)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum EditError {
    Conflict,
    Invalid(String),
    Storage,
    TooLarge,
    UnknownSource,
}

fn digest(content: &str) -> String {
    format!("{:x}", Sha256::digest(content.as_bytes()))
}

fn persist(path: &Path, content: &str) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file(),
        "configuration source must be a regular file"
    );
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(content.as_bytes())?;
    staged.as_file().set_permissions(metadata.permissions())?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    #[cfg(unix)]
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_only_current_valid_sources() {
        let root = tempfile::tempdir().unwrap();
        let entry = root.path().join("config.dae");
        let rules = root.path().join("routing.dae");
        std::fs::write(&entry, "include {\n routing.dae\n}\n").unwrap();
        let original = "routing {\n fallback: direct\n}\n";
        std::fs::write(&rules, original).unwrap();
        let files = ConfigFiles::open(&entry).unwrap();
        let revision = digest(original);
        assert!(matches!(
            files.write("routing.dae", &revision, "routing {"),
            Err(EditError::Invalid(_))
        ));
        assert!(matches!(
            files.write("../routing.dae", &revision, original),
            Err(EditError::UnknownSource)
        ));
        assert_eq!(std::fs::read_to_string(&rules).unwrap(), original);
        let changed = format!("{original}\n# saved\n");
        files.write("routing.dae", &revision, &changed).unwrap();
        assert!(matches!(
            files.write("routing.dae", &revision, original),
            Err(EditError::Conflict)
        ));
        assert_eq!(std::fs::read_to_string(&rules).unwrap(), changed);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_checked_and_restore_invoke_seal_hook_only_on_success() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let root = tempfile::tempdir().unwrap();
        let entry = root.path().join("config.dae");
        let rules = root.path().join("routing.dae");
        std::fs::write(&entry, "include {\n routing.dae\n}\n").unwrap();
        let original = "routing {\n fallback: direct\n}\n";
        std::fs::write(&rules, original).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_hook = Arc::clone(&calls);
        let files = ConfigFiles::open(&entry)
            .unwrap()
            .with_seal_hook(Arc::new(move || {
                calls_hook.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }));
        let rev = digest(original);
        let backup = Backup {
            format: "flit-config-v1".into(),
            sources: files.read().unwrap(),
        };
        assert!(matches!(
            files.write("routing.dae", &rev, "routing {"),
            Err(EditError::Invalid(_))
        ));
        assert!(matches!(
            files.write("routing.dae", "bad-rev", original),
            Err(EditError::Conflict)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        let updated = format!("{original}\n# updated\n");
        files.write("routing.dae", &rev, &updated).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        let cur_rev = revision(&files.read().unwrap());
        files.restore_at(root.path(), &backup, &cur_rev).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }
}

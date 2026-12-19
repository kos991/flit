use std::{
    collections::HashSet,
    fs,
    os::unix::fs::PermissionsExt,
    path::{Component, Path},
};

use anyhow::{Context, Result, ensure};
use honk_config::parser::{LoadedConfig, SourceLimits, load_dae_sources_in_memory};

use super::{Backup, ConfigFiles, EditError, digest, persist, revision};

impl ConfigFiles {
    pub fn preview_restore(&self, backup: &Backup) -> Result<LoadedConfig, EditError> {
        validate_backup(backup)?;
        let root = self.entry.parent().ok_or(EditError::Storage)?;
        let sources = backup.sources.iter().map(|source| {
            (root.join(&source.path), source.content.clone())
        }).collect();
        let loaded = load_dae_sources_in_memory(&self.entry, &sources, SourceLimits::DEFAULT, &mut Vec::new())
            .map_err(|err| EditError::Invalid(err.to_string()))?;
        if loaded.sources.len() != backup.sources.len() {
            return Err(EditError::Invalid("backup and active include graph differ".into()));
        }
        Ok(loaded)
    }

    pub fn restore_managed(&self, backup: &Backup, expected: &str) -> Result<(), EditError> {
        let root = self.entry.parent().ok_or(EditError::Storage)?.to_path_buf();
        self.restore_at(&root, backup, expected)
    }

    pub fn restore_at(&self, root: &Path, backup: &Backup, expected: &str) -> Result<(), EditError> {
        self.restore_under(root, backup, expected)
    }

    fn restore_under(&self, root: &Path, backup: &Backup, expected: &str) -> Result<(), EditError> {
        let _lock = self.writes.lock().map_err(|_| EditError::Storage)?;
        let _process_lock = self.lock_for_write()?;
        if self.entry != root.join("config.dae") {
            return Err(EditError::UnknownSource);
        }
        let current = self.read().map_err(|_| EditError::Storage)?;
        if revision(&current) != expected {
            return Err(EditError::Conflict);
        }
        validate_backup(backup)?;
        // Stage inside `root` so active tmpfs mountpoints never need renameat2(RENAME_EXCHANGE).
        let stage = tempfile::Builder::new()
            .prefix(".restore-stage-")
            .tempdir_in(root)
            .map_err(|_| EditError::Storage)?;
        copy_dae_tree(root, stage.path(), &mut 32_000_000, 0).map_err(|_| EditError::Storage)?;
        for source in &backup.sources {
            replace_source(stage.path(), &source.path, &source.content)
                .map_err(|_| EditError::Storage)?;
        }
        let staged =
            ConfigFiles::open(&stage.path().join("config.dae")).map_err(|_| EditError::Storage)?;
        let loaded = staged
            .read()
            .map_err(|err| EditError::Invalid(err.to_string()))?;
        if revision(&loaded) != revision(&backup.sources) {
            return Err(EditError::Invalid(
                "backup and active include graph differ".into(),
            ));
        }
        let current = self.read().map_err(|_| EditError::Storage)?;
        if revision(&current) != expected {
            return Err(EditError::Conflict);
        }
        let next_paths: HashSet<&str> = backup.sources.iter().map(|s| s.path.as_str()).collect();
        for source in &backup.sources {
            replace_source(root, &source.path, &source.content).map_err(|_| EditError::Storage)?;
        }
        for old in &current {
            if !next_paths.contains(old.path.as_str()) {
                let stale = root.join(&old.path);
                if stale.is_file() {
                    let _ = fs::remove_file(stale);
                }
            }
        }
        if let Err(err) = fs::File::open(root).and_then(|directory| directory.sync_all()) {
            eprintln!("Flit restore directory sync: {err}");
        }
        drop(stage);
        self.notify_seal()?;
        Ok(())
    }
}

fn validate_backup(backup: &Backup) -> Result<(), EditError> {
    let mut paths = HashSet::new();
    if backup.format != "flit-config-v1"
        || backup.sources.is_empty()
        || backup.sources.len() > SourceLimits::DEFAULT.max_sources
        || !backup.sources.iter().all(|source| {
            !source.path.is_empty()
                && !source.path.contains(['\\', ':'])
                && Path::new(&source.path)
                    .extension()
                    .is_some_and(|extension| extension == "dae")
                && Path::new(&source.path)
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)))
                && source.content.len() <= 1024 * 1024
                && source.revision == digest(&source.content)
                && paths.insert(&source.path)
        })
        || !backup
            .sources
            .iter()
            .any(|source| source.path == "config.dae")
    {
        return Err(EditError::Invalid(
            "invalid Flit configuration backup".into(),
        ));
    }
    Ok(())
}

fn replace_source(stage: &Path, path: &str, content: &str) -> Result<()> {
    let file = stage.join(path);
    let parent = file.parent().context("source without directory")?;
    fs::create_dir_all(parent)?;
    if !file.try_exists()? {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&file)?
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    persist(&file, content)
}

fn copy_dae_tree(source: &Path, target: &Path, budget: &mut u64, depth: usize) -> Result<()> {
    ensure!(
        depth <= 10,
        "Flit configuration directory is too deeply nested"
    );
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str.starts_with(".restore-stage-") || name_str == ".flit-config.lock" {
            continue;
        }
        let metadata = entry.path().symlink_metadata()?;
        let target = target.join(&name);
        if metadata.is_dir() {
            fs::create_dir(&target)?;
            copy_dae_tree(&entry.path(), &target, budget, depth + 1)?;
            fs::set_permissions(&target, metadata.permissions())?;
        } else if metadata.is_file()
            && Path::new(&name)
                .extension()
                .is_some_and(|ext| ext == "dae")
        {
            *budget = budget
                .checked_sub(metadata.len().max(1024))
                .context("configuration tree is too large")?;
            fs::copy(entry.path(), &target)?;
        }
    }
    fs::set_permissions(target, source.metadata()?.permissions())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::Source;
    use super::*;
    use std::sync::Arc;

    #[test]
    fn atomically_restores_bundle_and_preserves_dns_config() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("flit");
        fs::create_dir(&root).unwrap();
        let entry = root.join("config.dae");
        let rules = root.join("routing.dae");
        fs::write(&entry, "include {\n routing.dae\n}\n").unwrap();
        let trusted = "routing {\n fallback: direct\n}\n";
        fs::write(&rules, trusted).unwrap();
        fs::write(root.join("oxidns.yaml"), "preserved").unwrap();
        let files = ConfigFiles::open(&entry).unwrap();
        let backup = Backup {
            format: "flit-config-v1".into(),
            sources: files.read().unwrap(),
        };
        fs::write(&rules, format!("{trusted}\n# later draft")).unwrap();
        let edited = revision(&files.read().unwrap());
        assert_eq!(
            files.restore_under(&root, &backup, "wrong"),
            Err(EditError::Conflict)
        );
        files.restore_under(&root, &backup, &edited).unwrap();
        assert_eq!(fs::read_to_string(rules).unwrap(), trusted);
        assert_eq!(
            files.read().unwrap().len(),
            2
        );
        assert_eq!(
            fs::read_to_string(root.join("oxidns.yaml")).unwrap(),
            "preserved"
        );
    }

    #[test]
    fn restore_at_succeeds_when_parent_is_read_only_and_rejects_invalid_backup_atomically() {
        let directory = tempfile::tempdir().unwrap();
        let parent = directory.path().join("mnt");
        let root = parent.join("runtime");
        fs::create_dir_all(&root).unwrap();
        let entry = root.join("config.dae");
        let rules = root.join("routing.dae");
        fs::write(&entry, "include {\n routing.dae\n}\n").unwrap();
        let trusted = "routing {\n fallback: direct\n}\n";
        fs::write(&rules, trusted).unwrap();
        fs::write(root.join("oxidns.yaml"), "preserved").unwrap();

        let files = ConfigFiles::open(&entry).unwrap();
        let backup = Backup {
            format: "flit-config-v1".into(),
            sources: files.read().unwrap(),
        };
        let mut invalid_sources = backup.sources.clone();
        invalid_sources
            .iter_mut()
            .find(|s| s.path == "routing.dae")
            .unwrap()
            .content = Arc::from("routing {");
        let invalid_sources_fixed: Vec<Source> = invalid_sources
            .into_iter()
            .map(|mut s| {
                s.revision = digest(&s.content);
                s
            })
            .collect();
        let invalid_backup = Backup {
            format: "flit-config-v1".into(),
            sources: invalid_sources_fixed,
        };

        let edited_text = format!("{trusted}\n# later draft\n");
        fs::write(&rules, &edited_text).unwrap();
        let edited_rev = revision(&files.read().unwrap());

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o555)).unwrap();
        struct RestorePerm(std::path::PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
            }
        }
        let _guard = RestorePerm(parent.clone());

        assert!(matches!(
            files.restore_at(&root, &invalid_backup, &edited_rev),
            Err(EditError::Invalid(_))
        ));
        assert_eq!(fs::read_to_string(&rules).unwrap(), edited_text);

        files.restore_at(&root, &backup, &edited_rev).unwrap();
        assert_eq!(fs::read_to_string(&rules).unwrap(), trusted);
        assert_eq!(
            fs::read_to_string(root.join("oxidns.yaml")).unwrap(),
            "preserved"
        );
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".restore-stage-"))
            .collect();
        assert!(leftovers.is_empty());
    }
}

use std::{
    collections::HashSet,
    ffi::CString,
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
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
        self.restore_under(Path::new("/etc/flit"), backup, expected)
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
        let parent = root.parent().ok_or(EditError::Storage)?;
        let stage = tempfile::Builder::new()
            .prefix(".flit-restore-")
            .tempdir_in(parent)
            .map_err(|_| EditError::Storage)?;
        copy_directory(root, stage.path(), &mut 32_000_000, 0).map_err(|_| EditError::Storage)?;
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
        exchange(root, stage.path()).map_err(|_| EditError::Storage)?;
        if let Err(err) = fs::File::open(parent).and_then(|directory| directory.sync_all()) {
            eprintln!("Flit restore directory sync: {err}");
        }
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

fn copy_directory(source: &Path, target: &Path, budget: &mut u64, depth: usize) -> Result<()> {
    ensure!(
        depth <= 10,
        "Flit configuration directory is too deeply nested"
    );
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let metadata = entry.path().symlink_metadata()?;
        let target = target.join(entry.file_name());
        if metadata.is_dir() {
            fs::create_dir(&target)?;
            copy_directory(&entry.path(), &target, budget, depth + 1)?;
            fs::set_permissions(&target, metadata.permissions())?;
        } else {
            ensure!(
                metadata.is_file(),
                "Flit restore expects regular configuration files"
            );
            *budget = budget
                .checked_sub(metadata.len().max(1024))
                .context("configuration tree is too large")?;
            fs::copy(entry.path(), &target)?;
            fs::File::open(&target)?.sync_all()?;
        }
    }
    fs::set_permissions(target, source.metadata()?.permissions())?;
    fs::File::open(target)?.sync_all()?;
    Ok(())
}

fn exchange(first: &Path, second: &Path) -> Result<()> {
    let first = CString::new(first.as_os_str().as_bytes())?;
    let second = CString::new(second.as_os_str().as_bytes())?;
    // Both directories share a parent, so a single exchange publishes a complete tree.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            first.as_ptr(),
            libc::AT_FDCWD,
            second.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("atomically restore /etc/flit");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
            fs::read_to_string(root.join("oxidns.yaml")).unwrap(),
            "preserved"
        );
    }
}

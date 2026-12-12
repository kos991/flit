//! Offline migration of trusted, quiescent filesystem snapshots.
use anyhow::{Context, Result, ensure};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

fn copy_tree(src: &Path, dst: &Path, config: bool) -> Result<()> {
    let info = src.symlink_metadata()?;
    if info.is_dir() {
        fs::create_dir(dst)?;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o700))?;
        for item in fs::read_dir(src)? {
            let e = item?;
            copy_tree(&e.path(), &dst.join(e.file_name()), config)?;
        }
    } else {
        ensure!(info.is_file(), "unsupported entry {}", src.display());
        if config
            && matches!(
                src.extension().and_then(|e| e.to_str()),
                Some("dae" | "yaml" | "yml")
            )
        {
            let text = fs::read_to_string(src)?
                .replace("/etc/honk/", "/etc/flit/")
                .replace("/var/lib/honk/", "/var/lib/flit/");
            fs::write(dst, text)?;
        } else {
            fs::copy(src, dst)?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

const PATHS: [&str; 2] = ["etc/flit", "var/lib/flit"];
fn swap(root: &Path, from: &Path, to: &Path) -> Result<()> {
    let mut moves = Vec::new();
    for p in PATHS {
        let current = root.join(p);
        let saved = to.join(p);
        let staged = from.join(p);
        ensure!(
            current.symlink_metadata()?.is_dir() && staged.symlink_metadata()?.is_dir(),
            "expected directories"
        );
        fs::create_dir_all(saved.parent().unwrap())?;
        moves.extend([(current.clone(), saved), (staged, current)]);
    }
    for (i, (a, b)) in moves.iter().enumerate() {
        if let Err(err) = fs::rename(a, b) {
            for (a, b) in moves[..i].iter().rev() {
                fs::rename(b, a).context("manual recovery required, keep snapshot directories")?;
            }
            return Err(err.into());
        }
    }
    Ok(())
}

pub fn run(root: &Path, source: &str, admin: Option<&Path>) -> Result<()> {
    let root = root.canonicalize()?;
    ensure!(
        root.parent().is_some(),
        "only offline target roots are accepted"
    );
    for p in ["etc", "var", "var/lib", "etc/flit", "var/lib/flit"] {
        ensure!(
            root.join(p).canonicalize()? == root.join(p),
            "unexpected target symlink"
        );
    }
    let lock = fs::File::open(&root)?;
    lock.try_lock()?;
    let backup = root.join(".flit-before");
    let stage = tempfile::Builder::new()
        .prefix(".flit-stage-")
        .tempdir_in(&root)?;
    if source == "rollback" && admin.is_none() {
        ensure!(backup.symlink_metadata()?.is_dir(), "backup missing");
        swap(&root, &backup, stage.path())?;
        let saved = stage.keep();
        fs::rename(backup, saved.join("consumed"))?;
        println!(
            "Rolled back. Displaced files retained at {}",
            saved.display()
        );
        return Ok(());
    }
    ensure!(!backup.try_exists()?, "previous backup exists");
    let src = Path::new(source).canonicalize()?;
    ensure!(
        src.parent().is_some() && src != root,
        "use a separate snapshot"
    );
    let cfg = stage.path().join(PATHS[0]);
    let data = stage.path().join(PATHS[1]);
    fs::create_dir_all(&cfg)?;
    fs::create_dir_all(data.parent().unwrap())?;
    copy_tree(&root.join(PATHS[1]), &data, false)?;
    for name in [
        "config.dae",
        "oxidns.yaml",
        "config.d",
        "oxidns",
        "oxidns.d",
        "link-profile",
    ] {
        let path = src.join("etc/honk").join(name);
        if path.try_exists()? {
            copy_tree(&path, &cfg.join(name), true)?;
        }
    }
    ensure!(
        cfg.join("config.dae").is_file() && cfg.join("oxidns.yaml").is_file(),
        "missing gateway configuration"
    );
    for name in ["geoip.dat", "geosite.dat", "oxidns"] {
        let path = src.join("var/lib/honk").join(name);
        if name == "oxidns" {
            if !path.try_exists()? {
                continue;
            }
            ensure!(path.is_dir(), "invalid DNS state");
            if data.join(name).exists() {
                fs::remove_dir_all(data.join(name))?;
            }
        } else {
            ensure!(
                path.is_file() && path.metadata()?.len() > 0,
                "missing or empty {name}"
            );
        }
        copy_tree(&path, &data.join(name), false)?;
    }
    fs::create_dir_all(data.join("state"))?;
    let db = data.join("state/flit.db");
    if !flit_auth::is_initialized(&db)? {
        flit_auth::import_admin(admin.context("expected SQLite snapshot")?, &db)?;
    }
    fs::set_permissions(db, fs::Permissions::from_mode(0o600))?;
    fs::create_dir(&backup)?;
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o700))?;
    let staged = stage.keep();
    swap(&root, &staged, &backup)?;
    println!("Backup saved at {}", backup.display());
    Ok(())
}

#[test]
fn migrates_and_rolls_back() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("target");
    let src = tmp.path().join("source");
    for p in PATHS {
        fs::create_dir_all(root.join(p))?;
    }
    for p in ["etc/honk", "var/lib/honk/oxidns"] {
        fs::create_dir_all(src.join(p))?;
    }
    fs::write(root.join("etc/flit/old"), "original")?;
    for file in [
        "etc/honk/config.dae",
        "etc/honk/oxidns.yaml",
        "var/lib/honk/geoip.dat",
        "var/lib/honk/geosite.dat",
        "var/lib/honk/oxidns/cache",
    ] {
        fs::write(src.join(file), "/var/lib/honk/test")?;
    }
    let db = src.join("admin.db");
    flit_auth::initialize(&db, "admin", "test-password")?;
    let apply = || run(&root, src.to_str().unwrap(), Some(&db));
    apply()?;
    assert!(apply().is_err());
    assert!(flit_auth::verify(
        &root.join("var/lib/flit/state/flit.db"),
        "admin",
        "test-password"
    )?);
    assert_eq!(
        fs::read_to_string(root.join("etc/flit/config.dae"))?,
        "/var/lib/flit/test"
    );
    assert!(root.join("var/lib/flit/oxidns/cache").is_file());
    run(&root, "rollback", None)?;
    assert_eq!(fs::read_to_string(root.join("etc/flit/old"))?, "original");
    assert!(!root.join("var/lib/flit/state/flit.db").exists());
    Ok(())
}

use std::{fs::OpenOptions, io::Write, path::Path};

#[cfg(target_os = "linux")]
use anyhow::{Context, ensure};
use anyhow::{Result, bail};
use flit_config::{Backup, ConfigFiles};

pub fn run(action: &str, archive: &Path) -> Result<()> {
    let files = ConfigFiles::open(Path::new("/etc/flit/config.dae"))?;
    match action {
        "backup" => {
            let backup = Backup {
                format: "flit-config-v1".into(),
                sources: files.read()?,
            };
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut output = options.open(archive)?;
            serde_json::to_writer_pretty(&mut output, &backup)?;
            output.write_all(b"\n")?;
            output.sync_all()?;
            println!("Saved Flit configuration backup to {}", archive.display());
        }
        "restore" => restore(&files, archive)?,
        _ => bail!("expected config backup or config restore"),
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn restore(files: &ConfigFiles, archive: &Path) -> Result<()> {
    use std::io::Read;

    const MAX_BACKUP: u64 = 4 * 1024 * 1024;
    let mut input = Vec::new();
    std::fs::File::open(archive)?
        .take(MAX_BACKUP + 1)
        .read_to_end(&mut input)?;
    ensure!(
        input.len() as u64 <= MAX_BACKUP,
        "Flit backup exceeds 4 MiB"
    );
    let backup: Backup = serde_json::from_slice(&input).context("parse Flit backup")?;
    let revision = flit_config::revision(&files.read()?);
    files
        .restore_managed(&backup, &revision)
        .map_err(|err| anyhow::anyhow!("restore Flit configuration: {err:?}"))?;
    println!("Restored configuration on disk. Run flit service reload to activate it.");
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn restore(_files: &ConfigFiles, _archive: &Path) -> Result<()> {
    bail!("Flit configuration restore requires Linux")
}

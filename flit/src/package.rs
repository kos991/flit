use std::{
    fs::File,
    io::{Read, Seek},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use flate2::{Compression, GzBuilder, write::GzEncoder};
use tar::{Builder, Header};
use tempfile::NamedTempFile;

const POSTINST: &[u8] = br#"#!/bin/sh
set -eu
if [ "$1" = configure ]; then
    getent passwd flit-panel >/dev/null || adduser --system --group --no-create-home --home /nonexistent flit-panel
    install -d -m 0700 /var/lib/flit /var/lib/flit/state /var/lib/flit/oxidns
    install -d -m 0700 -o flit-panel -g flit-panel /var/lib/flit-panel
    chown -R flit-panel:flit-panel /var/lib/flit-panel
    for file in geoip.dat geosite.dat; do
        if [ ! -e "/var/lib/flit/$file" ]; then
            install -m 0644 "/usr/share/flit/$file" "/var/lib/flit/$file"
        fi
    done
    rm -f /usr/share/polkit-1/rules.d/49-flit-panel.rules /etc/polkit-1/rules.d/49-flit-panel.rules
    if [ -d /run/systemd/system ]; then
        if [ -f /etc/flit/config.dae ] && [ ! -f /var/lib/flit/vault.bin ]; then
            is_en() { systemctl is-enabled --quiet "$1" >/dev/null 2>&1 && printf 'true' || printf 'false'; }
            printf '{"cake":%s,"route_tune":%s,"pkt_qos":%s,"quic_reject":%s,"single_arm_nat":%s}\n' \
                "$(is_en flit-cake.service)" \
                "$(is_en flit-extra@route.service)" \
                "$(is_en flit-extra@packets.service)" \
                "$(is_en flit-extra@quic.service)" \
                "$(is_en flit-single-arm-nat.service)" \
                > /var/lib/flit/state/legacy-extras-hint.json
            chmod 0600 /var/lib/flit/state/legacy-extras-hint.json
        fi
        for legacy in flit-adblock-refresh.timer flit-adblock-refresh.service flit-netwatch.service flit-cake.service flit-ingress-cake.service flit-route-tune.service flit-extra@route.service flit-extra@packets.service flit-extra@quic.service flit-single-arm-nat.service flit-panel.service flit-oxidns.service flit-core.service flit-network-recover.service; do
            systemctl disable --now "$legacy" >/dev/null 2>&1 || true
        done
        systemctl daemon-reload
    fi
fi
"#;

const PRERM: &[u8] = br#"#!/bin/sh
set -eu
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    /usr/bin/flit network recover >/dev/null 2>&1 || true
    systemctl disable --now flitd.service >/dev/null 2>&1 || true
    /usr/bin/flit daemon cleanup >/dev/null 2>&1 || true
fi
"#;

const UNITS: [(&str, &str); 1] = [(
    "flitd.service",
    include_str!("../systemd/flitd.service"),
)];

pub fn build(version: &str, arch: &str, assets: &Path, output: &Path) -> Result<()> {
    ensure!(
        version.as_bytes().first().is_some_and(u8::is_ascii_digit)
            && version
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".+~-".contains(&byte)),
        "invalid Debian package version"
    );
    let machine = match arch {
        "amd64" => 62,
        "arm64" => 183,
        _ => bail!("unsupported Debian architecture {arch}"),
    };
    let mut control = archive()?;
    let metadata = format!(
        "Package: flit-gateway\nVersion: {version}\nArchitecture: {arch}\nSection: net\nPriority: optional\nMaintainer: Flit Gateway\nDepends: systemd, adduser, ca-certificates, curl, iproute2, nftables, libbpf1, liburing2, libelf1t64 | libelf1, zlib1g, libzstd1, libstdc++6\nDescription: Flit L1 blackbox transparent gateway with Rust management panel\n"
    );
    entry(&mut control, "./control", metadata.as_bytes(), 0o644)?;
    entry(&mut control, "./postinst", POSTINST, 0o755)?;
    entry(&mut control, "./prerm", PRERM, 0o755)?;

    let mut payload = archive()?;
    for path in [
        "./usr",
        "./usr/bin",
        "./usr/lib",
        "./usr/lib/flit",
        "./usr/lib/systemd",
        "./usr/lib/systemd/system",
        "./usr/share",
        "./usr/share/flit",
    ] {
        let mut directory = header(0, 0o755);
        directory.set_entry_type(tar::EntryType::Directory);
        payload.append_data(&mut directory, path, &[][..])?;
    }
    for (asset, path) in [
        ("flit", "./usr/bin/flit"),
        ("flit-core", "./usr/lib/flit/flit-core"),
        ("oxidns", "./usr/lib/flit/oxidns"),
        ("nexttrace", "./usr/lib/flit/nexttrace"),
    ] {
        let source = assets.join(asset);
        let mut file = File::open(&source).with_context(|| format!("open {}", source.display()))?;
        check_elf(&mut file, machine).with_context(|| format!("verify {}", source.display()))?;
        append(&mut payload, path, &mut file, 0o755)?;
    }
    for asset in ["geoip.dat", "geosite.dat"] {
        let path = assets.join(asset);
        let mut file = File::open(&path).with_context(|| format!("open {}", path.display()))?;
        ensure!(file.metadata()?.len() > 0, "{} is empty", path.display());
        append(
            &mut payload,
            &format!("./usr/share/flit/{asset}"),
            &mut file,
            0o644,
        )?;
    }
    for (unit, text) in UNITS {
        entry(
            &mut payload,
            &format!("./usr/lib/systemd/system/{unit}"),
            text.replace("\r\n", "\n").as_bytes(),
            0o644,
        )?;
    }

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = NamedTempFile::new_in(parent)?;
    {
        let mut deb = ar::Builder::new(staged.as_file_mut());
        deb.append(
            &ar::Header::new(b"debian-binary".to_vec(), 4),
            &b"2.0\n"[..],
        )?;
        for (name, archive) in [
            (b"control.tar.gz".as_slice(), control),
            (b"data.tar.gz".as_slice(), payload),
        ] {
            let mut compressed = archive.into_inner()?.finish()?;
            compressed.rewind()?;
            deb.append(
                &ar::Header::new(name.to_vec(), compressed.metadata()?.len()),
                compressed,
            )?;
        }
    }
    staged.as_file().sync_all()?;
    staged.persist_noclobber(output)?;
    Ok(())
}

fn archive() -> Result<Builder<GzEncoder<File>>> {
    Ok(Builder::new(
        GzBuilder::new()
            .mtime(0)
            .write(tempfile::tempfile()?, Compression::default()),
    ))
}

fn header(size: u64, mode: u32) -> Header {
    let mut header = Header::new_gnu();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(size);
    header.set_mode(mode);
    header
}

fn entry(
    archive: &mut Builder<GzEncoder<File>>,
    path: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<()> {
    archive.append_data(&mut header(bytes.len() as u64, mode), path, bytes)?;
    Ok(())
}

fn append(
    archive: &mut Builder<GzEncoder<File>>,
    path: &str,
    file: &mut File,
    mode: u32,
) -> Result<()> {
    archive.append_data(&mut header(file.metadata()?.len(), mode), path, file)?;
    Ok(())
}

fn check_elf(file: &mut File, machine: u16) -> Result<()> {
    let mut header = [0; 64];
    file.read_exact(&mut header)?;
    let kind = u16::from_le_bytes([header[16], header[17]]);
    ensure!(
        &header[0..6] == b"\x7fELF\x02\x01"
            && matches!(kind, 2 | 3)
            && u16::from_le_bytes([header[18], header[19]]) == machine,
        "expected an ELF executable for the requested architecture"
    );
    file.rewind()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packages_matching_linux_inputs_and_refuses_overwrite() {
        let directory = tempfile::tempdir().unwrap();
        let assets = directory.path();
        let mut elf = [0; 64];
        elf[0..6].copy_from_slice(b"\x7fELF\x02\x01");
        elf[16] = 3;
        elf[18] = 62;
        for binary in ["flit", "flit-core", "oxidns", "nexttrace"] {
            std::fs::write(assets.join(binary), elf).unwrap();
        }
        for database in ["geoip.dat", "geosite.dat"] {
            std::fs::write(assets.join(database), b"test").unwrap();
        }
        let output = assets.join("gateway.deb");
        assert!(build("0.1.0", "arm64", assets, &output).is_err());
        assert!(!output.exists());
        build("0.1.0", "amd64", assets, &output).unwrap();
        assert!(build("0.1.0", "amd64", assets, &output).is_err());

        let mut archive = ar::Archive::new(File::open(output).unwrap());
        let mut version = archive.next_entry().unwrap().unwrap();
        assert_eq!(version.header().identifier(), b"debian-binary");
        let mut text = String::new();
        version.read_to_string(&mut text).unwrap();
        assert_eq!(text, "2.0\n");
        drop(version);
        let mut control_entry = archive.next_entry().unwrap().unwrap();
        assert_eq!(control_entry.header().identifier(), b"control.tar.gz");
        let mut control_tar = tar::Archive::new(flate2::read::GzDecoder::new(&mut control_entry));
        let mut control_text = String::new();
        for entry in control_tar.entries().unwrap() {
            let mut e = entry.unwrap();
            if e.path().unwrap().ends_with("control") {
                e.read_to_string(&mut control_text).unwrap();
            }
        }
        drop(control_tar);
        drop(control_entry);
        assert!(control_text.contains("nftables"));
        assert!(!control_text.contains("Suggests: nftables"));
        let data = archive.next_entry().unwrap().unwrap();
        assert_eq!(data.header().identifier(), b"data.tar.gz");
        let mut payload = tar::Archive::new(flate2::read::GzDecoder::new(data));
        let files: Vec<_> = payload
            .entries()
            .unwrap()
            .map(|entry| entry.unwrap().path().unwrap().into_owned())
            .collect();
        let directory = files
            .iter()
            .position(|path| path.ends_with("usr/lib/flit"))
            .expect("package explicitly creates /usr/lib/flit");
        let oxidns = files
            .iter()
            .position(|path| path.ends_with("usr/lib/flit/oxidns"))
            .unwrap();
        assert!(directory < oxidns);
        assert!(files.iter().any(|path| path.ends_with("usr/lib/flit/flit-core")));
        assert!(files.iter().any(|path| path.ends_with("usr/lib/flit/nexttrace")));
        assert!(
            files
                .iter()
                .any(|path| path.ends_with("usr/lib/systemd/system/flitd.service"))
        );
        assert!(
            include_str!("../systemd/flitd.service").contains("LimitNOFILE=1048576"),
            "flitd.service must raise LimitNOFILE to prevent EMFILE projection/TPROXY outages"
        );
        for forbidden in [
            "flit-panel.service",
            "flit-core.service",
            "flit-oxidns.service",
            "flit-single-arm-nat.service",
            "packets.nft",
            "quic.nft",
            "49-flit-panel.rules",
            "prepare-panel",
            "flit-netwatch",
        ] {
            assert!(
                !files.iter().any(|path| path.to_string_lossy().contains(forbidden)),
                "legacy asset leaked into blackbox deb: {forbidden}"
            );
        }
    }
}

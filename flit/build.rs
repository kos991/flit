use std::{env, fs, path::PathBuf};

fn main() {
    let dist = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("webui/dist");
    println!("cargo:rerun-if-changed={}", dist.display());
    let mut html = fs::read_to_string(dist.join("index.html")).expect("read panel dist/index.html");
    let script = html.find("<script>").expect("find theme initialization");
    let start = script + "<script>".len();
    let end = start + html[start..].find("</script>").expect("find end of theme initialization");
    let theme_js = html[start..end].to_owned();
    html.replace_range(script..end + "</script>".len(), r#"<script src="/assets/theme-init.js"></script>"#);
    html = html.replace("<title>honk 控制台</title>", "<title>FeiOrg</title>")
        .replace("<head>", "<head>\n    <meta name=\"flit-same-origin\" />");
    let mut generated = format!("const THEME_INIT_JS: &str = {theme_js:?};\n");
    let mut assets = String::new();
    for (extension, mime, alias) in [
        ("js", "application/javascript; charset=utf-8", "APP_JS"),
        ("css", "text/css; charset=utf-8", "APP_CSS"),
    ] {
        let name = html.split("\"./assets/").skip(1)
            .filter_map(|part| part.split('"').next())
            .find(|name| name.starts_with("index-") && name.ends_with(&format!(".{extension}")))
            .unwrap_or_else(|| panic!("missing hashed panel {extension} entry"));
        let hash = &name["index-".len()..name.len() - extension.len() - 1];
        assert!(hash.len() >= 8 && hash.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)));
        let path = dist.join("assets").join(name);
        assert!(path.is_file(), "missing {}", path.display());
        generated.push_str(&format!("const {alias}: &[u8] = include_bytes!({path:?});\n"));
        assets.push_str(&format!("    ({name:?}, {mime:?}, {alias}),\n"));
        if extension == "css" {
            generated.push_str(&format!("pub(super) const STYLES: &str = include_str!({path:?});\n"));
        }
    }
    html = html.replace("\"./assets/", "\"/assets/").replace("\"./icons/", "\"/icons/");
    generated.push_str(&format!("const INDEX_HTML: &str = {html:?};\n"));
    generated.push_str(&format!("const ASSETS: &[(&str, &str, &[u8])] = &[\n{assets}];\n"));
    let mut icons: Vec<_> = fs::read_dir(dist.join("icons")).expect("read panel icons")
        .map(|entry| entry.expect("read icon entry").path()).collect();
    icons.sort();
    generated.push_str("const ICONS: &[(&str, &str, &[u8])] = &[\n");
    for path in icons {
        let mime = match path.extension().and_then(|ext| ext.to_str()) {
            Some("png") => "image/png",
            Some("jpg" | "jpeg") => "image/jpeg",
            Some("svg") => "image/svg+xml",
            Some("webp") => "image/webp",
            _ => continue,
        };
        let name = path.file_name().unwrap().to_str().unwrap();
        generated.push_str(&format!("    ({name:?}, {mime:?}, include_bytes!({path:?})),\n"));
    }
    generated.push_str("];\n");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("webui.rs");
    fs::write(output, generated).expect("write panel asset manifest");

    emit_obfuscated_assets();
}

fn emit_obfuscated_assets() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let packets_path = manifest_dir.join("systemd/packets.nft");
    let quic_path = manifest_dir.join("systemd/quic.nft");
    println!("cargo:rerun-if-changed={}", packets_path.display());
    println!("cargo:rerun-if-changed={}", quic_path.display());
    println!("cargo:rerun-if-env-changed=FLIT_OBF_SEED");
    println!("cargo:rerun-if-env-changed=FLIT_VAULT_ROOT_HEX");

    let mask = load_obf_mask();
    let packets = fs::read_to_string(&packets_path)
        .expect("read packets.nft")
        .replace("\r\n", "\n");
    let quic = fs::read_to_string(&quic_path)
        .expect("read quic.nft")
        .replace("\r\n", "\n");
    let single_arm = concat!(
        "create table inet flit_nat\n",
        "table inet flit_nat {\n",
        "    chain prerouting {\n",
        "        type nat hook prerouting priority dstnat; policy accept;\n",
        "        iifname \"__LAN_IF__\" ip saddr __SUBNET_CIDR__ ip daddr != __GW_IP__ udp dport 53 counter redirect to :53\n",
        "        iifname \"__LAN_IF__\" ip saddr __SUBNET_CIDR__ ip daddr != __GW_IP__ tcp dport 53 counter redirect to :53\n",
        "    }\n",
        "    chain postrouting {\n",
        "        type nat hook postrouting priority srcnat; policy accept;\n",
        "        oifname \"__LAN_IF__\" ip saddr __SUBNET_CIDR__ ip daddr != __SUBNET_CIDR__ counter masquerade\n",
        "    }\n",
        "}\n"
    );
    let root_material = load_root_material();

    let mut out = String::new();
    out.push_str(&format!("pub const OBF_MASK: &[u8] = &{mask:?};\n"));
    out.push_str(&format!(
        "pub const OBF_PACKETS_NFT: &[u8] = &{:?};\n",
        xor_bytes(packets.as_bytes(), &mask)
    ));
    out.push_str(&format!(
        "pub const OBF_QUIC_NFT: &[u8] = &{:?};\n",
        xor_bytes(quic.as_bytes(), &mask)
    ));
    out.push_str(&format!(
        "pub const OBF_SINGLE_ARM_NFT: &[u8] = &{:?};\n",
        xor_bytes(single_arm.as_bytes(), &mask)
    ));
    out.push_str(&format!(
        "pub const OBF_ROOT_MATERIAL: &[u8] = &{:?};\n",
        xor_bytes(&root_material, &mask)
    ));

    let obf_out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("obf_assets.rs");
    fs::write(obf_out, out).expect("write obfuscated assets");
}

fn xor_bytes(input: &[u8], mask: &[u8; 32]) -> Vec<u8> {
    input
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ mask[i % mask.len()])
        .collect()
}

fn load_obf_mask() -> [u8; 32] {
    let mut mask = [0u8; 32];
    if let Ok(seed) = env::var("FLIT_OBF_SEED") {
        let bytes = seed.as_bytes();
        for (i, slot) in mask.iter_mut().enumerate() {
            let b = bytes.get(i % bytes.len().max(1)).copied().unwrap_or(0x5A);
            *slot = b.wrapping_add((i as u8).wrapping_mul(31)) ^ 0xA7;
        }
    } else if let Ok(mut file) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        let _ = file.read_exact(&mut mask);
    } else {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        let pid = std::process::id() as u128;
        let mut state = now ^ pid.rotate_left(17) ^ 0xD1B5_4A32_D192_ED03;
        for slot in &mut mask {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *slot = (state >> 56) as u8;
        }
    }
    if mask.iter().all(|&b| b == 0) {
        mask[0] = 0x5A;
    }
    mask
}

fn load_root_material() -> [u8; 32] {
    if let Ok(hex) = env::var("FLIT_VAULT_ROOT_HEX") {
        let hex = hex.trim();
        if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let mut out = [0u8; 32];
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            return out;
        }
        panic!("FLIT_VAULT_ROOT_HEX must be 64 hex characters (32 bytes)");
    }
    // Stable default root material so rebuilds remain compatible with existing host vaults.
    let seed = b"flit-blackbox-vault-root-v1-2026";
    let mut out = [0u8; 32];
    out.copy_from_slice(seed);
    out
}

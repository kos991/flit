use std::{env, fs, path::PathBuf};

fn main() {
    let dist = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap())
        .join("../honkd/internal/webui/dist");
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
}

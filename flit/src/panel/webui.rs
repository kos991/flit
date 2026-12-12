use axum::{
    extract::Path,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};

include!(concat!(env!("OUT_DIR"), "/webui.rs"));

const SPA_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'none'";

pub(super) async fn index() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("no-cache"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(SPA_CSP),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::X_FRAME_OPTIONS,
                HeaderValue::from_static("DENY"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("same-origin"),
            ),
        ],
        INDEX_HTML,
    )
        .into_response()
}

pub(super) async fn asset(Path(name): Path<String>) -> Response {
    if name == "theme-init.js" {
        return static_asset("application/javascript; charset=utf-8", THEME_INIT_JS.as_bytes(), "no-cache");
    }
    match ASSETS.iter().find(|entry| entry.0 == name) {
        Some((_, content_type, body)) => static_asset(content_type, body, "public, max-age=31536000, immutable"),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn static_asset(content_type: &'static str, body: &'static [u8], cache_control: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static(cache_control),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn icon(Path(name): Path<String>) -> Response {
    match ICONS.iter().find(|entry| entry.0 == name) {
        Some((_, content_type, body)) => static_asset(content_type, body, "no-cache"),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_feiorg_bundle_is_complete_and_has_no_inline_script() {
        assert!(!INDEX_HTML.contains("<script>"));
        assert!(INDEX_HTML.contains("/assets/theme-init.js"));
        for (name, _, bytes) in ASSETS {
            assert!(INDEX_HTML.contains(&format!("/assets/{name}")));
            assert!(!bytes.is_empty());
        }
        for name in ["apple-touch-icon.png", "netflix.png", "openai.png", "claude.png", "youtube.png"] {
            assert!(ICONS.iter().any(|icon| icon.0 == name && !icon.2.is_empty()));
        }
    }

    #[tokio::test]
    async fn caches_only_content_hashed_assets_as_immutable() {
        let (name, _, _) = ASSETS[0];
        assert_eq!(asset(Path(name.to_owned())).await.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable");
        assert_eq!(asset(Path("theme-init.js".to_owned())).await.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(icon(Path("apple-touch-icon.png".to_owned())).await.headers()[header::CACHE_CONTROL], "no-cache");
    }
}

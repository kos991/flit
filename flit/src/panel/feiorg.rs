use std::sync::OnceLock;

use axum::{
    Form,
    extract::Request,
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use uuid::Uuid;

use super::{redirect_with_cookie, same_origin, view::{Page, escape}};

pub(super) use super::webui::STYLES;

const LOGIN: &str = include_str!("feiorg/login.html");
const SHELL: &str = include_str!("feiorg/shell.html");
pub(super) const OVERVIEW: &str = include_str!("feiorg/overview.html");

struct Appearance {
    light: bool,
    host: String,
    zoom: i8,
}

tokio::task_local! {
    static APPEARANCE: Appearance;
}

pub(super) async fn appearance(request: Request, next: Next) -> Response {
    let light = request.headers().get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(';').any(|cookie| cookie.trim() == "flit_theme=light"));
    let host = request.headers().get(header::HOST)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<axum::http::uri::Authority>().ok())
        .map(|authority| authority.host().to_string())
        .unwrap_or_default();
    let zoom = request.uri().query()
        .into_iter().flat_map(|query| query.split('&'))
        .find_map(|part| part.strip_prefix("zoom=")?.parse::<i8>().ok())
        .unwrap_or_default().clamp(-3, 5);
    APPEARANCE.scope(Appearance { light, host, zoom }, next.run(request)).await
}

pub(super) fn light() -> bool {
    APPEARANCE.try_with(|state| state.light).unwrap_or_default()
}

pub(super) fn zoom() -> i8 {
    APPEARANCE.try_with(|state| state.zoom).unwrap_or_default()
}

pub(super) fn host() -> String {
    APPEARANCE.try_with(|state| state.host.clone()).unwrap_or_default()
}

pub(super) fn title() -> &'static str {
    static TITLE: OnceLock<String> = OnceLock::new();
    TITLE.get_or_init(|| {
        let title: String = std::env::var("FLIT_PANEL_TITLE").unwrap_or_default()
            .trim().chars().filter(|c| !c.is_control()).take(48).collect();
        if title.is_empty() { "FeiOrg".into() } else { title }
    })
}

#[derive(Deserialize)]
pub(super) struct AppearanceChange {
    page: String,
}

pub(super) async fn change_appearance(
    headers: HeaderMap,
    Form(change): Form<AppearanceChange>,
) -> Response {
    if !same_origin(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let page = if change.page == "/ssr/login" {
        "/ssr/login"
    } else {
        Page::parse(change.page.trim_start_matches('/').trim_start_matches("ssr/")).map(Page::href).unwrap_or(Page::Overview.href())
    };
    let theme = if light() { "dark" } else { "light" };
    redirect_with_cookie(
        page, format!("flit_theme={theme}; Path=/; HttpOnly; SameSite=Strict; Max-Age=31536000")
    )
}

fn theme_template(body: &str) -> String {
    let (label, title) = if light() { ("深色", "切换深色模式") } else { ("浅色", "切换浅色模式") };
    body.replace("@THEME_TITLE@", title).replace("@THEME_LABEL@", label)
}

pub(super) fn document(content: &str) -> Response {
    let (theme, tag_color) = if light() { ("light", "#f9f9f7") } else { ("dark", "#0e1113") };
    let title = escape(title());
    super::html(format!(r#"<!doctype html>
    <html lang="zh-CN" data-theme="{theme}">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
        <meta name="theme-color" content="{tag_color}">
        <title>{title}</title>
        <link rel="stylesheet" href="/panel/feiorg.css">
        <link rel="stylesheet" href="/style.css">
      </head>
      <body><div id="app">{content}</div></body>
    </html>"#)).into_response()
}

pub(super) fn login(error: Option<&str>) -> Response {
    let error = error.map(|message| format!(
        r#"<div class="asus-alert" role="alert" data-v-3a79a780>{}</div>"#, escape(message)
    )).unwrap_or_default();
    let mode = if light() { " is-light" } else { "" };
    let body = theme_template(LOGIN)
        .replace("@LIGHT_CLASS@", mode)
        .replace("@TITLE@", &escape(title()))
        .replace("@HOST@", &escape(&host()))
        .replace("@ERROR@", &error);
    document(&format!(r#"<div class="login-shell" data-v-dfe8876b>{body}</div>"#))
}

pub(super) fn shell(page: Page, csrf: Uuid, content: &str) -> Response {
    let primary = match page {
        Page::Overview | Page::Connections => Page::Overview,
        Page::Nodes | Page::Providers => Page::Nodes,
        Page::Rules => Page::Rules,
        _ => Page::Settings,
    };
    let mut side = theme_template(SHELL)
        .replace("@TITLE@", &escape(title()))
        .replace("@PAGE@", page.href())
        .replace("@CSRF@", &csrf.to_string());
    for (tab, slot) in [
        (Page::Overview, "@ACTIVE_OVERVIEW@"),
        (Page::Nodes, "@ACTIVE_NODES@"),
        (Page::Rules, "@ACTIVE_RULES@"),
        (Page::Settings, "@ACTIVE_SETTINGS@"),
    ] {
        side = side.replace(slot, if tab == primary { " active" } else { "" });
    }
    let map = if page == Page::Overview { " is-overview" } else { "" };
    document(&format!(
        r#"<div class="shell" data-v-dfe8876b>{side}<main class="main{map}" data-v-dfe8876b>{content}</main></div>"#
    ))
}

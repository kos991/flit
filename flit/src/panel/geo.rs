use std::{fmt::Write, sync::OnceLock};

use axum::{extract::Query, http::header, response::IntoResponse};
use serde::Deserialize;
use serde_json::Value;

const ATLAS: &str = include_str!("../../../honk-panel/src/data/worldAtlasData.js");
const CENTER_LATITUDE: f64 = 26.5;
const CENTER_LONGITUDE: f64 = -176.5;
const ORIGIN_LAT: f64 = 31.2304;
const ORIGIN_LON: f64 = 121.4737;

#[derive(Clone, Copy, Debug)]
pub(super) struct Hub {
    pub(super) code: &'static str,
    pub(super) city: &'static str,
    pub(super) lat: f64,
    pub(super) lon: f64,
}

const HUBS: &[(&[&str], Hub)] = &[
    (&["hkg", "hk", "hongkong", "hong kong", "香港", "葵涌"], Hub { code: "HKG", city: "香港", lat: 22.3193, lon: 114.1694 }),
    (&["tpe", "tw", "taiwan", "taipei", "台湾", "台北", "彰化", "高雄"], Hub { code: "TPE", city: "台北", lat: 25.0330, lon: 121.5654 }),
    (&["nrt", "tyo", "jp", "tokyo", "japan", "东京", "日本"], Hub { code: "NRT", city: "东京", lat: 35.6762, lon: 139.6503 }),
    (&["kix", "osaka", "大阪"], Hub { code: "KIX", city: "大阪", lat: 34.6937, lon: 135.5023 }),
    (&["sin", "sg", "singapore", "新加坡", "狮城"], Hub { code: "SIN", city: "新加坡", lat: 1.3521, lon: 103.8198 }),
    (&["icn", "kr", "seoul", "korea", "首尔", "韩国"], Hub { code: "ICN", city: "首尔", lat: 37.5665, lon: 126.9780 }),
    (&["sjc", "san jose", "圣何塞", "硅谷"], Hub { code: "SJC", city: "圣何塞", lat: 37.3382, lon: -121.8863 }),
    (&["sfo", "san francisco", "旧金山"], Hub { code: "SFO", city: "旧金山", lat: 37.7749, lon: -122.4194 }),
    (&["sea", "seattle", "西雅图"], Hub { code: "SEA", city: "西雅图", lat: 47.6062, lon: -122.3321 }),
    (&["jfk", "ewr", "ny", "new york", "纽约"], Hub { code: "JFK", city: "纽约", lat: 40.7128, lon: -74.0060 }),
    (&["fra", "de", "frankfurt", "germany", "法兰克福", "德国"], Hub { code: "FRA", city: "法兰克福", lat: 50.1109, lon: 8.6821 }),
    (&["ams", "nl", "amsterdam", "阿姆斯特丹", "荷兰"], Hub { code: "AMS", city: "阿姆斯特丹", lat: 52.3676, lon: 4.9041 }),
    (&["lhr", "uk", "gb", "london", "伦敦", "英国"], Hub { code: "LHR", city: "伦敦", lat: 51.5072, lon: -0.1276 }),
    (&["syd", "au", "sydney", "悉尼", "澳大利亚"], Hub { code: "SYD", city: "悉尼", lat: -33.8688, lon: 151.2093 }),
    (&["lax", "la", "los angeles", "洛杉矶", "dmit", "bwg", "cao", "us", "usa", "美"], Hub { code: "LAX", city: "洛杉矶", lat: 34.0522, lon: -118.2437 }),
];

pub(super) fn infer_hub(name: &str, host: &str) -> Hub {
    let hay = format!("{} {}", name.to_ascii_lowercase(), host.to_ascii_lowercase());
    for (keywords, hub) in HUBS {
        if keywords.iter().any(|kw| hay.contains(kw)) {
            return *hub;
        }
    }
    Hub { code: "LAX", city: "洛杉矶", lat: 34.0522, lon: -118.2437 }
}

pub(super) fn overlay_svg(zoom: i8, active_name: &str, nodes: &[Value]) -> String {
    let view = Viewport::centered(1440, 900, zoom);
    let (ox, oy) = view.point(ORIGIN_LAT, ORIGIN_LON);
    let light = super::feiorg::light();
    let accent = if light { "#1668e3" } else { "#38bdf8" };
    let standby = if light { "rgba(22,104,227,0.34)" } else { "rgba(148,196,242,0.34)" };
    let origin_fill = if light { "#0f9d58" } else { "#34d399" };

    let mut active_hub = infer_hub(active_name, "");
    let mut hubs: Vec<(Hub, bool, usize)> = Vec::new();
    for node in nodes {
        let name = node["name"].as_str().unwrap_or("");
        let host = node["host"].as_str().unwrap_or("");
        let hub = infer_hub(name, host);
        let is_active = !active_name.is_empty() && name.eq_ignore_ascii_case(active_name);
        if is_active {
            active_hub = hub;
        }
        if let Some(existing) = hubs.iter_mut().find(|(h, _, _)| h.code == hub.code) {
            existing.1 |= is_active;
            existing.2 += 1;
        } else {
            hubs.push((hub, is_active, 1));
        }
    }
    if hubs.is_empty() {
        hubs.push((active_hub, true, 1));
    }

    let mut svg = String::with_capacity(4096);
    svg.push_str(r#"<svg class="overview-pins" viewBox="0 0 1440 900" preserveAspectRatio="none" aria-hidden="true">"#);
    svg.push_str(r##"<defs><linearGradient id="flit-arc-active" x1="0%" y1="0%" x2="100%" y2="0%"><stop offset="0%" stop-color="#34d399"/><stop offset="55%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#60a5fa"/></linearGradient></defs>"##);

    // Standby arcs first, active arc on top.
    for &(hub, is_active, _) in &hubs {
        if is_active {
            continue;
        }
        let (dx, dy) = view.point(hub.lat, hub.lon);
        let cx = (ox + dx) * 0.5;
        let cy = oy.min(dy) - ((dx - ox).abs() * 0.16).clamp(36.0, 140.0);
        write!(
            svg,
            r#"<path d="M{ox:.1} {oy:.1} Q{cx:.1} {cy:.1} {dx:.1} {dy:.1}" fill="none" stroke="{standby}" stroke-width="1.35" stroke-dasharray="4 5"/>"#
        )
        .unwrap();
    }

    let (ax, ay) = view.point(active_hub.lat, active_hub.lon);
    let acx = (ox + ax) * 0.5;
    let acy = oy.min(ay) - ((ax - ox).abs() * 0.18).clamp(48.0, 165.0);
    write!(
        svg,
        r#"<path d="M{ox:.1} {oy:.1} Q{acx:.1} {acy:.1} {ax:.1} {ay:.1}" fill="none" stroke="{accent}" stroke-opacity="0.22" stroke-width="7" stroke-linecap="round"/>"#
    )
    .unwrap();
    write!(
        svg,
        r#"<path d="M{ox:.1} {oy:.1} Q{acx:.1} {acy:.1} {ax:.1} {ay:.1}" fill="none" stroke="url(#flit-arc-active)" stroke-width="2.4" stroke-linecap="round"/>"#
    )
    .unwrap();

    // Origin hub SHA
    if (36.0..=1390.0).contains(&ox) && (36.0..=735.0).contains(&oy) {
        let (lx, anchor) = if ox > 1220.0 { (ox - 10.0, "end") } else { (ox + 10.0, "start") };
        write!(
            svg,
            r#"<circle cx="{ox:.1}" cy="{oy:.1}" r="11" fill="{origin_fill}" fill-opacity="0.18"/><circle cx="{ox:.1}" cy="{oy:.1}" r="4.5" fill="{origin_fill}"/><text class="gw-label" x="{lx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="12" font-weight="700">SHA 上海</text>"#,
            oy + 4.0
        )
        .unwrap();
    }

    // Destination hubs
    for &(hub, is_active, count) in &hubs {
        let (dx, dy) = view.point(hub.lat, hub.lon);
        if !(48.0..=1390.0).contains(&dx) || !(36.0..=735.0).contains(&dy) {
            continue;
        }
        let r = if is_active { 5.2 } else { 3.8 };
        let fill = if is_active { accent } else { standby };
        if is_active {
            write!(
                svg,
                r#"<circle cx="{dx:.1}" cy="{dy:.1}" r="14" fill="{accent}" fill-opacity="0.20"/><circle cx="{dx:.1}" cy="{dy:.1}" r="8.5" fill="{accent}" fill-opacity="0.32"/>"#
            )
            .unwrap();
        }
        let suffix = if count > 1 {
            format!(" ({count})")
        } else {
            String::new()
        };
        let (lx, anchor) = if dx > 1220.0 { (dx - 10.0, "end") } else { (dx + 10.0, "start") };
        write!(
            svg,
            r#"<circle cx="{dx:.1}" cy="{dy:.1}" r="{r}" fill="{fill}"/><text class="gw-label" x="{lx:.1}" y="{:.1}" text-anchor="{anchor}" font-size="12" font-weight="{}">{} {}{}</text>"#,
            dy + 4.0,
            if is_active { "700" } else { "500" },
            hub.code,
            hub.city,
            suffix
        )
        .unwrap();
    }

    svg.push_str("</svg>");
    svg
}

#[derive(Deserialize)]
struct Atlas {
    #[serde(rename = "W")]
    width: f64,
    land: Vec<Vec<i32>>,
    lakes: Vec<Vec<i32>>,
    borders: Vec<Vec<i32>>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct MapQuery {
    w: Option<u32>,
    h: Option<u32>,
    zoom: i8,
}

#[derive(Clone, Copy)]
pub(super) struct Viewport {
    width: f64,
    height: f64,
    world_width: f64,
    left: f64,
    top: f64,
}

impl Viewport {
    pub(super) fn centered(width: u32, height: u32, zoom: i8) -> Self {
        let width = f64::from(width.clamp(280, 1920));
        let height = f64::from(height.clamp(360, 1200));
        let base = if width < 400.0 {
            2.45
        } else {
            (width * 0.76 / (256.0 * (152.0 / 360.0))).log2().clamp(2.35, 3.95)
        };
        let world_width = 256.0 * 2f64.powf(base + f64::from(zoom.clamp(-3, 5)) * 0.35);
        let left = (CENTER_LONGITUDE + 180.0) / 360.0 * world_width - width / 2.0;
        let top = mercator_y(CENTER_LATITUDE) * world_width - height / 2.0;
        Self { width, height, world_width, left, top }
    }

    pub(super) fn point(self, latitude: f64, longitude: f64) -> (f64, f64) {
        let x = (longitude + 180.0) / 360.0 * self.world_width;
        let dx = (x - self.left).rem_euclid(self.world_width);
        let nearest = if dx > self.width / 2.0 + self.world_width / 2.0 {
            dx - self.world_width
        } else {
            dx
        };
        (nearest, mercator_y(latitude) * self.world_width - self.top)
    }
}

fn mercator_y(latitude: f64) -> f64 {
    let angle = latitude.clamp(-85.05112878, 85.05112878).to_radians();
    (1.0 - (angle.tan() + angle.cos().recip()).ln() / std::f64::consts::PI) / 2.0
}

pub(super) async fn image(Query(query): Query<MapQuery>) -> impl IntoResponse {
    let view = Viewport::centered(query.w.unwrap_or(1440), query.h.unwrap_or(900), query.zoom);
    ([
        (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
        (header::CACHE_CONTROL, "private, max-age=1800"),
        (header::VARY, "Cookie"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ], render(view, super::feiorg::light()))
}

fn render(view: Viewport, light: bool) -> String {
    static WORLD: OnceLock<Atlas> = OnceLock::new();
    let atlas = WORLD.get_or_init(|| {
        let body = ATLAS.trim().strip_prefix("export const WORLD_ATLAS = ")
            .expect("world atlas export");
        serde_json::from_str(body.trim_end_matches(';')).expect("world atlas coordinates")
    });
    let (ocean_top, ocean_mid, ocean_deep, land_top, land_bottom, lakes, coast, borders, grid) =
        if light {
            ("#cde0f3", "#d6e5f5", "#c7dbf0", "#f6f9fd", "#eaf1f8", "#cde0f3",
             "#547294", "#647c98", "#254f87")
        } else {
            ("#0d1f35", "#091525", "#060d18", "#2b5378", "#1c3a57", "#0b1a2d",
             "#74aee0", "#091422", "#94c4f2")
        };
    let Viewport { width, height, world_width, left, top } = view;
    let mut svg = String::with_capacity(160_000);
    write!(svg, r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" preserveAspectRatio="none">
      <defs>
        <radialGradient id="ocean" cx="50%" cy="48%" r="82%" fx="50%" fy="36%">
          <stop stop-color="{ocean_top}"/><stop offset=".60" stop-color="{ocean_mid}"/><stop offset="1" stop-color="{ocean_deep}"/>
        </radialGradient>
        <linearGradient id="land" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2="0" y2="{}">
          <stop stop-color="{land_top}"/><stop offset="1" stop-color="{land_bottom}"/>
        </linearGradient>
      </defs>
      <rect width="100%" height="100%" fill="url(#ocean)"/><path fill="none" stroke="{grid}" opacity=".065" stroke-width=".7" d=""#,
        height * 0.85).unwrap();
    // Coordinates use the same 50m Mercator atlas and Pacific-centered viewport as the 142 build.
    let first = (left / world_width).floor() as i32;
    let last = ((left + width) / world_width).floor() as i32;
    for copy in first..=last {
        for meridian in 0..12 {
            let x = (f64::from(copy) + f64::from(meridian) / 12.0) * world_width - left;
            if (0.0..=width).contains(&x) {
                write!(svg, "M{x:.2} 0V{height}").unwrap();
            }
        }
    }
    for lat in [-45.0, -30.0, -15.0, 0.0, 15.0, 30.0, 45.0, 60.0] {
        let y = mercator_y(lat) * world_width - top;
        if (0.0..=height).contains(&y) {
            write!(svg, "M0 {y:.2}H{width}").unwrap();
        }
    }
    svg.push_str("\"/>");
    let scale = world_width / atlas.width;
    for copy in first..=last {
        let offset = f64::from(copy) * world_width - left;
        let area = [
            (-offset - 10.0) / scale, (top - 10.0) / scale,
            (width - offset + 10.0) / scale, (height + top + 10.0) / scale,
        ];
        for (items, closed, fill, stroke, opacity) in [
            (&atlas.land, true, "url(#land)", coast, if light { 0.56 } else { 0.38 }),
            (&atlas.lakes, true, lakes, "none", 0.0),
            (&atlas.borders, false, "none", borders, if light { 0.42 } else { 0.52 }),
        ] {
            write!(svg, "<path fill=\"{fill}\" stroke=\"{stroke}\" stroke-opacity=\"{opacity}\" stroke-width=\".85\" d=\"").unwrap();
            for poly in items {
                path(&mut svg, poly, closed, scale, offset, top, area);
            }
            svg.push_str("\"/>");
        }
    }
    svg.push_str("</svg>");
    svg
}

fn path(svg: &mut String, poly: &[i32], closed: bool, scale: f64, offset: f64, top: f64, area: [f64; 4]) {
    if poly.len() < 4 {
        return;
    }
    let [mut x0, mut y0, mut x1, mut y1] = [f64::MAX, f64::MAX, f64::MIN, f64::MIN];
    for p in poly.chunks_exact(2) {
        let (x, y) = (f64::from(p[0]), f64::from(p[1]));
        x0 = x0.min(x);
        y0 = y0.min(y);
        x1 = x1.max(x);
        y1 = y1.max(y);
    }
    if x1 < area[0] || y1 < area[1] || x0 > area[2] || y0 > area[3] {
        return;
    }
    for (index, p) in poly.chunks_exact(2).enumerate() {
        let x = f64::from(p[0]) * scale + offset;
        let y = f64::from(p[1]) * scale - top;
        let instruction = if index == 0 { 'M' } else { 'L' };
        write!(svg, "{instruction}{x:.2} {y:.2}").unwrap();
    }
    if closed {
        svg.push('Z');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn renders_world_map_svg_across_themes_and_zooms() {
        for light in [false, true] {
            for zoom in [-3, 0, 1, 5] {
                let svg = render(Viewport::centered(1440, 900, zoom), light);
                assert!(svg.starts_with("<svg "), "missing <svg> root");
                assert!(svg.ends_with("</svg>"), "missing </svg> closing tag");
                assert!(svg.contains("url(#land)"), "missing land polygons");
                assert!(svg.len() > 20_000, "unexpectedly small map svg ({} bytes)", svg.len());
            }
        }
        let pins = overlay_svg(
            0,
            "hk_gwd",
            &[
                json!({"name": "hk_gwd", "host": "hkg.edge.example.net"}),
                json!({"name": "dmit", "host": "lax.dmit.example.net"}),
            ],
        );
        assert!(pins.contains("SHA 上海"));
        assert!(pins.contains("HKG 香港"));
    }
}

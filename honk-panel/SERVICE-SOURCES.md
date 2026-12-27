# Service Routing Catalog Verification Sources

All 112 curated entries in `src/serviceRouting.js` across 8 categories (`media`, `ai`, `social`, `game`, `dev`, `office`, `finance`, `cn`) were directly audited against the shipped `/var/lib/flit/geosite.dat` (1,568 tags) and `/var/lib/flit/geoip.dat` (260 tags) on live gateway `192.168.0.128` on 2026-12-27.

- **Official Aggregate Packs (8)**: `category-emby` (83), `category-porn` (6,661), `category-ai-!cn` (228), `category-games-!cn` (887), `category-dev` (701), `category-cryptocurrency` (247), `category-scholar-!cn` (466), `cn` (109,489).
- **Dual-Stack GeoIP Bindings (6)**: `netflix` (`geoip:netflix` 122), `telegram` (`geoip:telegram` 12), `x` (`geoip:twitter` 20), `facebook` (`geoip:facebook` 124), `google` (`geoip:google` 6,788), `cloudflare` (`geoip:cloudflare` 903).
- **Multi-Geosite Binding (1)**: `playstation` writes both `geosite:playstation` (5) and `geosite:sony` (120).
- **Domestic CN Tag Mapping**: `geosite.dat` groups WeChat/QQ under `tencent` (689) and Taobao/Alipay under `alibaba` (468); standalone `wechat`/`qq`/`taobao`/`alipay` tags do not exist in `geosite.dat`.
- **Long-Tail Coverage**: Device drawer queries `GET /sys/geodata/tags` for live autocomplete over all 1,568 local `geosite.dat` tags and supports arbitrary `domain(suffix:<domain>)` rules.

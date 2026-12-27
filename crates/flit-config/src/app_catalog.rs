//! Shared application domain classification catalog and zero-dependency
//! `geosite.dat` tag scanner for both `flit-core` and `flit` control plane.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppMatch {
    pub app_id: &'static str,
    pub app_name: &'static str,
    pub category: &'static str,
    pub service_key: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeositeTagInfo {
    pub tag: String,
    pub count: u32,
}

#[inline]
fn host_matches(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Map a classified `app_id` (from `flit-core` DPI/SNI or DNS logs) to its
/// canonical panel routing `service_key` (aligned with `serviceRouting.js`).
pub fn service_key_for_app_id(app_id: &str) -> Option<&'static str> {
    match app_id {
        // Media (18 individual + 2 aggregate)
        "youtube" => Some("youtube"),
        "netflix" => Some("netflix"),
        "disney" => Some("disney"),
        "spotify" => Some("spotify"),
        "tiktok" => Some("tiktok"),
        "bahamut" => Some("bahamut"),
        "hbo" => Some("hbo"),
        "viu" => Some("viu"),
        "tvb" => Some("tvb"),
        "now" => Some("now"),
        "primevideo" => Some("primevideo"),
        "twitch" => Some("twitch"),
        "hulu" => Some("hulu"),
        "abema" => Some("abema"),
        "dmm" => Some("dmm"),
        "niconico" => Some("niconico"),
        "pixiv" => Some("pixiv"),
        "plex" => Some("plex"),
        "emby_all" => Some("emby_all"),
        "porn_all" => Some("porn_all"),
        // AI (12 individual + 1 aggregate)
        "openai" => Some("openai"),
        "claude" => Some("claude"),
        "gemini" => Some("gemini"),
        "xai" => Some("xai"),
        "perplexity" => Some("perplexity"),
        "cursor" => Some("cursor"),
        "copilot" => Some("copilot"),
        "poe" => Some("poe"),
        "windsurf" => Some("windsurf"),
        "deepseek" => Some("deepseek"),
        "manus" => Some("manus"),
        "elevenlabs" => Some("elevenlabs"),
        "ai_all" => Some("ai_all"),
        // Social (14)
        "telegram" => Some("telegram"),
        "x" => Some("x"),
        "discord" => Some("discord"),
        "whatsapp" => Some("whatsapp"),
        "instagram" => Some("instagram"),
        "facebook" => Some("facebook"),
        "reddit" => Some("reddit"),
        "line" => Some("line"),
        "threads" => Some("threads"),
        "bluesky" => Some("bluesky"),
        "signal" => Some("signal"),
        "linkedin" => Some("linkedin"),
        "pinterest" => Some("pinterest"),
        "slack" => Some("slack"),
        // Gaming (12 individual + 1 aggregate)
        "steam" => Some("steam"),
        "playstation" => Some("playstation"),
        "xbox" => Some("xbox"),
        "nintendo" => Some("nintendo"),
        "epicgames" => Some("epicgames"),
        "riot" => Some("riot"),
        "blizzard" => Some("blizzard"),
        "ea" => Some("ea"),
        "ubisoft" => Some("ubisoft"),
        "roblox" => Some("roblox"),
        "hoyoverse" => Some("hoyoverse"),
        "supercell" => Some("supercell"),
        "games_all" => Some("games_all"),
        // Dev & Cloud (12 individual + 1 aggregate)
        "github" => Some("github"),
        "google" => Some("google"),
        "docker" => Some("docker"),
        "huggingface" => Some("huggingface"),
        "cloudflare" => Some("cloudflare"),
        "aws" => Some("aws"),
        "azure" => Some("azure"),
        "vercel" => Some("vercel"),
        "gitlab" => Some("gitlab"),
        "jetbrains" => Some("jetbrains"),
        "npmjs" => Some("npmjs"),
        "tailscale" => Some("tailscale"),
        "dev_all" => Some("dev_all"),
        // System & Office (10)
        "apple" => Some("apple"),
        "icloud" => Some("icloud"),
        "microsoft" => Some("microsoft"),
        "onedrive" => Some("onedrive"),
        "notion" => Some("notion"),
        "figma" => Some("figma"),
        "dropbox" => Some("dropbox"),
        "adobe" => Some("adobe"),
        "canva" => Some("canva"),
        "bitwarden" => Some("bitwarden"),
        // Finance, Crypto, E-commerce & Tools (12 individual + 2 aggregate)
        "binance" => Some("binance"),
        "okx" => Some("okx"),
        "bybit" => Some("bybit"),
        "paypal" => Some("paypal"),
        "stripe" => Some("stripe"),
        "wise" => Some("wise"),
        "amazon" => Some("amazon"),
        "ebay" => Some("ebay"),
        "shopee" => Some("shopee"),
        "airbnb" => Some("airbnb"),
        "speedtest" => Some("speedtest"),
        "bloomberg" => Some("bloomberg"),
        "crypto_all" => Some("crypto_all"),
        "scholar_all" => Some("scholar_all"),
        // Domestic CN apps (15 individual + 1 aggregate; wechat/qq -> tencent, taobao -> alibaba)
        "wechat" | "qq" | "tencent" => Some("tencent"),
        "taobao" | "alibaba" => Some("alibaba"),
        "hongguo" => Some("hongguo"),
        "douyin" => Some("douyin"),
        "bilibili" => Some("bilibili"),
        "xiaohongshu" => Some("xiaohongshu"),
        "jd" => Some("jd"),
        "pinduoduo" => Some("pinduoduo"),
        "meituan" => Some("meituan"),
        "zhihu" => Some("zhihu"),
        "iqiyi" => Some("iqiyi"),
        "netease" => Some("netease"),
        "baidu" => Some("baidu"),
        "kuaishou" => Some("kuaishou"),
        "feishu" => Some("feishu"),
        "cn_all" => Some("cn_all"),
        _ => None,
    }
}

/// Classify a domain name into an application identity.
///
/// Order is significant: specific sub-products (e.g., `gemini.google.com`,
/// `githubcopilot.com`, `icloud.com`, `onedrive.live.com`, `primevideo.com`,
/// `amazonaws.com`, `weixin.qq.com`) MUST precede broader parent ecosystems
/// (`google.com`, `github.com`, `apple.com`, `microsoft.com`, `amazon.com`, `qq.com`).
pub fn classify_domain(domain: &str) -> Option<AppMatch> {
    let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    const RULES: &[(&[&str], &str, &str, &str, Option<&str>)] = &[
        // --- Specific sub-products before parent ecosystems ---
        // AI (specific Google/GitHub sub-services first)
        (
            &[
                "gemini.google.com",
                "generativelanguage.googleapis.com",
                "aistudio.google.com",
                "deepmind.google",
                "bard.google.com",
            ],
            "gemini",
            "Gemini",
            "ai",
            Some("gemini"),
        ),
        (
            &["githubcopilot.com", "copilot.github.com", "copilot-proxy.githubusercontent.com"],
            "copilot",
            "Copilot",
            "ai",
            Some("copilot"),
        ),
        (
            &["openai.com", "chatgpt.com", "oaiusercontent.com", "oaistatic.com", "sora.com"],
            "openai",
            "ChatGPT",
            "ai",
            Some("openai"),
        ),
        (&["anthropic.com", "claude.ai", "claude.com"], "claude", "Claude", "ai", Some("claude")),
        (&["x.ai", "grok.com"], "xai", "Grok", "ai", Some("xai")),
        (&["perplexity.ai", "pplx.ai"], "perplexity", "Perplexity", "ai", Some("perplexity")),
        (&["cursor.sh", "cursor.com", "anysphere.co"], "cursor", "Cursor", "ai", Some("cursor")),
        (&["poe.com", "poecdn.net"], "poe", "Poe", "ai", Some("poe")),
        (&["codeium.com", "windsurf.com", "windsurf.ai"], "windsurf", "Windsurf", "ai", Some("windsurf")),
        (&["deepseek.com"], "deepseek", "DeepSeek", "ai", Some("deepseek")),
        (&["manus.im", "manus.space"], "manus", "Manus", "ai", Some("manus")),
        (&["elevenlabs.io"], "elevenlabs", "ElevenLabs", "ai", Some("elevenlabs")),
        // Media (18)
        (
            &["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "yt3.ggpht.com"],
            "youtube",
            "YouTube",
            "media",
            Some("youtube"),
        ),
        (
            &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"],
            "netflix",
            "Netflix",
            "media",
            Some("netflix"),
        ),
        (
            &["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"],
            "disney",
            "Disney+",
            "media",
            Some("disney"),
        ),
        (
            &["spotify.com", "scdn.co", "spotifycdn.com"],
            "spotify",
            "Spotify",
            "media",
            Some("spotify"),
        ),
        (
            &["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com"],
            "tiktok",
            "TikTok",
            "media",
            Some("tiktok"),
        ),
        // Note: intentionally exclude general ISP domain `hinet.net`.
        (
            &["gamer.com.tw", "bahamut.com.tw"],
            "bahamut",
            "巴哈姆特动画疯",
            "media",
            Some("bahamut"),
        ),
        (&["hbo.com", "max.com", "hbomax.com", "hbomaxcdn.com"], "hbo", "HBO Max", "media", Some("hbo")),
        (&["viu.com", "viu.tv"], "viu", "Viu", "media", Some("viu")),
        (&["tvb.com", "mytvsuper.com"], "tvb", "TVB", "media", Some("tvb")),
        (&["now.com", "nowe.com"], "now", "Now TV", "media", Some("now")),
        (
            &["primevideo.com", "aiv-cdn.net", "aiv-delivery.net", "pv-cdn.net"],
            "primevideo",
            "Prime Video",
            "media",
            Some("primevideo"),
        ),
        (
            &["twitch.tv", "ttvnw.net", "jtvnw.net", "twitchcdn.net"],
            "twitch",
            "Twitch",
            "media",
            Some("twitch"),
        ),
        (&["hulu.com", "huluim.com", "hulustream.com"], "hulu", "Hulu", "media", Some("hulu")),
        (&["abema.tv", "abema.io", "ameba.jp"], "abema", "Abema", "media", Some("abema")),
        (&["dmm.com", "dmm.co.jp", "dmm-extension.com"], "dmm", "DMM", "media", Some("dmm")),
        (&["nicovideo.jp", "nimg.jp", "dmc.nico"], "niconico", "Niconico", "media", Some("niconico")),
        (&["pixiv.net", "pximg.net", "fanbox.cc"], "pixiv", "Pixiv", "media", Some("pixiv")),
        (&["plex.tv", "plex.direct"], "plex", "Plex", "media", Some("plex")),
        // Social (14)
        (
            &["telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe", "tg.dev"],
            "telegram",
            "Telegram",
            "social",
            Some("telegram"),
        ),
        (
            &[
                "x.com",
                "twitter.com",
                "twimg.com",
                "t.co",
                "twttr.com",
                "twttr.net",
                "twtrdns.net",
                "twvid.com",
                "pscp.tv",
                "periscope.tv",
                "tweetdeck.com",
                "twitpic.com",
                "vine.co",
                "cms-twdigitalassets.com",
                "ads-twitter.com",
                "twitter.map.fastly.net",
            ],
            "x",
            "X",
            "social",
            Some("x"),
        ),
        (
            &["discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media"],
            "discord",
            "Discord",
            "social",
            Some("discord"),
        ),
        (&["whatsapp.com", "whatsapp.net", "wa.me"], "whatsapp", "WhatsApp", "social", Some("whatsapp")),
        (&["threads.net", "threads.com"], "threads", "Threads", "social", Some("threads")),
        (&["instagram.com", "cdninstagram.com"], "instagram", "Instagram", "social", Some("instagram")),
        (
            &["facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "messenger.com"],
            "facebook",
            "Facebook",
            "social",
            Some("facebook"),
        ),
        (
            &["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
            "reddit",
            "Reddit",
            "social",
            Some("reddit"),
        ),
        (&["line.me", "line-scdn.net", "line-apps.com"], "line", "LINE", "social", Some("line")),
        (&["bsky.app", "bsky.social", "bsky.network"], "bluesky", "Bluesky", "social", Some("bluesky")),
        (&["signal.org", "whispersystems.org"], "signal", "Signal", "social", Some("signal")),
        (&["linkedin.com", "licdn.com"], "linkedin", "LinkedIn", "social", Some("linkedin")),
        (&["pinterest.com", "pinimg.com"], "pinterest", "Pinterest", "social", Some("pinterest")),
        (&["slack.com", "slack-edge.com", "slack-msgs.com"], "slack", "Slack", "social", Some("slack")),
        // Gaming (12)
        (
            &[
                "steampowered.com",
                "steamcommunity.com",
                "steamcontent.com",
                "steamstatic.com",
                "steamserver.net",
                "valvesoftware.com",
            ],
            "steam",
            "Steam",
            "game",
            Some("steam"),
        ),
        (
            &["playstation.com", "playstation.net", "sonyentertainmentnetwork.com", "dl.playstation.net"],
            "playstation",
            "PlayStation",
            "game",
            Some("playstation"),
        ),
        (&["xbox.com", "xboxlive.com", "xboxservices.com"], "xbox", "Xbox", "game", Some("xbox")),
        (&["nintendo.com", "nintendo.net", "nintendo.co.jp"], "nintendo", "Nintendo", "game", Some("nintendo")),
        (
            &["epicgames.com", "unrealengine.com", "ol.epicgames.com"],
            "epicgames",
            "Epic",
            "game",
            Some("epicgames"),
        ),
        (
            &["riotgames.com", "leagueoflegends.com", "valorant.com", "riotcdn.net"],
            "riot",
            "Riot",
            "game",
            Some("riot"),
        ),
        (&["blizzard.com", "battle.net", "blz-contentstack.com"], "blizzard", "战网", "game", Some("blizzard")),
        (&["ea.com", "origin.com", "eaassets-a.akamaihd.net"], "ea", "EA", "game", Some("ea")),
        (&["ubisoft.com", "ubi.com", "ubisoftconnect.com"], "ubisoft", "Ubisoft", "game", Some("ubisoft")),
        (&["roblox.com", "rbxcdn.com"], "roblox", "Roblox", "game", Some("roblox")),
        (&["hoyoverse.com", "hoyolab.com", "yuanshen.com"], "hoyoverse", "米哈游国际", "game", Some("hoyoverse")),
        (&["supercell.com", "supercellid.com"], "supercell", "Supercell", "game", Some("supercell")),
        // Dev & Cloud (specific before broad Google/Amazon/Microsoft)
        (
            &["github.com", "githubusercontent.com", "githubassets.com", "github.io"],
            "github",
            "GitHub",
            "dev",
            Some("github"),
        ),
        (&["docker.com", "docker.io", "dockerhub.com"], "docker", "Docker", "dev", Some("docker")),
        (&["huggingface.co", "hf.co"], "huggingface", "Hugging Face", "dev", Some("huggingface")),
        (
            &["cloudflare.com", "cloudflareinsights.com", "cloudflareclient.com", "workers.dev", "pages.dev", "1.1.1.1"],
            "cloudflare",
            "Cloudflare",
            "dev",
            Some("cloudflare"),
        ),
        (&["amazonaws.com", "aws.amazon.com", "awsstatic.com"], "aws", "AWS", "dev", Some("aws")),
        (&["azure.com", "azureedge.net", "azurewebsites.net", "azure.net"], "azure", "Azure", "dev", Some("azure")),
        (&["vercel.com", "vercel.app", "vercel-dns.com"], "vercel", "Vercel", "dev", Some("vercel")),
        (&["gitlab.com", "gitlab.io", "gitlab-static.net"], "gitlab", "GitLab", "dev", Some("gitlab")),
        (&["jetbrains.com", "jetbrains.net"], "jetbrains", "JetBrains", "dev", Some("jetbrains")),
        (&["npmjs.org", "npmjs.com"], "npmjs", "npm", "dev", Some("npmjs")),
        (&["tailscale.com", "tailscale.io", "ts.net"], "tailscale", "Tailscale", "dev", Some("tailscale")),
        // System & Office (iCloud/OneDrive before Apple/Microsoft)
        (&["icloud.com", "icloud-content.com"], "icloud", "iCloud", "office", Some("icloud")),
        (
            &["onedrive.com", "onedrive.live.com", "1drv.ms", "1drv.com", "sharepoint.com"],
            "onedrive",
            "OneDrive",
            "office",
            Some("onedrive"),
        ),
        (&["notion.so", "notion.site", "notion-static.com"], "notion", "Notion", "office", Some("notion")),
        (&["figma.com", "figma.net"], "figma", "Figma", "office", Some("figma")),
        (&["dropbox.com", "dropboxapi.com", "dropboxstatic.com"], "dropbox", "Dropbox", "office", Some("dropbox")),
        (&["adobe.com", "adobe.io", "adobelogin.com", "typekit.net"], "adobe", "Adobe", "office", Some("adobe")),
        (&["canva.com", "canva-static.com"], "canva", "Canva", "office", Some("canva")),
        (&["bitwarden.com", "bitwarden.net"], "bitwarden", "Bitwarden", "office", Some("bitwarden")),
        // Finance, Crypto, E-commerce & Tools
        (&["binance.com", "binance.me", "bnbstatic.com", "binance.vision"], "binance", "币安", "finance", Some("binance")),
        (&["okx.com", "okex.com"], "okx", "OKX", "finance", Some("okx")),
        (&["bybit.com", "bycsi.com"], "bybit", "Bybit", "finance", Some("bybit")),
        (&["paypal.com", "paypalobjects.com"], "paypal", "PayPal", "finance", Some("paypal")),
        (&["stripe.com", "stripe.network"], "stripe", "Stripe", "finance", Some("stripe")),
        (&["wise.com", "transferwise.com"], "wise", "Wise", "finance", Some("wise")),
        (&["amazon.com", "amazon.co.jp", "amazon.co.uk", "media-amazon.com"], "amazon", "Amazon", "finance", Some("amazon")),
        (&["ebay.com", "ebayimg.com", "ebaystatic.com"], "ebay", "eBay", "finance", Some("ebay")),
        (&["shopee.com", "shopee.tw", "shopee.sg", "shopeemobile.com"], "shopee", "Shopee", "finance", Some("shopee")),
        (&["airbnb.com", "muscache.com"], "airbnb", "Airbnb", "finance", Some("airbnb")),
        (&["speedtest.net", "ooklaserver.net", "fast.com"], "speedtest", "Speedtest", "finance", Some("speedtest")),
        (&["bloomberg.com", "bwbx.io"], "bloomberg", "Bloomberg", "finance", Some("bloomberg")),
        // Domestic CN Apps (specific before parent ecosystems)
        (
            &["weixin.qq.com", "wechat.com", "wx.qq.com", "servicewechat.com", "tenpay.com"],
            "wechat",
            "微信",
            "cn",
            Some("tencent"),
        ),
        (
            &[
                "hongguoduanju.com",
                "fqnovel.com",
                "fqnovelsdk.com",
                "fqnovelpic.com",
                "fqnovelvod.com",
                "fqnovelstatic.com",
                "fqnovelim.com",
                "fqnovelop.com",
                "fqnovel-op.com",
                "fqopenplatform.com",
                "novelfm.com",
                "novelfmvod.com",
                "novelfmpic.com",
                "novelfmstatic.com",
                "qznovel.com",
                "qznovelvod.com",
                "qznovelpic.com",
                "qznovelstatic.com",
                "fanqienovel.com",
                "fanqiesdk.com",
                "fanqiesdkvod.com",
                "fanqiesdkpic.com",
                "fanqiesdkstatic.com",
                "fanqieopen.com",
                "fanqieopenvod.com",
                "fanqieopenpic.com",
                "fanqieopenstatic.com",
                "fanqiecopyright.com",
                "changdunovel.com",
                "muyewx.com",
                "p3-novel.byteimg.com",
                "p6-novel.byteimg.com",
                "reading.snssdk.com",
                "novelapp.snssdk.com",
            ],
            "hongguo",
            "红果短剧",
            "cn",
            Some("hongguo"),
        ),
        (
            &["douyin.com", "douyinvod.com", "douyinpic.com", "douyincdn.com", "iesdouyin.com", "amemv.com", "snssdk.com"],
            "douyin",
            "抖音",
            "cn",
            Some("douyin"),
        ),
        (
            &["bilibili.com", "bilivideo.com", "hdslb.com", "biliapi.net", "b23.tv"],
            "bilibili",
            "B站",
            "cn",
            Some("bilibili"),
        ),
        (
            &["xiaohongshu.com", "xhscdn.com", "xhslink.com"],
            "xiaohongshu",
            "小红书",
            "cn",
            Some("xiaohongshu"),
        ),
        (&["qq.com", "qpic.cn", "gtimg.cn", "tencent.com"], "qq", "QQ", "cn", Some("tencent")),
        (
            &["taobao.com", "tmall.com", "alicdn.com", "alipay.com", "tbcdn.cn", "alibaba.com"],
            "taobao",
            "淘宝",
            "cn",
            Some("alibaba"),
        ),
        (&["jd.com", "360buyimg.com", "jd.hk"], "jd", "京东", "cn", Some("jd")),
        (&["pinduoduo.com", "yangkeduo.com", "pddpic.com"], "pinduoduo", "拼多多", "cn", Some("pinduoduo")),
        (&["meituan.com", "meituan.net", "dianping.com"], "meituan", "美团", "cn", Some("meituan")),
        (&["zhihu.com", "zhimg.com"], "zhihu", "知乎", "cn", Some("zhihu")),
        (&["iqiyi.com", "iqiyipic.com", "qiyi.com"], "iqiyi", "爱奇艺", "cn", Some("iqiyi")),
        (&["music.163.com", "126.net", "163.com", "netease.com"], "netease", "网易云", "cn", Some("netease")),
        (&["baidu.com", "bdstatic.com", "baidupcs.com"], "baidu", "百度", "cn", Some("baidu")),
        (&["kuaishou.com", "kwimgs.com", "gifshow.com"], "kuaishou", "快手", "cn", Some("kuaishou")),
        (&["feishu.cn", "feishucdn.com", "larkoffice.com"], "feishu", "飞书", "cn", Some("feishu")),
        // Broad parent ecosystems last
        (
            &["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googledrive.com", "android.com"],
            "google",
            "Google",
            "dev",
            Some("google"),
        ),
        (
            &["apple.com", "mzstatic.com", "cdn-apple.com", "apple-dns.net"],
            "apple",
            "Apple",
            "office",
            Some("apple"),
        ),
        (
            &["microsoft.com", "live.com", "msn.com", "windowsupdate.com", "office.com", "msedge.net"],
            "microsoft",
            "Microsoft",
            "office",
            Some("microsoft"),
        ),
    ];

    for (suffixes, id, name, category, service_key) in RULES {
        if suffixes.iter().any(|s| host_matches(&host, s)) {
            return Some(AppMatch {
                app_id: id,
                app_name: name,
                category,
                service_key: *service_key,
            });
        }
    }
    None
}

/* ---------------- Zero-Dependency V2Ray geosite.dat Tag Scanner ---------------- */

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = usize::try_from(read_varint(buf, pos)?).ok()?;
    let end = pos.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Some(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
            Some(())
        }
        1 => {
            *pos = pos.checked_add(8)?;
            (*pos <= buf.len()).then_some(())
        }
        2 => {
            read_bytes(buf, pos)?;
            Some(())
        }
        5 => {
            *pos = pos.checked_add(4)?;
            (*pos <= buf.len()).then_some(())
        }
        _ => None,
    }
}

/// Parse raw `geosite.dat` protobuf bytes and return all `(tag, domain_count)`
/// entries sorted alphabetically by lowercase tag name.
pub fn parse_geosite_tags_bytes(data: &[u8]) -> Vec<GeositeTagInfo> {
    let mut counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(tag) = read_varint(data, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wt = tag & 7;
        if field == 1 && wt == 2 {
            let Some(entry) = read_bytes(data, &mut pos) else {
                break;
            };
            let mut ep = 0usize;
            let mut code: Option<String> = None;
            let mut count = 0u32;
            while ep < entry.len() {
                let Some(t2) = read_varint(entry, &mut ep) else {
                    break;
                };
                let f2 = t2 >> 3;
                let wt2 = t2 & 7;
                match (f2, wt2) {
                    (1, 2) => {
                        let Some(b) = read_bytes(entry, &mut ep) else {
                            break;
                        };
                        if let Ok(s) = std::str::from_utf8(b) {
                            let clean = s.trim().to_ascii_lowercase();
                            if !clean.is_empty() {
                                code = Some(clean);
                            }
                        }
                    }
                    (2, 2) => {
                        let Some(_) = read_bytes(entry, &mut ep) else {
                            break;
                        };
                        count = count.saturating_add(1);
                    }
                    _ => {
                        if skip_field(entry, &mut ep, wt2).is_none() {
                            break;
                        }
                    }
                }
            }
            if let Some(tag_name) = code {
                let slot = counts.entry(tag_name).or_insert(0);
                *slot = slot.saturating_add(count);
            }
        } else if skip_field(data, &mut pos, wt).is_none() {
            break;
        }
    }
    counts
        .into_iter()
        .map(|(tag, count)| GeositeTagInfo { tag, count })
        .collect()
}

/// Read `geosite.dat` from disk and return all available tags + domain counts.
pub fn list_geosite_tags(path: &Path) -> Result<Vec<GeositeTagInfo>> {
    let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    Ok(parse_geosite_tags_bytes(&data))
}

fn default_geosite_cardinality(tag: &str) -> Option<u32> {
    Some(match tag {
        "abema" => 21,
        "adobe" => 260,
        "airbnb" => 83,
        "alibaba" => 468,
        "amazon" => 250,
        "anthropic" => 21,
        "apple" => 1673,
        "aws" => 80,
        "azure" => 154,
        "bahamut" => 5,
        "baidu" => 132,
        "bilibili" => 53,
        "binance" => 45,
        "bitwarden" => 5,
        "blizzard" => 25,
        "bloomberg" => 61,
        "bluesky" => 3,
        "bybit" => 22,
        "canva" => 6,
        "category-ai-!cn" => 228,
        "category-cryptocurrency" => 247,
        "category-dev" => 701,
        "category-emby" => 83,
        "category-games-!cn" => 887,
        "category-porn" => 6661,
        "category-scholar-!cn" => 466,
        "category-speedtest" => 329,
        "cloudflare" => 76,
        "cn" => 109_489,
        "cursor" => 5,
        "deepseek" => 2,
        "discord" => 28,
        "disney" => 225,
        "dmm" => 18,
        "docker" => 6,
        "douyin" => 71,
        "dropbox" => 25,
        "ea" => 165,
        "ebay" => 363,
        "elevenlabs" => 3,
        "epicgames" => 33,
        "facebook" => 397,
        "feishu" => 43,
        "figma" => 1,
        "fqnovel" => 47,
        "github" => 66,
        "github-copilot" => 7,
        "gitlab" => 5,
        "google" => 1081,
        "google-gemini" => 50,
        "hbo" => 65,
        "hoyoverse" => 9,
        "huggingface" => 3,
        "hulu" => 48,
        "icloud" => 53,
        "instagram" => 74,
        "iqiyi" => 20,
        "jd" => 255,
        "jetbrains" => 24,
        "kuaishou" => 40,
        "line" => 20,
        "linkedin" => 12,
        "manus" => 2,
        "meituan" => 19,
        "microsoft" => 762,
        "netease" => 55,
        "netflix" => 28,
        "niconico" => 10,
        "nintendo" => 124,
        "notion" => 7,
        "now" => 6,
        "npmjs" => 3,
        "okx" => 10,
        "onedrive" => 11,
        "openai" => 29,
        "paypal" => 245,
        "perplexity" => 5,
        "pinduoduo" => 7,
        "pinterest" => 52,
        "pixiv" => 11,
        "playstation" => 5,
        "plex" => 4,
        "poe" => 2,
        "primevideo" => 24,
        "reddit" => 12,
        "riot" => 54,
        "roblox" => 51,
        "shopee" => 21,
        "signal" => 8,
        "slack" => 11,
        "sony" => 120,
        "spotify" => 28,
        "steam" => 61,
        "stripe" => 8,
        "supercell" => 23,
        "tailscale" => 3,
        "telegram" => 21,
        "tencent" => 689,
        "threads" => 2,
        "tiktok" => 40,
        "tvb" => 14,
        "twitch" => 35,
        "ubisoft" => 31,
        "vercel" => 27,
        "viu" => 7,
        "whatsapp" => 11,
        "windsurf" => 4,
        "wise" => 2,
        "x" => 28,
        "xai" => 5,
        "xbox" => 42,
        "xiaohongshu" => 12,
        "youtube" => 178,
        "zhihu" => 6,
        _ => return None,
    })
}

fn is_aggregate_geosite_tag(tag: &str) -> bool {
    tag == "cn"
        || tag == "private"
        || tag.starts_with("category-")
        || tag.starts_with("geolocation-")
        || tag.starts_with("tld-")
}

fn lookup_geosite_cardinality(tag: &str, dynamic_counts: Option<&BTreeMap<String, u32>>) -> u32 {
    if let Some(c) = dynamic_counts.and_then(|m| m.get(tag)).copied().filter(|&c| c > 0) {
        return c;
    }
    if let Some(c) = default_geosite_cardinality(tag) {
        return c;
    }
    if is_aggregate_geosite_tag(tag) {
        50_000
    } else {
        500
    }
}

fn is_valid_colon_mac(s: &str) -> bool {
    if s.len() != 17 {
        return false;
    }
    for (i, b) in s.bytes().enumerate() {
        if i % 3 == 2 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn strip_call<'a>(s: &'a str, fn_name: &str) -> Option<&'a str> {
    let s = s.trim();
    if s.len() <= fn_name.len() + 2 || !s.ends_with(')') {
        return None;
    }
    let head = &s[..fn_name.len()];
    if !head.eq_ignore_ascii_case(fn_name) {
        return None;
    }
    let rest = s[fn_name.len()..s.len() - 1].trim_start();
    let inner = rest.strip_prefix('(')?.trim();
    if inner.is_empty() || inner.contains('(') || inner.contains(')') {
        return None;
    }
    Some(inner)
}

fn parse_simple_device_intent(
    expr: &str,
    dynamic_counts: Option<&BTreeMap<String, u32>>,
) -> Option<(String, (u8, i64))> {
    let trimmed = expr.trim();
    if trimmed.is_empty() || trimmed.contains('!') {
        return None;
    }
    let mut parts = trimmed.split("&&");
    let first = parts.next()?.trim();
    let second = parts.next().map(str::trim);
    if parts.next().is_some() {
        return None;
    }

    let dev_id = if let Some(inner) = strip_call(first, "mac") {
        if inner.contains(',') {
            return None;
        }
        let unquoted = inner.trim_matches(|c| c == '\'' || c == '"').trim().to_ascii_lowercase();
        if !is_valid_colon_mac(&unquoted) {
            return None;
        }
        format!("mac:{unquoted}")
    } else if let Some(inner) = strip_call(first, "sip") {
        if inner.contains(',') {
            return None;
        }
        let unquoted = inner.trim_matches(|c| c == '\'' || c == '"').trim();
        let ip: std::net::IpAddr = unquoted.parse().ok()?;
        format!("ip:{}", ip.to_string().to_ascii_lowercase())
    } else {
        return None;
    };

    let Some(pred) = second else {
        return Some((dev_id, (4, i64::MAX)));
    };

    if let Some(inner) = strip_call(pred, "domain") {
        let terms: Vec<&str> = inner.split(',').map(str::trim).collect();
        if terms.is_empty() || terms.iter().any(|t| t.is_empty()) {
            return None;
        }
        let all_geosite = terms
            .iter()
            .all(|t| t.len() > 8 && t[..8].eq_ignore_ascii_case("geosite:"));
        if all_geosite {
            let mut has_agg = false;
            let mut max_count = 0u32;
            for t in &terms {
                let tag = t[8..].trim().to_ascii_lowercase();
                if tag.is_empty() {
                    return None;
                }
                if is_aggregate_geosite_tag(&tag) {
                    has_agg = true;
                }
                max_count = max_count.max(lookup_geosite_cardinality(&tag, dynamic_counts));
            }
            let tier = if has_agg { 2 } else { 1 };
            return Some((dev_id, (tier, i64::from(max_count))));
        }
        let any_geosite = terms
            .iter()
            .any(|t| t.len() >= 8 && t[..8].eq_ignore_ascii_case("geosite:"));
        if any_geosite {
            return None;
        }
        let mut best_score = i64::MAX;
        for t in &terms {
            let low = t.to_ascii_lowercase();
            let (bonus, body) = if let Some(rest) = low.strip_prefix("full:") {
                (-1_000_000i64, rest.trim())
            } else if let Some(rest) = low.strip_prefix("suffix:") {
                (0i64, rest.trim())
            } else if let Some(rest) = low.strip_prefix("keyword:") {
                (100_000i64, rest.trim())
            } else {
                (0i64, low.as_str())
            };
            if body.is_empty() {
                return None;
            }
            let labels = body.split('.').count() as i64;
            let score = bonus - labels * 1000 - (body.len() as i64);
            best_score = best_score.min(score);
        }
        return Some((dev_id, (0, best_score)));
    }

    if let Some(inner) = strip_call(pred, "dip") {
        let terms: Vec<&str> = inner.split(',').map(str::trim).collect();
        if terms.is_empty() || terms.iter().any(|t| t.is_empty()) {
            return None;
        }
        let all_geoip = terms
            .iter()
            .all(|t| t.len() > 6 && t[..6].eq_ignore_ascii_case("geoip:"));
        if !all_geoip {
            return None;
        }
        let mut max_score = 0i64;
        for t in &terms {
            let tag = t[6..].trim().to_ascii_lowercase();
            let s = match tag.as_str() {
                "telegram" => 21,
                "netflix" | "twitter" => 28,
                "facebook" => 397,
                _ => 1000,
            };
            max_score = max_score.max(s);
        }
        return Some((dev_id, (3, max_score)));
    }

    None
}

/// Compute an index permutation `0..expressions.len()` that canonicalizes same-device
/// declarative rules by cardinality specificity while leaving non-device and compound rules in place.
pub fn canonical_device_rule_permutation(
    expressions: &[String],
    dynamic_counts: Option<&BTreeMap<String, u32>>,
) -> Vec<usize> {
    let mut perm: Vec<usize> = (0..expressions.len()).collect();
    if expressions.len() <= 1 {
        return perm;
    }
    let mut buckets: BTreeMap<String, Vec<(usize, u8, i64)>> = BTreeMap::new();
    for (idx, expr) in expressions.iter().enumerate() {
        if let Some((dev_id, (tier, score))) = parse_simple_device_intent(expr, dynamic_counts) {
            buckets.entry(dev_id).or_default().push((idx, tier, score));
        }
    }
    for mut bucket in buckets.into_values() {
        if bucket.len() <= 1 {
            continue;
        }
        let slots: Vec<usize> = bucket.iter().map(|&(idx, _, _)| idx).collect();
        bucket.sort_by_key(|&(idx, tier, score)| (tier, score, idx));
        for (slot, (orig_idx, _, _)) in slots.into_iter().zip(bucket.into_iter()) {
            perm[slot] = orig_idx;
        }
    }
    perm
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_len_field(field: u64, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint((field << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn build_geosite_bytes(entries: &[(&str, usize)]) -> Vec<u8> {
        let mut root = Vec::new();
        for (code, count) in entries {
            let mut sub = Vec::new();
            encode_len_field(1, code.as_bytes(), &mut sub);
            for i in 0..*count {
                let mut dom = Vec::new();
                let val = format!("d{i}.example.com");
                encode_len_field(2, val.as_bytes(), &mut dom);
                encode_len_field(2, &dom, &mut sub);
            }
            encode_len_field(1, &sub, &mut root);
        }
        root
    }

    #[test]
    fn classifies_expanded_catalog_and_respects_specificity() {
        // Specific sub-products win over broad parents
        assert_eq!(classify_domain("gemini.google.com").unwrap().app_id, "gemini");
        assert_eq!(classify_domain("api.githubcopilot.com").unwrap().app_id, "copilot");
        assert_eq!(classify_domain("p1-ws.icloud.com").unwrap().app_id, "icloud");
        assert_eq!(classify_domain("mask.apple-dns.net.").unwrap().app_id, "apple");
        assert_eq!(classify_domain("onedrive.live.com").unwrap().app_id, "onedrive");
        assert_eq!(classify_domain("s3.amazonaws.com").unwrap().app_id, "aws");
        assert_eq!(classify_domain("www.primevideo.com").unwrap().app_id, "primevideo");
        assert_eq!(classify_domain("www.amazon.co.jp").unwrap().app_id, "amazon");
        assert_eq!(classify_domain("www.threads.net").unwrap().app_id, "threads");

        // Newly added categories carry canonical service_key for one-click drawer control
        for (host, exp_id, exp_svc) in [
            ("store.steampowered.com", "steam", "steam"),
            ("dl.playstation.net", "playstation", "playstation"),
            ("account.xbox.com", "xbox", "xbox"),
            ("eshop.nintendo.net", "nintendo", "nintendo"),
            ("usher.ttvnw.net", "twitch", "twitch"),
            ("stream.binance.com", "binance", "binance"),
            ("www.okx.com", "okx", "okx"),
            ("www.notion.so", "notion", "notion"),
            ("www.figma.com", "figma", "figma"),
            ("www.xiaohongshu.com", "xiaohongshu", "xiaohongshu"),
            ("open.feishu.cn", "feishu", "feishu"),
            ("szshort.weixin.qq.com", "wechat", "tencent"),
            ("img.alicdn.com", "taobao", "alibaba"),
            ("upos.bilivideo.com", "bilibili", "bilibili"),
            ("1.1.1.1", "cloudflare", "cloudflare"),
            ("www.hongguoduanju.com", "hongguo", "hongguo"),
            ("v3-vod.fqnovelvod.com", "hongguo", "hongguo"),
            ("api5-normal-lf.fqnovel.com", "hongguo", "hongguo"),
            ("v6-vod.novelfmvod.com", "hongguo", "hongguo"),
            ("reading.snssdk.com", "hongguo", "hongguo"),
            ("novelapp.snssdk.com", "hongguo", "hongguo"),
            ("is.snssdk.com", "douyin", "douyin"),
            ("video.pscp.tv", "x", "x"),
            ("api.twttr.com", "x", "x"),
            ("abs.twimg.com", "x", "x"),
        ] {
            let m = classify_domain(host).unwrap_or_else(|| panic!("expected match for {host}"));
            assert_eq!(m.app_id, exp_id, "host={host}");
            assert_eq!(m.service_key, Some(exp_svc), "host={host}");
            assert_eq!(service_key_for_app_id(exp_id), Some(exp_svc));
        }
    }

    #[test]
    fn does_not_misclassify_hinet_isp_as_bahamut() {
        assert_eq!(classify_domain("www.hinet.net"), None);
        assert_eq!(classify_domain("dns.hinet.net"), None);
        assert_eq!(classify_domain("ani.gamer.com.tw").unwrap().app_id, "bahamut");
        assert_eq!(classify_domain("www.bahamut.com.tw").unwrap().app_id, "bahamut");
    }

    #[test]
    fn parses_geosite_tags_sorted_and_handles_truncation_without_panic() {
        let raw = build_geosite_bytes(&[
            ("CATEGORY-AI-!CN", 3),
            ("oracle", 2),
            ("netflix", 5),
        ]);
        let tags = parse_geosite_tags_bytes(&raw);
        assert_eq!(
            tags,
            vec![
                GeositeTagInfo { tag: "category-ai-!cn".into(), count: 3 },
                GeositeTagInfo { tag: "netflix".into(), count: 5 },
                GeositeTagInfo { tag: "oracle".into(), count: 2 },
            ]
        );

        // Truncated / malformed bytes must never panic
        assert!(parse_geosite_tags_bytes(&[]).is_empty());
        let _ = parse_geosite_tags_bytes(&raw[..raw.len() / 2]);
        let _ = parse_geosite_tags_bytes(&[0xff, 0xff, 0xff, 0x01, 0x0a, 0x7f]);
    }

    #[test]
    fn canonical_device_rule_permutation_orders_subsets_aggregates_geoip_and_base() {
        // Exact live 192.168.0.138 layout + multi-tier hierarchy + compound non-intent rule untouched
        let exprs: Vec<String> = vec![
            "l4proto(udp) && dport(443)".into(),
            "mac('4e:fe:51:3e:16:95')",
            "mac('4e:fe:51:3e:16:95') && dip(geoip:twitter)",
            "mac('4e:fe:51:3e:16:95') && domain(geosite:category-dev)",
            "mac('4e:fe:51:3e:16:95') && domain(geosite:google)",
            "mac('4e:fe:51:3e:16:95') && domain(geosite:youtube)",
            "mac('4e:fe:51:3e:16:95') && domain(geosite:x)",
            "mac('4e:fe:51:3e:16:95') && domain(suffix:emby.myhome.com)",
            "mac('4e:fe:51:3e:16:95') && domain(geosite:netflix) && dport(443)".into(),
            "dip(geoip:cn)".into(),
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let perm = canonical_device_rule_permutation(&exprs, None);
        let reordered: Vec<&str> = perm.iter().map(|&i| exprs[i].as_str()).collect();
        assert_eq!(
            reordered,
            vec![
                "l4proto(udp) && dport(443)",
                "mac('4e:fe:51:3e:16:95') && domain(suffix:emby.myhome.com)",
                "mac('4e:fe:51:3e:16:95') && domain(geosite:x)",
                "mac('4e:fe:51:3e:16:95') && domain(geosite:youtube)",
                "mac('4e:fe:51:3e:16:95') && domain(geosite:google)",
                "mac('4e:fe:51:3e:16:95') && domain(geosite:category-dev)",
                "mac('4e:fe:51:3e:16:95') && dip(geoip:twitter)",
                "mac('4e:fe:51:3e:16:95')",
                "mac('4e:fe:51:3e:16:95') && domain(geosite:netflix) && dport(443)",
                "dip(geoip:cn)",
            ]
        );
    }
}

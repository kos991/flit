//! Zero-dependency Layer-7 traffic fingerprinting for `flit-core`:
//! TLS ClientHello (JA4 + SNI), HTTP Host, SSH, BitTorrent, QUIC, STUN,
//! WireGuard, Telegram MTProto IP CIDR, and domain-to-application classification.

use std::net::{IpAddr, Ipv4Addr};

use serde::Serialize;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FlowFingerprint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub l7_proto: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ja4: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_id: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_name: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_category: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_evidence: Option<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsHelloInfo {
    pub sni: Option<String>,
    pub ja4: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppInfo {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
}

/// FIPS 180-4 SHA-256 returning the first 12 lowercase hex characters.
pub fn sha256_hex12(input: &str) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = input.as_bytes().to_vec();
    let bit_len = (msg.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let full = format!("{:08x}{:08x}", h[0], h[1]);
    full[..12].to_string()
}

#[inline]
fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) as u8 == (v & 0xff) as u8)
}

#[inline]
fn tls_ver_code(ver: u16) -> &'static str {
    match ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        _ => "00",
    }
}

/// Parse a TLS ClientHello record to extract optional SNI and standard JA4 fingerprint.
pub fn parse_tls_client_hello(buf: &[u8]) -> Option<TlsHelloInfo> {
    if buf.len() < 44 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let legacy_ver = u16::from_be_bytes([buf[9], buf[10]]);
    let mut pos = 43usize;
    if pos >= buf.len() {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > buf.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if cs_len % 2 != 0 || pos + cs_len > buf.len() {
        return None;
    }
    let mut ciphers = Vec::new();
    for pair in buf[pos..pos + cs_len].chunks_exact(2) {
        let cs = u16::from_be_bytes([pair[0], pair[1]]);
        if !is_grease(cs) {
            ciphers.push(cs);
        }
    }
    pos += cs_len;
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.saturating_add(ext_total).min(buf.len());

    let mut sni: Option<String> = None;
    let mut alpn_first: Option<&[u8]> = None;
    let mut best_supported_ver: Option<u16> = None;
    let mut all_ext_count = 0usize;
    let mut hash_exts: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();

    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        let edata = &buf[pos..pos + elen];
        if !is_grease(etype) {
            all_ext_count += 1;
            if etype != 0x0000 && etype != 0x0010 {
                hash_exts.push(etype);
            }
            match etype {
                0x0000 => {
                    // server_name
                    if sni.is_none() && elen >= 5 {
                        let list_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        if list_len + 2 <= edata.len() && edata.len() >= 5 && edata[2] == 0 {
                            let nlen = u16::from_be_bytes([edata[3], edata[4]]) as usize;
                            if 5 + nlen <= edata.len()
                                && let Ok(host) = std::str::from_utf8(&edata[5..5 + nlen])
                            {
                                let h = host.trim().to_ascii_lowercase();
                                if !h.is_empty() {
                                    sni = Some(h);
                                }
                            }
                        }
                    }
                }
                0x0010 => {
                    // application_layer_protocol_negotiation
                    if alpn_first.is_none() && edata.len() >= 3 {
                        let proto_len = edata[2] as usize;
                        if proto_len > 0 && 3 + proto_len <= edata.len() {
                            alpn_first = Some(&edata[3..3 + proto_len]);
                        }
                    }
                }
                0x002b => {
                    // supported_versions
                    if edata.len() >= 3 {
                        let vlen = edata[0] as usize;
                        for pair in edata[1..edata.len().min(1 + vlen)].chunks_exact(2) {
                            let v = u16::from_be_bytes([pair[0], pair[1]]);
                            if !is_grease(v) {
                                best_supported_ver =
                                    Some(best_supported_ver.map_or(v, |cur| cur.max(v)));
                            }
                        }
                    }
                }
                0x000d => {
                    // signature_algorithms
                    if edata.len() >= 2 {
                        let slen = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                        for pair in edata[2..edata.len().min(2 + slen)].chunks_exact(2) {
                            let s = u16::from_be_bytes([pair[0], pair[1]]);
                            if !is_grease(s) {
                                sig_algs.push(s);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        pos += elen;
    }

    let ver = tls_ver_code(best_supported_ver.unwrap_or(legacy_ver));
    let sni_flag = if sni.is_some() { 'd' } else { 'i' };
    let cs_cnt = ciphers.len().min(99);
    let ext_cnt = all_ext_count.min(99);
    let alpn2 = match alpn_first {
        Some(bytes) if !bytes.is_empty() => {
            let first = bytes[0];
            let last = bytes[bytes.len() - 1];
            if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
                format!("{}{}", first as char, last as char)
            } else {
                "00".to_string()
            }
        }
        _ => "00".to_string(),
    };

    ciphers.sort_unstable();
    let cs_hash = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let joined = ciphers
            .iter()
            .map(|c| format!("{c:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        sha256_hex12(&joined)
    };

    hash_exts.sort_unstable();
    let ext_hash = if hash_exts.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else {
        let ext_part = hash_exts
            .iter()
            .map(|e| format!("{e:04x}"))
            .collect::<Vec<_>>()
            .join(",");
        let combined = if sig_algs.is_empty() {
            ext_part
        } else {
            let sig_part = sig_algs
                .iter()
                .map(|s| format!("{s:04x}"))
                .collect::<Vec<_>>()
                .join(",");
            format!("{ext_part}_{sig_part}")
        };
        sha256_hex12(&combined)
    };

    let ja4 = format!("t{ver}{sni_flag}{cs_cnt:02}{ext_cnt:02}{alpn2}_{cs_hash}_{ext_hash}");
    Some(TlsHelloInfo { sni, ja4 })
}

fn http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let mut headers = text.split("\r\n");
    if !headers.next()?.contains(" HTTP/1.") {
        return None;
    }
    let value = headers.take_while(|line| !line.is_empty()).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("host").then_some(value.trim())
    })?;
    let domain = value.rsplit_once(':').map_or(value, |(name, port)| {
        if port.parse::<u16>().is_ok() {
            name
        } else {
            value
        }
    });
    (!domain.is_empty()
        && domain.len() <= 253
        && domain
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.')))
    .then(|| domain.to_ascii_lowercase())
}

#[inline]
fn host_matches(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Classify a domain name into an application identity.
pub fn classify_domain(domain: &str) -> Option<AppInfo> {
    let host = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }

    const RULES: &[(&[&str], &str, &str, &str)] = &[
        // Media (10)
        (
            &["youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "yt3.ggpht.com"],
            "youtube",
            "YouTube",
            "media",
        ),
        (
            &["netflix.com", "nflxvideo.net", "nflximg.net", "nflxso.net", "nflxext.com"],
            "netflix",
            "Netflix",
            "media",
        ),
        (
            &["disneyplus.com", "disney-plus.net", "bamgrid.com", "dssott.com"],
            "disney",
            "Disney+",
            "media",
        ),
        (
            &["spotify.com", "scdn.co", "spotifycdn.com"],
            "spotify",
            "Spotify",
            "media",
        ),
        (
            &["tiktok.com", "tiktokv.com", "tiktokcdn.com", "musical.ly", "byteoversea.com"],
            "tiktok",
            "TikTok",
            "media",
        ),
        (
            &["gamer.com.tw", "bahamut.com.tw", "hinet.net"],
            "bahamut",
            "巴哈姆特动画疯",
            "media",
        ),
        (&["hbo.com", "max.com", "hbomax.com", "hbomaxcdn.com"], "hbo", "HBO / Max", "media"),
        (&["viu.com", "viu.tv"], "viu", "Viu", "media"),
        (&["tvb.com", "mytvsuper.com"], "tvb", "TVB", "media"),
        (&["now.com", "nowe.com"], "now", "Now TV", "media"),
        // AI (6)
        (
            &["openai.com", "chatgpt.com", "oaiusercontent.com", "oaistatic.com"],
            "openai",
            "ChatGPT",
            "ai",
        ),
        (&["anthropic.com", "claude.ai"], "claude", "Claude", "ai"),
        (
            &["gemini.google.com", "generativelanguage.googleapis.com", "aistudio.google.com", "deepmind.google"],
            "gemini",
            "Gemini",
            "ai",
        ),
        (&["x.ai", "grok.com"], "xai", "Grok", "ai"),
        (&["perplexity.ai", "pplx.ai"], "perplexity", "Perplexity", "ai"),
        (&["cursor.sh", "cursor.com", "anysphere.co"], "cursor", "Cursor", "ai"),
        // Social (8)
        (
            &["telegram.org", "t.me", "telegram.me", "tdesktop.com", "telesco.pe", "tg.dev"],
            "telegram",
            "Telegram",
            "social",
        ),
        (&["x.com", "twitter.com", "twimg.com", "t.co"], "x", "X", "social"),
        (
            &["discord.com", "discordapp.com", "discordapp.net", "discord.gg", "discord.media"],
            "discord",
            "Discord",
            "social",
        ),
        (&["whatsapp.com", "whatsapp.net", "wa.me"], "whatsapp", "WhatsApp", "social"),
        (&["instagram.com", "cdninstagram.com"], "instagram", "Instagram", "social"),
        (
            &["facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "messenger.com"],
            "facebook",
            "Facebook",
            "social",
        ),
        (
            &["reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"],
            "reddit",
            "Reddit",
            "social",
        ),
        (&["line.me", "line-scdn.net", "line-apps.com"], "line", "LINE", "social"),
        // Dev (4)
        (
            &["github.com", "githubusercontent.com", "githubassets.com", "github.io"],
            "github",
            "GitHub",
            "dev",
        ),
        (
            &["docker.com", "docker.io", "dockerhub.com"],
            "docker",
            "Docker",
            "dev",
        ),
        (&["huggingface.co", "hf.co"], "huggingface", "Hugging Face", "dev"),
        // CN & Popular Domestic Apps
        (
            &["weixin.qq.com", "wechat.com", "wx.qq.com", "servicewechat.com", "tenpay.com"],
            "wechat",
            "微信",
            "cn_app",
        ),
        (
            &["douyin.com", "douyinvod.com", "douyinpic.com", "amemv.com", "snssdk.com"],
            "douyin",
            "抖音",
            "cn_app",
        ),
        (
            &["bilibili.com", "bilivideo.com", "hdslb.com", "biliapi.net", "b23.tv"],
            "bilibili",
            "B站",
            "cn_app",
        ),
        (&["qq.com", "qpic.cn", "gtimg.cn"], "qq", "QQ", "cn_app"),
        (
            &["taobao.com", "tmall.com", "alicdn.com", "alipay.com", "tbcdn.cn"],
            "taobao",
            "淘宝",
            "cn_app",
        ),
        (&["jd.com", "360buyimg.com", "jd.hk"], "jd", "京东", "cn_app"),
        (&["iqiyi.com", "iqiyipic.com", "qiyi.com"], "iqiyi", "爱奇艺", "cn_app"),
        (&["music.163.com", "126.net", "163.com"], "netease", "网易云", "cn_app"),
        (&["baidu.com", "bdstatic.com", "baidupcs.com"], "baidu", "百度", "cn_app"),
        // Gaming & Platforms
        (
            &["steampowered.com", "steamcommunity.com", "steamcontent.com", "steamstatic.com", "valvesoftware.com"],
            "steam",
            "Steam",
            "game",
        ),
        (&["playstation.com", "playstation.net", "sonyentertainmentnetwork.com"], "playstation", "PlayStation", "game"),
        (&["nintendo.com", "nintendo.net", "nintendo.co.jp"], "nintendo", "Nintendo", "game"),
        (&["xbox.com", "xboxlive.com"], "xbox", "Xbox", "game"),
        // Ecosystem (check google after youtube/gemini/github, apple/microsoft after specific)
        (
            &["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "googledrive.com", "android.com"],
            "google",
            "Google",
            "dev",
        ),
        (&["apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "apple-dns.net"], "apple", "Apple", "system"),
        (
            &["microsoft.com", "live.com", "msn.com", "windowsupdate.com", "office.com", "azure.com", "msedge.net"],
            "microsoft",
            "Microsoft",
            "system",
        ),
        (&["cloudflare.com", "cloudflareinsights.com", "1.1.1.1"], "cloudflare", "Cloudflare", "infra"),
    ];

    for (suffixes, id, name, category) in RULES {
        if suffixes.iter().any(|s| host_matches(&host, s)) {
            return Some(AppInfo { id, name, category });
        }
    }
    None
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: [u8; 4], prefix: u8) -> bool {
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn is_telegram_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else {
        return false;
    };
    const CIDRS: &[([u8; 4], u8)] = &[
        ([149, 154, 160, 0], 20),
        ([91, 108, 4, 0], 22),
        ([91, 108, 8, 0], 22),
        ([91, 108, 12, 0], 22),
        ([91, 108, 16, 0], 22),
        ([91, 108, 20, 0], 22),
        ([91, 108, 56, 0], 22),
        ([95, 161, 64, 0], 20),
        ([185, 76, 151, 0], 24),
    ];
    CIDRS.iter().any(|(net, prefix)| ipv4_in_cidr(v4, *net, *prefix))
}

fn is_quic_initial_or_long(buf: &[u8]) -> bool {
    if buf.len() < 7 || (buf[0] & 0x80) == 0 || (buf[0] & 0x40) == 0 {
        return false;
    }
    let version = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    version == 0x0000_0001 || version == 0x6b33_43cf
}

fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20
        && (buf[0] & 0xc0) == 0
        && buf[4..8] == [0x21, 0x12, 0xa4, 0x42]
}

fn is_wireguard_packet(buf: &[u8]) -> bool {
    if buf.len() < 4 || buf[1..4] != [0, 0, 0] {
        return false;
    }
    match buf[0] {
        1 => buf.len() == 148,
        2 => buf.len() == 92,
        4 => buf.len() >= 32,
        _ => false,
    }
}

fn is_bittorrent_udp(buf: &[u8]) -> bool {
    buf.starts_with(b"d1:ad2:id20:") || buf.starts_with(b"d1:rd2:id20:") || buf.starts_with(b"d1:q")
}

/// Inspect a TCP stream first-packet peek + domain/destination into a deep `FlowFingerprint`.
pub fn inspect_tcp(
    peek: Option<&[u8]>,
    domain: Option<&str>,
    dst_ip: IpAddr,
    _dst_port: u16,
) -> FlowFingerprint {
    let mut fp = FlowFingerprint::default();
    let mut sniffed_domain: Option<String> = None;

    if let Some(buf) = peek
        && !buf.is_empty()
    {
        if let Some(hello) = parse_tls_client_hello(buf) {
            fp.l7_proto = Some("tls");
            fp.ja4 = Some(hello.ja4);
            sniffed_domain = hello.sni;
        } else if let Some(host) = http_host(buf) {
            fp.l7_proto = Some("http");
            sniffed_domain = Some(host);
        } else if buf.starts_with(b"SSH-2.0-") || buf.starts_with(b"SSH-1.") {
            fp.l7_proto = Some("ssh");
        } else if buf.len() >= 20 && buf[0] == 19 && &buf[1..20] == b"BitTorrent protocol" {
            fp.l7_proto = Some("bittorrent");
        }
    }

    let eff_domain = domain
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(sniffed_domain.as_deref());

    if let Some(dom) = eff_domain
        && let Some(app) = classify_domain(dom)
    {
        fp.app_id = Some(app.id);
        fp.app_name = Some(app.name);
        fp.app_category = Some(app.category);
        fp.app_evidence = Some(if fp.ja4.is_some() { "sni+ja4" } else { "sni" });
        return fp;
    }

    if is_telegram_ip(dst_ip) {
        fp.l7_proto = fp.l7_proto.or(Some("mtproto"));
        fp.app_id = Some("telegram");
        fp.app_name = Some("Telegram");
        fp.app_category = Some("social");
        fp.app_evidence = Some("ip_cidr");
        return fp;
    }

    match fp.l7_proto {
        Some("ssh") => {
            fp.app_id = Some("ssh");
            fp.app_name = Some("SSH");
            fp.app_category = Some("proto");
            fp.app_evidence = Some("dpi");
        }
        Some("bittorrent") => {
            fp.app_id = Some("bittorrent");
            fp.app_name = Some("BitTorrent");
            fp.app_category = Some("proto");
            fp.app_evidence = Some("dpi");
        }
        _ => {}
    }

    fp
}

/// Inspect a UDP first-packet payload + domain/destination into a deep `FlowFingerprint`.
pub fn inspect_udp(
    payload: &[u8],
    domain: Option<&str>,
    dst_ip: IpAddr,
    dst_port: u16,
) -> FlowFingerprint {
    let mut fp = FlowFingerprint::default();

    if is_quic_initial_or_long(payload) {
        fp.l7_proto = Some("quic");
    } else if is_stun_packet(payload) {
        fp.l7_proto = Some("stun");
    } else if is_wireguard_packet(payload) {
        fp.l7_proto = Some("wireguard");
    } else if is_bittorrent_udp(payload) {
        fp.l7_proto = Some("bittorrent");
    } else if dst_port == 53 && payload.len() >= 12 {
        fp.l7_proto = Some("dns");
    }

    if let Some(dom) = domain.map(str::trim).filter(|s| !s.is_empty())
        && let Some(app) = classify_domain(dom)
    {
        fp.app_id = Some(app.id);
        fp.app_name = Some(app.name);
        fp.app_category = Some(app.category);
        fp.app_evidence = Some(if fp.l7_proto == Some("quic") {
            "quic+dns"
        } else {
            "dns"
        });
        return fp;
    }

    if is_telegram_ip(dst_ip) {
        fp.l7_proto = fp.l7_proto.or(Some("mtproto"));
        fp.app_id = Some("telegram");
        fp.app_name = Some("Telegram");
        fp.app_category = Some("social");
        fp.app_evidence = Some("ip_cidr");
        return fp;
    }

    match fp.l7_proto {
        Some("stun") => {
            fp.app_id = Some("stun");
            fp.app_name = Some("WebRTC / 语音");
            fp.app_category = Some("proto");
            fp.app_evidence = Some("dpi");
        }
        Some("wireguard") => {
            fp.app_id = Some("wireguard");
            fp.app_name = Some("WireGuard");
            fp.app_category = Some("proto");
            fp.app_evidence = Some("dpi");
        }
        Some("bittorrent") => {
            fp.app_id = Some("bittorrent");
            fp.app_name = Some("BitTorrent");
            fp.app_category = Some("proto");
            fp.app_evidence = Some("dpi");
        }
        _ => {}
    }

    fp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_client_hello(
        sni: Option<&str>,
        alpn: Option<&str>,
        with_grease: bool,
        with_tls13: bool,
    ) -> Vec<u8> {
        let mut exts = Vec::new();
        if with_grease {
            // GREASE extension 0x0a0a, empty
            exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x00]);
        }
        if let Some(host) = sni {
            let h = host.as_bytes();
            let entry_len = 1 + 2 + h.len();
            let list_len = entry_len;
            exts.extend_from_slice(&0x0000u16.to_be_bytes());
            exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
            exts.extend_from_slice(&(list_len as u16).to_be_bytes());
            exts.push(0);
            exts.extend_from_slice(&(h.len() as u16).to_be_bytes());
            exts.extend_from_slice(h);
        }
        if let Some(proto) = alpn {
            let p = proto.as_bytes();
            let list_len = 1 + p.len();
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&((2 + list_len) as u16).to_be_bytes());
            exts.extend_from_slice(&(list_len as u16).to_be_bytes());
            exts.push(p.len() as u8);
            exts.extend_from_slice(p);
        }
        if with_tls13 {
            // supported_versions: GREASE 0x1a1a + TLS 1.3 (0x0304) + TLS 1.2 (0x0303)
            exts.extend_from_slice(&0x002bu16.to_be_bytes());
            exts.extend_from_slice(&7u16.to_be_bytes());
            exts.push(6);
            exts.extend_from_slice(&0x1a1au16.to_be_bytes());
            exts.extend_from_slice(&0x0304u16.to_be_bytes());
            exts.extend_from_slice(&0x0303u16.to_be_bytes());
        }
        // signature_algorithms (0x000d)
        exts.extend_from_slice(&0x000du16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&0x0403u16.to_be_bytes());
        exts.extend_from_slice(&0x0804u16.to_be_bytes());

        let mut ciphers = Vec::new();
        if with_grease {
            ciphers.extend_from_slice(&0x2a2au16.to_be_bytes());
        }
        ciphers.extend_from_slice(&0x1302u16.to_be_bytes());
        ciphers.extend_from_slice(&0x1301u16.to_be_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // client version TLS 1.2
        body.extend_from_slice(&[0x55; 32]); // random
        body.push(0); // session_id_len
        body.extend_from_slice(&(ciphers.len() as u16).to_be_bytes());
        body.extend_from_slice(&ciphers);
        body.push(1);
        body.push(0); // compression null
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut out = Vec::new();
        out.push(0x16);
        out.extend_from_slice(&[0x03, 0x01]);
        out.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
        out.push(0x01);
        let len_bytes = (body.len() as u32).to_be_bytes();
        out.extend_from_slice(&len_bytes[1..4]);
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn ja4_filters_grease_and_computes_deterministic_hashes() {
        // FIPS 180-4 SHA-256("abc") -> ba7816bf8f01...
        assert_eq!(sha256_hex12("abc"), "ba7816bf8f01");

        let ch_grease = build_test_client_hello(Some("www.youtube.com"), Some("h2"), true, true);
        let ch_clean = build_test_client_hello(Some("www.youtube.com"), Some("h2"), false, true);
        let p1 = parse_tls_client_hello(&ch_grease).unwrap();
        let p2 = parse_tls_client_hello(&ch_clean).unwrap();
        assert_eq!(p1.sni.as_deref(), Some("www.youtube.com"));
        // GREASE cipher/extension must not alter JA4
        assert_eq!(p1.ja4, p2.ja4);
        assert!(p1.ja4.starts_with("t13d0204h2_"));
        // Expected cipher hash: sorted "1301,1302"
        let exp_cs = sha256_hex12("1301,1302");
        // Expected ext hash: sorted non-SNI/non-ALPN "000d,002b" + "_" + orig sig algs "0403,0804"
        let exp_ext = sha256_hex12("000d,002b_0403,0804");
        assert_eq!(p1.ja4, format!("t13d0204h2_{exp_cs}_{exp_ext}"));

        // HTTP/1.1 ALPN and no SNI -> 'i' and "h1"
        let ch_no_sni = build_test_client_hello(None, Some("http/1.1"), false, false);
        let p3 = parse_tls_client_hello(&ch_no_sni).unwrap();
        assert_eq!(p3.sni, None);
        assert!(p3.ja4.starts_with("t12i0202h1_"));
    }

    #[test]
    fn inspects_tcp_and_udp_l7_protocols_and_apps() {
        let ch = build_test_client_hello(Some("rr3---sn-test.googlevideo.com"), Some("h2"), true, true);
        let yt = inspect_tcp(
            Some(&ch),
            None,
            IpAddr::V4(Ipv4Addr::new(142, 250, 1, 1)),
            443,
        );
        assert_eq!(yt.l7_proto, Some("tls"));
        assert_eq!(yt.app_id, Some("youtube"));
        assert_eq!(yt.app_name, Some("YouTube"));
        assert_eq!(yt.app_evidence, Some("sni+ja4"));
        assert!(yt.ja4.is_some());

        let ssh = inspect_tcp(
            Some(b"SSH-2.0-OpenSSH_9.6\r\n"),
            None,
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            22,
        );
        assert_eq!(ssh.l7_proto, Some("ssh"));
        assert_eq!(ssh.app_id, Some("ssh"));

        let mut bt = vec![19u8];
        bt.extend_from_slice(b"BitTorrent protocol\0\0\0\0\0");
        let bt_fp = inspect_tcp(Some(&bt), None, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 6881);
        assert_eq!(bt_fp.l7_proto, Some("bittorrent"));
        assert_eq!(bt_fp.app_id, Some("bittorrent"));

        let mtp = inspect_tcp(None, None, IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)), 443);
        assert_eq!(mtp.l7_proto, Some("mtproto"));
        assert_eq!(mtp.app_id, Some("telegram"));
        assert_eq!(mtp.app_evidence, Some("ip_cidr"));

        let quic = [0xc0u8, 0x00, 0x00, 0x00, 0x01, 0x08, 0x01];
        let qfp = inspect_udp(
            &quic,
            Some("api.openai.com"),
            IpAddr::V4(Ipv4Addr::new(104, 18, 0, 1)),
            443,
        );
        assert_eq!(qfp.l7_proto, Some("quic"));
        assert_eq!(qfp.app_id, Some("openai"));
        assert_eq!(qfp.app_evidence, Some("quic+dns"));

        let mut stun = [0u8; 20];
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        let sfp = inspect_udp(&stun, None, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 3478);
        assert_eq!(sfp.l7_proto, Some("stun"));
        assert_eq!(sfp.app_id, Some("stun"));

        let mut wg = [0u8; 148];
        wg[0] = 1;
        let wfp = inspect_udp(&wg, None, IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)), 51820);
        assert_eq!(wfp.l7_proto, Some("wireguard"));
        assert_eq!(wfp.app_id, Some("wireguard"));
    }

    #[test]
    fn classifies_all_key_apps() {
        assert_eq!(classify_domain("chatgpt.com").map(|a| a.id), Some("openai"));
        assert_eq!(classify_domain("sub.bilibili.com").map(|a| a.id), Some("bilibili"));
        assert_eq!(classify_domain("szshort.weixin.qq.com").map(|a| a.id), Some("wechat"));
        assert_eq!(classify_domain("v3-dy.douyinvod.com").map(|a| a.id), Some("douyin"));
        assert_eq!(classify_domain("store.steampowered.com").map(|a| a.id), Some("steam"));
    }
}

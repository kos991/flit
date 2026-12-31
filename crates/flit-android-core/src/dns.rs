//! Lightweight DNS QNAME parsing, CN domain/IP classification, TLS SNI / HTTP Host peeking,
//! and RFC 5389 STUN anti-leak detection for Android TUN traffic.

use std::net::{IpAddr, Ipv4Addr};

/// Extracts the first query domain name (lowercase, no trailing dot) from a raw DNS UDP packet.
pub fn parse_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 17 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut labels = Vec::new();
    let mut total_len = 0usize;
    loop {
        if off >= pkt.len() {
            return None;
        }
        let len = usize::from(pkt[off]);
        off += 1;
        if len == 0 {
            break;
        }
        if (len & 0xc0) != 0 || len > 63 || off + len > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[off..off + len]).ok()?;
        total_len += len + 1;
        if total_len > 255 {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        off += len;
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

/// Extracts all IPv4 A records from a raw DNS response packet.
pub fn parse_dns_a_answers(pkt: &[u8]) -> Vec<Ipv4Addr> {
    let mut out = Vec::new();
    if pkt.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    if ancount == 0 {
        return out;
    }
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = match skip_dns_name(pkt, off) {
            Some(next) => next,
            None => return out,
        };
        if off + 4 > pkt.len() {
            return out;
        }
        off += 4;
    }
    for _ in 0..ancount {
        off = match skip_dns_name(pkt, off) {
            Some(next) => next,
            None => return out,
        };
        if off + 10 > pkt.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let rclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
        let rdlen = usize::from(u16::from_be_bytes([pkt[off + 8], pkt[off + 9]]));
        off += 10;
        if off + rdlen > pkt.len() {
            return out;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(
                pkt[off],
                pkt[off + 1],
                pkt[off + 2],
                pkt[off + 3],
            ));
        }
        off += rdlen;
    }
    out
}

fn skip_dns_name(pkt: &[u8], mut off: usize) -> Option<usize> {
    let mut jumps = 0;
    while off < pkt.len() && jumps < 64 {
        let len = pkt[off];
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xc0) == 0xc0 {
            return (off + 2 <= pkt.len()).then_some(off + 2);
        }
        off += 1 + usize::from(len);
        jumps += 1;
    }
    None
}

/// Extracts TLS ClientHello SNI hostname from the initial TCP payload, if present.
pub fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let end = (5 + rec_len).min(buf.len());
    let mut pos = 43usize; // 5 (record) + 4 (handshake hdr) + 2 (ver) + 32 (random)
    if pos >= end {
        return None;
    }
    let sid_len = usize::from(buf[pos]);
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    pos += 2 + cs_len;
    if pos >= end {
        return None;
    }
    let comp_len = usize::from(buf[pos]);
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_total = usize::from(u16::from_be_bytes([buf[pos], buf[pos + 1]]));
    pos += 2;
    let ext_end = (pos + ext_total).min(end);
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let mut spos = pos + 2; // skip server_name_list_length
            let send = pos + ext_len;
            while spos + 3 <= send {
                let name_type = buf[spos];
                let name_len = usize::from(u16::from_be_bytes([buf[spos + 1], buf[spos + 2]]));
                spos += 3;
                if spos + name_len > send {
                    break;
                }
                if name_type == 0 {
                    let sni = std::str::from_utf8(&buf[spos..spos + name_len]).ok()?;
                    return Some(sni.to_ascii_lowercase());
                }
                spos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

/// Extracts HTTP `Host:` header from cleartext HTTP/1.x request bytes.
pub fn extract_http_host(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split("\r\n").skip(1).take(24) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("host")
        {
            let host = v.trim();
            let clean = host.split(':').next().unwrap_or(host).trim();
            if !clean.is_empty() {
                return Some(clean.to_ascii_lowercase());
            }
        }
    }
    None
}

/// Returns true if a UDP packet carries the RFC 5389 STUN magic cookie (`0x2112a442`).
pub fn is_stun_packet(buf: &[u8]) -> bool {
    buf.len() >= 20 && (buf[0] & 0xc0) == 0 && buf[4..8] == [0x21, 0x12, 0xa4, 0x42]
}

/// Private / loopback / CGNAT / link-local / multicast addresses that must bypass proxy.
pub fn is_private_or_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || o[0] >= 224
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT / NetBird / Tailscale
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // Link-local
        }
    }
}

const CN_DIRECT_SUFFIXES: &[&str] = &[
    "cn",
    "qq.com",
    "wechat.com",
    "weixin.qq.com",
    "qpic.cn",
    "qlogo.cn",
    "gtimg.com",
    "tencent.com",
    "tencentcloud.com",
    "myqcloud.com",
    "baidu.com",
    "bdstatic.com",
    "bdimg.com",
    "bcebos.com",
    "taobao.com",
    "tmall.com",
    "alicdn.com",
    "aliyun.com",
    "aliyuncs.com",
    "alipay.com",
    "alipayobjects.com",
    "mmstat.com",
    "amap.com",
    "autonavi.com",
    "jd.com",
    "360buyimg.com",
    "douyin.com",
    "douyinpic.com",
    "douyinvod.com",
    "snssdk.com",
    "toutiao.com",
    "bytedance.com",
    "byteimg.com",
    "bytetos.com",
    "pstatp.com",
    "ixigua.com",
    "bilibili.com",
    "bilivideo.com",
    "hdslb.com",
    "biliapi.net",
    "xiaohongshu.com",
    "xhscdn.com",
    "weibo.com",
    "sinaimg.cn",
    "zhihu.com",
    "zhimg.com",
    "163.com",
    "126.net",
    "netease.com",
    "meituan.com",
    "meituan.net",
    "dianping.com",
    "pinduoduo.com",
    "yangkeduo.com",
    "xiaomi.com",
    "mi.com",
    "miui.com",
    "huawei.com",
    "hicloud.com",
    "heytap.com",
    "oppo.com",
    "vivo.com",
    "iqiyi.com",
    "youku.com",
    "mgtv.com",
    "kuaishou.com",
    "yximgs.com",
    "ctrip.com",
    "12306.cn",
    "icbc.com.cn",
    "cmbchina.com",
    "ccb.com",
    "boc.cn",
    "abchina.com",
    "wps.cn",
    "dingtalk.com",
    "feishu.cn",
    "larkoffice.com",
    "csdn.net",
    "gitee.com",
    "cnki.net",
    "lan",
    "local",
    "home.arpa",
];

/// Returns true if `domain` is a known Chinese domestic / local domain that should go DIRECT in Rule mode.
pub fn is_cn_or_local_domain(domain: &str) -> bool {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if d.is_empty() {
        return false;
    }
    // Never bypass Google/Cloudflare/foreign STUN domains even if resolved locally
    if d.contains("google") || d.contains("youtube") || d.contains("cloudflare") || d.contains("twitter") || d == "x.com" {
        return false;
    }
    for &suf in CN_DIRECT_SUFFIXES {
        if d == suf || (d.len() > suf.len() && d.ends_with(suf) && d.as_bytes()[d.len() - suf.len() - 1] == b'.') {
            return true;
        }
    }
    false
}

/// Fast built-in check for major China telecom / cloud IPv4 blocks when domain is unknown.
pub fn is_major_cn_ip(ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip else { return false };
    let o = v4.octets();
    // Major domestic DNS & carrier ranges (AliDNS, DNSPod, 114, ChinaNet/Unicom/CMCC core)
    matches!(
        (o[0], o[1]),
        (223, 5)
            | (223, 6)
            | (119, 28 | 29)
            | (114, 114)
            | (180, 76 | 97 | 101 | 149 | 153 | 163)
            | (182, 254)
            | (183, 2 | 3 | 60 | 192 | 232 | 240)
            | (111, 13 | 30 | 206)
            | (112, 80 | 90)
            | (117, 185)
            | (120, 52 | 53 | 232 | 241)
            | (121, 14 | 51)
            | (123, 125 | 151)
            | (124, 232 | 236)
            | (14, 17 | 18 | 215)
            | (36, 152 | 155)
            | (39, 156)
            | (42, 81 | 187 | 192)
            | (47, 92..=119)
            | (58, 247 | 250 | 251)
            | (59, 36 | 37 | 82)
            | (61, 135 | 151 | 170)
            | (101, 226 | 227)
            | (106, 11 | 38 | 39 | 55)
            | (110, 242)
            | (220, 181)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_qname_and_cn_rules() {
        // Minimal DNS query for www.baidu.com
        let mut pkt = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[3, b'w', b'w', b'w', 5, b'b', b'a', b'i', b'd', b'u', 3, b'c', b'o', b'm', 0]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        assert_eq!(parse_dns_qname(&pkt).as_deref(), Some("www.baidu.com"));
        assert!(is_cn_or_local_domain("www.baidu.com"));
        assert!(is_cn_or_local_domain("api.weixin.qq.com"));
        assert!(!is_cn_or_local_domain("www.google.com"));
        assert!(!is_cn_or_local_domain("x.com"));
    }

    #[test]
    fn detects_stun_and_private_ips() {
        let mut stun = [0u8; 20];
        stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
        assert!(is_stun_packet(&stun));
        assert!(is_private_or_lan_ip("100.64.0.5".parse().unwrap()));
        assert!(is_private_or_lan_ip("192.168.0.138".parse().unwrap()));
        assert!(!is_private_or_lan_ip("45.77.126.92".parse().unwrap()));
    }
}

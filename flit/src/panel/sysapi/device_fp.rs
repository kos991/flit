//! 4-layer LAN device fingerprinting engine:
//! - Layer 1: Concurrent unicast mDNS (UDP 5353), NetBIOS (UDP 137), default gateway & SSH/HTTP service banners
//! - Layer 2: OxiDNS query behavior classification (solves Random/Private Wi-Fi MAC devices)
//! - Layer 3: Official embedded IEEE OUI registry (`oui_ieee.tsv.gz`, 58k+ entries) & virtualizer LAA whitelist
//! - Layer 4: Multi-signal fusion & display name formatting

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{BufRead, BufReader},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::OnceLock,
    time::Duration,
};

use flate2::read::GzDecoder;
use serde_json::Value;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

use super::app_fp::is_lan_client_ip;

const EMBEDDED_OUI_GZ: &[u8] = include_bytes!("oui_ieee.tsv.gz");

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct OuiLookupResult {
    pub vendor: String,
    pub brand: String,
    pub device_type: String,
}

#[derive(Default)]
struct OuiDb {
    oui24: HashMap<String, String>,
    oui28: HashMap<String, String>,
    oui36: HashMap<String, String>,
}

static OUI_DB: OnceLock<OuiDb> = OnceLock::new();

fn oui_db() -> &'static OuiDb {
    OUI_DB.get_or_init(|| {
        let mut db = OuiDb {
            oui24: HashMap::with_capacity(42_000),
            oui28: HashMap::with_capacity(7_000),
            oui36: HashMap::with_capacity(12_500),
        };
        let gz = GzDecoder::new(EMBEDDED_OUI_GZ);
        let reader = BufReader::new(gz);
        for line in reader.lines().map_while(Result::ok) {
            let Some((key, val)) = line.split_once('\t') else {
                continue;
            };
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            match key.len() {
                8 => {
                    db.oui24.insert(key.to_string(), val.to_string());
                }
                7 => {
                    db.oui28.insert(key.to_string(), val.to_string());
                }
                9 => {
                    db.oui36.insert(key.to_string(), val.to_string());
                }
                _ => {}
            }
        }
        db
    })
}

/// Reports whether a MAC address has the IEEE 802 locally-administered bit set
/// (`(first_octet & 0x02) != 0 && (first_octet & 0x01) == 0`).
pub(super) fn is_random_mac(mac: &str) -> bool {
    let s = mac.trim();
    if s.len() < 2 {
        return false;
    }
    let Ok(first_byte) = u8::from_str_radix(&s[..2], 16) else {
        return false;
    };
    let is_multicast = (first_byte & 0x01) != 0;
    let is_local = (first_byte & 0x02) != 0;
    is_local && !is_multicast
}

fn parse_mac_normalized(mac: &str) -> Option<(String, String)> {
    let s = mac.trim().to_ascii_lowercase().replace('-', ":");
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() < 3 {
        return None;
    }
    let mut hex_buf = String::with_capacity(12);
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 || u8::from_str_radix(p, 16).is_err() {
            if i < 3 {
                return None;
            }
            break;
        }
        hex_buf.push_str(p);
    }
    Some((format!("{}:{}:{}", parts[0], parts[1], parts[2]), hex_buf))
}

fn virtualizer_oui(prefix24: &str) -> Option<OuiLookupResult> {
    match prefix24 {
        "52:54:00" => Some(OuiLookupResult {
            vendor: "QEMU / KVM".to_string(),
            brand: "proxmox".to_string(),
            device_type: "server".to_string(),
        }),
        "02:42:ac" => Some(OuiLookupResult {
            vendor: "Docker".to_string(),
            brand: "docker".to_string(),
            device_type: "server".to_string(),
        }),
        "bc:24:11" => Some(OuiLookupResult {
            vendor: "Proxmox VE".to_string(),
            brand: "proxmox".to_string(),
            device_type: "server".to_string(),
        }),
        _ => None,
    }
}

pub(super) fn lookup_oui_detail(mac: &str) -> OuiLookupResult {
    let Some((prefix24, compact_hex)) = parse_mac_normalized(mac) else {
        return OuiLookupResult::default();
    };
    if let Some(virt) = virtualizer_oui(&prefix24) {
        return virt;
    }
    if is_random_mac(mac) {
        return OuiLookupResult::default();
    }

    let db = oui_db();
    let raw_org = if compact_hex.len() >= 9 {
        db.oui36.get(&compact_hex[..9])
    } else {
        None
    }
    .or_else(|| {
        if compact_hex.len() >= 7 {
            db.oui28.get(&compact_hex[..7])
        } else {
            None
        }
    })
    .or_else(|| db.oui24.get(&prefix24));

    match raw_org {
        Some(org) => normalize_ieee_vendor(org),
        None => OuiLookupResult::default(),
    }
}

fn normalize_ieee_vendor(raw_org: &str) -> OuiLookupResult {
    let low = raw_org.to_ascii_lowercase();
    let (vendor, brand, dtype) = if low.contains("apple") {
        ("Apple", "apple", "device")
    } else if low.contains("vmware") {
        ("VMware", "vmware", "server")
    } else if low.contains("mikrotik") || low.contains("routerboard") {
        ("MikroTik", "mikrotik", "router")
    } else if low.contains("honor device") {
        ("荣耀 Honor", "honor", "phone")
    } else if low.contains("huawei") {
        ("华为", "huawei", "phone")
    } else if low.contains("xiaomi") {
        ("小米", "xiaomi", "phone")
    } else if low.contains("vivo mobile") || low.starts_with("vivo ") {
        ("vivo", "vivo", "phone")
    } else if low.contains("oneplus") {
        ("一加 OnePlus", "oppo", "phone")
    } else if low.contains("oppo ") || low.contains("guangdong oppo") {
        ("OPPO", "oppo", "phone")
    } else if low.contains("samsung") {
        ("三星", "samsung", "phone")
    } else if low.contains("google") {
        ("Google", "google", "device")
    } else if low.contains("new h3c") || low.contains("hangzhou h3c") || low.starts_with("h3c") {
        ("H3C / 交换网络", "switch", "router")
    } else if low.contains("synology") {
        ("Synology 群晖", "synology", "server")
    } else if low.contains("qnap") {
        ("QNAP 威联通", "qnap", "server")
    } else if low.contains("sony interactive") || low.contains("sony computer") {
        ("Sony PlayStation", "playstation", "game")
    } else if low.contains("nintendo") {
        ("Nintendo", "nintendo", "game")
    } else if low.contains("microsoft") {
        ("Microsoft", "windows", "laptop")
    } else if low.contains("asustek") || low.starts_with("asus ") {
        ("ASUS 华硕", "asus", "router")
    } else if low.contains("tp-link") {
        ("TP-Link", "tplink", "router")
    } else if low.contains("ubiquiti") {
        ("Ubiquiti", "ubiquiti", "router")
    } else if low.contains("raspberry pi") {
        ("Raspberry Pi", "raspberry", "server")
    } else if low.contains("espressif") {
        ("Espressif IoT", "iot", "iot")
    } else if low.contains("tuya") {
        ("涂鸦 IoT", "iot", "iot")
    } else if low.contains("lumi united") {
        ("Aqara 绿米", "iot", "iot")
    } else if low.contains("hikvision") {
        ("海康威视", "iot", "iot")
    } else if low.contains("nvidia") {
        ("NVIDIA", "nvidia", "tv")
    } else if low.contains("roku") {
        ("Roku", "tv", "tv")
    } else if low.contains("amazon") {
        ("Amazon", "tv", "tv")
    } else if low.contains("ieit systems") || low.contains("inspur") {
        ("浪潮 Inspur", "server", "server")
    } else if low.contains("sonos") {
        ("Sonos", "iot", "iot")
    } else if low.contains("intel") {
        ("Intel", "intel", "laptop")
    } else if low.contains("toshiba") || low.contains("dynabook") {
        ("Toshiba", "laptop", "laptop")
    } else if low.contains("dell") {
        ("Dell", "dell", "laptop")
    } else if low.contains("lenovo") {
        ("Lenovo 联想", "lenovo", "laptop")
    } else if low.contains("hewlett packard") || low.starts_with("hp inc") {
        ("HP", "laptop", "laptop")
    } else if low.contains("realtek") {
        ("Realtek", "laptop", "laptop")
    } else if low.contains("parallels") {
        ("Parallels", "server", "server")
    } else if low.contains("cadmus") || low.contains("pcs computer") {
        ("VirtualBox", "server", "server")
    } else if low.contains("xensource") {
        ("Xen / PVE", "proxmox", "server")
    } else {
        return OuiLookupResult {
            vendor: shorten_ieee_org(raw_org),
            brand: String::new(),
            device_type: "device".to_string(),
        };
    };

    OuiLookupResult {
        vendor: vendor.to_string(),
        brand: brand.to_string(),
        device_type: dtype.to_string(),
    }
}

fn shorten_ieee_org(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    let suffixes = [
        ", Inc.", " Inc.", ", Inc", " Inc", ", Ltd.", " Ltd.", ", Ltd", " Ltd", " Co., Ltd.",
        " Co.,Ltd.", " Co., Ltd", " Co.,Ltd", " Corporation", " Corporate", " Corp.", " Corp",
        " Technologies", " Technology", " Electronics", " International", " Communications",
        " Limited", " GmbH", " S.A.", " LLC",
    ];
    for suf in suffixes {
        let low_s = s.to_ascii_lowercase();
        let low_suf = suf.to_ascii_lowercase();
        if let Some(idx) = low_s.find(&low_suf) {
            if idx > 0 {
                s = s[..idx].trim().to_string();
            }
        }
    }
    s = s.trim_end_matches(&[',', '.', ' '][..]).to_string();
    if s.chars().count() > 28 {
        s = s.chars().take(28).collect::<String>().trim().to_string();
    }
    s
}

#[derive(Debug, Clone, Default)]
pub(super) struct MdnsHostInfo {
    pub hostname: String,
    pub model: String,
    pub services: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct HostServiceHint {
    pub brand: String,
    pub vendor: String,
    pub model: String,
    pub os: String,
    pub device_type: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default)]
pub(super) struct LanProbeSnapshot {
    pub default_gw: String,
    pub mdns_by_ip: HashMap<String, MdnsHostInfo>,
    pub netbios_by_ip: HashMap<String, String>,
    pub service_by_ip: HashMap<String, HostServiceHint>,
}

pub(super) fn detect_default_gateway_ip() -> String {
    let Ok(raw) = std::fs::read_to_string("/proc/net/route") else {
        return String::new();
    };
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 3 {
            continue;
        }
        if cols[1] == "00000000" {
            if let Ok(le) = u32::from_str_radix(cols[2], 16) {
                let ip = Ipv4Addr::from(le.swap_bytes());
                if is_lan_client_ip(&ip.to_string()) {
                    return ip.to_string();
                }
            }
        }
    }
    String::new()
}

pub(super) async fn probe_lan_snapshot(ips: &[String]) -> LanProbeSnapshot {
    let default_gw = detect_default_gateway_ip();
    let targets: Vec<String> = ips
        .iter()
        .filter(|ip| is_lan_client_ip(ip) && ip.parse::<Ipv4Addr>().is_ok())
        .take(24)
        .cloned()
        .collect();
    if targets.is_empty() {
        return LanProbeSnapshot {
            default_gw,
            ..Default::default()
        };
    }

    let mut mdns_tasks = JoinSet::new();
    let mut nbns_tasks = JoinSet::new();
    let mut svc_tasks = JoinSet::new();

    for ip in &targets {
        let ip_m = ip.clone();
        mdns_tasks.spawn(async move { (ip_m.clone(), probe_mdns_unicast(&ip_m).await) });

        let ip_n = ip.clone();
        nbns_tasks.spawn(async move { (ip_n.clone(), probe_netbios_unicast(&ip_n).await) });

        let ip_s = ip.clone();
        let is_gw = !default_gw.is_empty() && ip_s == default_gw;
        svc_tasks.spawn(async move { (ip_s.clone(), probe_host_service(&ip_s, is_gw).await) });
    }

    let mut mdns_by_ip = HashMap::new();
    let mut netbios_by_ip = HashMap::new();
    let mut service_by_ip = HashMap::new();

    let _ = timeout(Duration::from_millis(750), async {
        loop {
            tokio::select! {
                Some(res) = mdns_tasks.join_next(), if !mdns_tasks.is_empty() => {
                    if let Ok((ip, Some(info))) = res {
                        mdns_by_ip.insert(ip, info);
                    }
                }
                Some(res) = nbns_tasks.join_next(), if !nbns_tasks.is_empty() => {
                    if let Ok((ip, Some(name))) = res {
                        netbios_by_ip.insert(ip, name);
                    }
                }
                Some(res) = svc_tasks.join_next(), if !svc_tasks.is_empty() => {
                    if let Ok((ip, Some(hint))) = res {
                        service_by_ip.insert(ip, hint);
                    }
                }
                else => break,
            }
        }
    })
    .await;

    LanProbeSnapshot {
        default_gw,
        mdns_by_ip,
        netbios_by_ip,
        service_by_ip,
    }
}

fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // qdcount = 1
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    for part in name.trim_end_matches('.').split('.') {
        let bytes = part.as_bytes();
        if bytes.len() > 63 || bytes.is_empty() {
            continue;
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    buf
}

fn read_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut idx = start;
    let mut end_after_ptr = None;
    let mut jumps = 0;

    while idx < pkt.len() {
        let len = pkt[idx];
        if len == 0 {
            let next = idx + 1;
            return Some((labels.join("."), end_after_ptr.unwrap_or(next)));
        }
        if (len & 0xc0) == 0xc0 {
            if idx + 1 >= pkt.len() || jumps >= 16 {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[idx + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            if end_after_ptr.is_none() {
                end_after_ptr = Some(idx + 2);
            }
            idx = ptr;
            jumps += 1;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let l = len as usize;
        if idx + 1 + l > pkt.len() {
            return None;
        }
        let part = String::from_utf8_lossy(&pkt[idx + 1..idx + 1 + l]).to_string();
        labels.push(part);
        idx += 1 + l;
    }
    None
}

pub(super) fn parse_mdns_response(pkt: &[u8], info: &mut MdnsHostInfo) {
    if pkt.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let an = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]) as usize;
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]) as usize;

    let mut pos = 12;
    for _ in 0..qd {
        let Some((_, next)) = read_dns_name(pkt, pos) else {
            return;
        };
        if next + 4 > pkt.len() {
            return;
        }
        pos = next + 4;
    }

    for _ in 0..(an + ns + ar) {
        let Some((owner, after_name)) = read_dns_name(pkt, pos) else {
            return;
        };
        if after_name + 10 > pkt.len() {
            return;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            return;
        }
        let owner_low = owner.to_ascii_lowercase();

        match rtype {
            // PTR
            12 => {
                if let Some((target, _)) = read_dns_name(pkt, rdata_start) {
                    let t_low = target.to_ascii_lowercase();
                    if owner_low.ends_with(".in-addr.arpa") {
                        let cleaned = clean_hostname(&target);
                        if !cleaned.is_empty() && info.hostname.is_empty() {
                            info.hostname = cleaned;
                        }
                    } else if owner_low == "_services._dns-sd._udp.local" {
                        let svc = t_low.trim_end_matches(".local").to_string();
                        if !svc.is_empty() && !info.services.contains(&svc) {
                            info.services.push(svc);
                        }
                    } else if owner_low.starts_with('_') {
                        let svc = owner_low.trim_end_matches(".local").to_string();
                        if !svc.is_empty() && !info.services.contains(&svc) {
                            info.services.push(svc);
                        }
                    }
                }
            }
            // TXT
            16 => {
                let mut tpos = rdata_start;
                while tpos < rdata_end {
                    let slen = pkt[tpos] as usize;
                    tpos += 1;
                    if tpos + slen > rdata_end {
                        break;
                    }
                    let kv = String::from_utf8_lossy(&pkt[tpos..tpos + slen]);
                    if let Some(val) = kv
                        .strip_prefix("model=")
                        .or_else(|| kv.strip_prefix("md="))
                        .or_else(|| kv.strip_prefix("am="))
                    {
                        let trimmed = val.trim();
                        if !trimmed.is_empty() && info.model.is_empty() {
                            info.model = trimmed.to_string();
                        }
                    }
                    tpos += slen;
                }
            }
            // SRV
            33 => {
                if rdlen > 6 {
                    if let Some((target, _)) = read_dns_name(pkt, rdata_start + 6) {
                        let cleaned = clean_hostname(&target);
                        if !cleaned.is_empty() && info.hostname.is_empty() {
                            info.hostname = cleaned;
                        }
                    }
                }
            }
            _ => {}
        }

        pos = rdata_end;
    }
}

async fn probe_mdns_unicast(ip: &str) -> Option<MdnsHostInfo> {
    let addr: Ipv4Addr = ip.parse().ok()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddr::V4(SocketAddrV4::new(addr, 5353));

    let octs = addr.octets();
    let rev = format!("{}.{}.{}.{}.in-addr.arpa", octs[3], octs[2], octs[1], octs[0]);
    let queries = [
        rev.as_str(),
        "_services._dns-sd._udp.local",
        "_device-info._tcp.local",
        "_remotepairing._tcp.local",
    ];
    for (idx, q) in queries.iter().enumerate() {
        let pkt = build_dns_query(0x5300 + idx as u16, q, 12);
        let _ = sock.send_to(&pkt, target).await;
    }

    let mut info = MdnsHostInfo::default();
    let mut buf = [0u8; 4096];
    let _ = timeout(Duration::from_millis(380), async {
        for _ in 0..8 {
            let Ok(Ok((n, from))) =
                timeout(Duration::from_millis(160), sock.recv_from(&mut buf)).await
            else {
                break;
            };
            if from.ip() == std::net::IpAddr::V4(addr) {
                parse_mdns_response(&buf[..n], &mut info);
            }
        }
    })
    .await;

    if info.hostname.is_empty() && info.model.is_empty() && info.services.is_empty() {
        None
    } else {
        Some(info)
    }
}

pub(super) fn parse_netbios_nbstat(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 57 {
        return None;
    }
    // Transaction header (12) + encoded query name (34) + type/class (4) + TTL (4) + rdlen (2) + num_names (1) = 57
    // Scan cleanly by skipping question/answer name when present, or default offset 56 for standard response.
    let num_names_idx = if pkt.len() > 56 && pkt[12] == 0x20 {
        56
    } else {
        let (_, after_q) = read_dns_name(pkt, 12)?;
        if after_q + 10 >= pkt.len() {
            return None;
        }
        let rd_start = after_q + 10;
        rd_start
    };
    if num_names_idx >= pkt.len() {
        return None;
    }
    let count = pkt[num_names_idx] as usize;
    let mut pos = num_names_idx + 1;
    let mut fallback = String::new();
    for _ in 0..count {
        if pos + 18 > pkt.len() {
            break;
        }
        let suffix = pkt[pos + 15];
        let flags = u16::from_be_bytes([pkt[pos + 16], pkt[pos + 17]]);
        let is_group = (flags & 0x8000) != 0;
        let name = String::from_utf8_lossy(&pkt[pos..pos + 15])
            .trim()
            .to_string();
        if !is_group && !name.is_empty() {
            if suffix == 0x20 {
                return Some(name);
            }
            if suffix == 0x00 && fallback.is_empty() {
                fallback = name;
            }
        }
        pos += 18;
    }
    if fallback.is_empty() {
        None
    } else {
        Some(fallback)
    }
}

async fn probe_netbios_unicast(ip: &str) -> Option<String> {
    let addr: Ipv4Addr = ip.parse().ok()?;
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target = SocketAddr::V4(SocketAddrV4::new(addr, 137));
    const NBSTAT_REQ: [u8; 50] = [
        0xab, 0xcd, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x20, b'C', b'K',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A', b'A',
        0x00, 0x00, 0x21, 0x00, 0x01,
    ];
    sock.send_to(&NBSTAT_REQ, target).await.ok()?;
    let mut buf = [0u8; 1024];
    let (n, from) = timeout(Duration::from_millis(280), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    if from.ip() != std::net::IpAddr::V4(addr) {
        return None;
    }
    parse_netbios_nbstat(&buf[..n])
}

async fn probe_host_service(ip: &str, is_gw: bool) -> Option<HostServiceHint> {
    let addr: Ipv4Addr = ip.parse().ok()?;
    let (esxi_res, ssh_res, http_res, winbox_res) = tokio::join!(
        probe_esxi_authd(addr),
        probe_ssh_banner(addr),
        probe_http_banner(addr),
        probe_winbox(addr, is_gw),
    );
    esxi_res.or(ssh_res).or(http_res).or(winbox_res)
}

fn classify_esxi_banner(banner: &str) -> Option<HostServiceHint> {
    let low = banner.to_ascii_lowercase();
    if low.contains("vmware authentication daemon") {
        return Some(HostServiceHint {
            brand: "vmware".to_string(),
            vendor: "VMware".to_string(),
            model: "ESXi".to_string(),
            os: "VMware ESXi".to_string(),
            device_type: "server".to_string(),
            evidence: "端口 902: VMware ESXi".to_string(),
        });
    }
    None
}

async fn probe_esxi_authd(addr: Ipv4Addr) -> Option<HostServiceHint> {
    let mut stream = timeout(
        Duration::from_millis(220),
        TcpStream::connect((addr, 902)),
    )
    .await
    .ok()?
    .ok()?;
    let mut buf = [0u8; 256];
    let n = timeout(Duration::from_millis(220), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let banner = String::from_utf8_lossy(&buf[..n]);
    classify_esxi_banner(&banner)
}

async fn probe_ssh_banner(addr: Ipv4Addr) -> Option<HostServiceHint> {
    let mut stream = timeout(
        Duration::from_millis(260),
        TcpStream::connect((addr, 22)),
    )
    .await
    .ok()?
    .ok()?;
    let mut buf = [0u8; 256];
    let n = timeout(Duration::from_millis(220), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    let banner = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
    if banner.contains("rosssh") {
        return Some(HostServiceHint {
            brand: "mikrotik".to_string(),
            vendor: "MikroTik".to_string(),
            model: "RouterOS".to_string(),
            os: "RouterOS".to_string(),
            device_type: "router".to_string(),
            evidence: "SSH: ROSSSH".to_string(),
        });
    }
    if banner.contains("debian") {
        return Some(HostServiceHint {
            brand: "debian".to_string(),
            vendor: "Debian".to_string(),
            model: String::new(),
            os: "Debian Linux".to_string(),
            device_type: "server".to_string(),
            evidence: "SSH: Debian".to_string(),
        });
    }
    if banner.contains("ubuntu") {
        return Some(HostServiceHint {
            brand: "ubuntu".to_string(),
            vendor: "Ubuntu".to_string(),
            model: String::new(),
            os: "Ubuntu Linux".to_string(),
            device_type: "server".to_string(),
            evidence: "SSH: Ubuntu".to_string(),
        });
    }
    if banner.contains("freebsd") {
        return Some(HostServiceHint {
            brand: "freebsd".to_string(),
            vendor: "FreeBSD".to_string(),
            model: String::new(),
            os: "FreeBSD".to_string(),
            device_type: "server".to_string(),
            evidence: "SSH: FreeBSD".to_string(),
        });
    }
    if banner.contains("dropbear") {
        return Some(HostServiceHint {
            brand: "openwrt".to_string(),
            vendor: "OpenWrt / Linux".to_string(),
            model: String::new(),
            os: "OpenWrt".to_string(),
            device_type: "router".to_string(),
            evidence: "SSH: Dropbear".to_string(),
        });
    }
    None
}

async fn probe_http_banner(addr: Ipv4Addr) -> Option<HostServiceHint> {
    let mut stream = timeout(
        Duration::from_millis(260),
        TcpStream::connect((addr, 80)),
    )
    .await
    .ok()?
    .ok()?;
    let req = format!("GET / HTTP/1.0\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    timeout(Duration::from_millis(180), stream.write_all(req.as_bytes()))
        .await
        .ok()?
        .ok()?;
    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(300);
    while raw.len() < 4096 {
        let Some(rem) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
            break;
        };
        let Ok(Ok(n)) = timeout(rem, stream.read(&mut chunk)).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let take = n.min(4096 - raw.len());
        raw.extend_from_slice(&chunk[..take]);
    }
    if raw.is_empty() {
        return None;
    }
    let body = String::from_utf8_lossy(&raw).to_ascii_lowercase();
    classify_http_banner(&body)
}

fn classify_http_banner(body: &str) -> Option<HostServiceHint> {
    let low = body.to_ascii_lowercase();
    if low.contains("pfsense") {
        return Some(HostServiceHint {
            brand: "freebsd".to_string(),
            vendor: "Netgate pfSense".to_string(),
            model: "pfSense".to_string(),
            os: "pfSense (FreeBSD)".to_string(),
            device_type: "router".to_string(),
            evidence: "HTTP: pfSense".to_string(),
        });
    }
    if low.contains("opnsense") {
        return Some(HostServiceHint {
            brand: "freebsd".to_string(),
            vendor: "OPNsense".to_string(),
            model: "OPNsense".to_string(),
            os: "OPNsense (FreeBSD)".to_string(),
            device_type: "router".to_string(),
            evidence: "HTTP: OPNsense".to_string(),
        });
    }
    if low.contains("routeros") || low.contains("mikrotik") || low.contains("webfig") {
        return Some(HostServiceHint {
            brand: "mikrotik".to_string(),
            vendor: "MikroTik".to_string(),
            model: "RouterOS".to_string(),
            os: "RouterOS".to_string(),
            device_type: "router".to_string(),
            evidence: "HTTP: RouterOS".to_string(),
        });
    }
    if low.contains("ikuai") || low.contains("爱快") {
        return Some(HostServiceHint {
            brand: "ikuai".to_string(),
            vendor: "爱快 iKuai".to_string(),
            model: "iKuai".to_string(),
            os: "iKuaiOS".to_string(),
            device_type: "router".to_string(),
            evidence: "HTTP: iKuai".to_string(),
        });
    }
    if low.contains("openwrt") || low.contains("luci") || low.contains("immortalwrt") {
        return Some(HostServiceHint {
            brand: "openwrt".to_string(),
            vendor: "OpenWrt".to_string(),
            model: "OpenWrt".to_string(),
            os: "OpenWrt".to_string(),
            device_type: "router".to_string(),
            evidence: "HTTP: OpenWrt".to_string(),
        });
    }
    if low.contains("synology") || low.contains("diskstation") {
        return Some(HostServiceHint {
            brand: "synology".to_string(),
            vendor: "Synology 群晖".to_string(),
            model: "DiskStation".to_string(),
            os: "DSM NAS".to_string(),
            device_type: "server".to_string(),
            evidence: "HTTP: Synology".to_string(),
        });
    }
    if low.contains("proxmox") {
        return Some(HostServiceHint {
            brand: "proxmox".to_string(),
            vendor: "Proxmox VE".to_string(),
            model: "Proxmox VE".to_string(),
            os: "Proxmox VE".to_string(),
            device_type: "server".to_string(),
            evidence: "HTTP: PVE".to_string(),
        });
    }
    if low.contains("h3c") || low.contains("comware") {
        return Some(HostServiceHint {
            brand: "h3c".to_string(),
            vendor: "H3C 新华三".to_string(),
            model: "H3C".to_string(),
            os: "Comware".to_string(),
            device_type: "router".to_string(),
            evidence: "HTTP: H3C".to_string(),
        });
    }
    None
}

async fn probe_winbox(addr: Ipv4Addr, is_gw: bool) -> Option<HostServiceHint> {
    if !is_gw {
        return None;
    }
    timeout(Duration::from_millis(220), TcpStream::connect((addr, 8291)))
        .await
        .ok()?
        .ok()?;
    Some(HostServiceHint {
        brand: "mikrotik".to_string(),
        vendor: "MikroTik".to_string(),
        model: "RouterOS".to_string(),
        os: "RouterOS".to_string(),
        device_type: "router".to_string(),
        evidence: "端口 8291: Winbox".to_string(),
    })
}

/* ---------------- L2: OxiDNS Behavior Classifier ---------------- */

struct DnsSigRule {
    suffix: &'static str,
    vendor: &'static str,
    os: &'static str,
    model: &'static str,
    device_type: &'static str,
    weight: i32,
}

const DNS_SIGNATURE_RULES: &[DnsSigRule] = &[
    // Apple macOS specific
    DnsSigRule { suffix: "swscan.apple.com", vendor: "Apple", os: "macOS", model: "", device_type: "laptop", weight: 4 },
    DnsSigRule { suffix: "swcdn.apple.com", vendor: "Apple", os: "macOS", model: "", device_type: "laptop", weight: 4 },
    DnsSigRule { suffix: "osxapps.itunes.apple.com", vendor: "Apple", os: "macOS", model: "", device_type: "laptop", weight: 4 },
    // Apple TV specific
    DnsSigRule { suffix: "uts-api.itunes.apple.com", vendor: "Apple", os: "tvOS", model: "Apple TV", device_type: "tv", weight: 3 },
    // Apple iOS / iPadOS / ecosystem
    DnsSigRule { suffix: "gateway.icloud.com.cn", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "icloud.com.cn", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "gateway.icloud.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "setup.icloud.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "mask.icloud.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "gspe1-ssl.ls.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "gspe35-ssl.ls.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "fpinit.itunes.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "bag.itunes.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "mesu.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "captive.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "push.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "init.ess.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "guzzoni.apple.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "apple-dns.net", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "icloud.com", vendor: "Apple", os: "iOS / macOS", model: "", device_type: "phone", weight: 1 },
    // Linux
    DnsSigRule { suffix: "deb.debian.org", vendor: "Debian", os: "Debian Linux", model: "", device_type: "server", weight: 4 },
    DnsSigRule { suffix: "security.debian.org", vendor: "Debian", os: "Debian Linux", model: "", device_type: "server", weight: 4 },
    DnsSigRule { suffix: "archive.ubuntu.com", vendor: "Ubuntu", os: "Ubuntu Linux", model: "", device_type: "server", weight: 4 },
    DnsSigRule { suffix: "security.ubuntu.com", vendor: "Ubuntu", os: "Ubuntu Linux", model: "", device_type: "server", weight: 4 },
    // Windows
    DnsSigRule { suffix: "msftconnecttest.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 4 },
    DnsSigRule { suffix: "msftncsi.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 4 },
    DnsSigRule { suffix: "settings-win.data.microsoft.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 4 },
    DnsSigRule { suffix: "v10.events.data.microsoft.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 3 },
    DnsSigRule { suffix: "sls.update.microsoft.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 4 },
    DnsSigRule { suffix: "windowsupdate.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 3 },
    DnsSigRule { suffix: "wns.windows.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 3 },
    DnsSigRule { suffix: "edge.microsoft.com", vendor: "Microsoft", os: "Windows", model: "", device_type: "laptop", weight: 2 },
    // Xiaomi / HyperOS
    DnsSigRule { suffix: "miui.com", vendor: "小米", os: "HyperOS / MIUI", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "xmpush.xiaomi.com", vendor: "小米", os: "HyperOS / MIUI", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "iot.mi.com", vendor: "小米", os: "米家 IoT", model: "", device_type: "iot", weight: 3 },
    DnsSigRule { suffix: "xiaomi.net", vendor: "小米", os: "Android", model: "", device_type: "phone", weight: 2 },
    DnsSigRule { suffix: "xiaomi.com", vendor: "小米", os: "Android", model: "", device_type: "phone", weight: 2 },
    // Huawei / Honor
    DnsSigRule { suffix: "hicloud.com", vendor: "华为 / 荣耀", os: "HarmonyOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "dbankcloud.com", vendor: "华为 / 荣耀", os: "HarmonyOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "dbankcloud.cn", vendor: "华为 / 荣耀", os: "HarmonyOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "hihonorcloud.com", vendor: "荣耀", os: "MagicOS", model: "", device_type: "phone", weight: 4 },
    // OPPO / vivo / Samsung
    DnsSigRule { suffix: "heytapmobi.com", vendor: "OPPO / 一加", os: "ColorOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "heytapdl.com", vendor: "OPPO / 一加", os: "ColorOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "coloros.com", vendor: "OPPO / 一加", os: "ColorOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "oppomobile.com", vendor: "OPPO / 一加", os: "ColorOS", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "vivo.com.cn", vendor: "vivo", os: "OriginOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "vivoglobal.com", vendor: "vivo", os: "OriginOS", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "samsungcloud.com", vendor: "三星", os: "One UI / Android", model: "", device_type: "phone", weight: 4 },
    DnsSigRule { suffix: "samsungapps.com", vendor: "三星", os: "One UI / Android", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "samsungosp.com", vendor: "三星", os: "One UI / Android", model: "", device_type: "phone", weight: 3 },
    // Generic Android
    DnsSigRule { suffix: "connectivitycheck.gstatic.com", vendor: "Android", os: "Android", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "android.clients.google.com", vendor: "Android", os: "Android", model: "", device_type: "phone", weight: 3 },
    DnsSigRule { suffix: "mtalk.google.com", vendor: "Android", os: "Android", model: "", device_type: "phone", weight: 2 },
    // Consoles / NAS / TV / IoT
    DnsSigRule { suffix: "playstation.net", vendor: "Sony", os: "PlayStation", model: "PlayStation", device_type: "game", weight: 5 },
    DnsSigRule { suffix: "playstation.com", vendor: "Sony", os: "PlayStation", model: "PlayStation", device_type: "game", weight: 4 },
    DnsSigRule { suffix: "nintendo.net", vendor: "Nintendo", os: "Switch", model: "Nintendo Switch", device_type: "game", weight: 5 },
    DnsSigRule { suffix: "nintendowifi.net", vendor: "Nintendo", os: "Switch", model: "Nintendo Switch", device_type: "game", weight: 5 },
    DnsSigRule { suffix: "xboxlive.com", vendor: "Microsoft", os: "Xbox", model: "Xbox", device_type: "game", weight: 4 },
    DnsSigRule { suffix: "synology.com", vendor: "Synology 群晖", os: "DSM NAS", model: "", device_type: "server", weight: 5 },
    DnsSigRule { suffix: "quickconnect.to", vendor: "Synology 群晖", os: "DSM NAS", model: "", device_type: "server", weight: 5 },
    DnsSigRule { suffix: "myqnapcloud.com", vendor: "QNAP 威联通", os: "QTS NAS", model: "", device_type: "server", weight: 5 },
    DnsSigRule { suffix: "fnnas.com", vendor: "飞牛 fnOS", os: "fnOS NAS", model: "", device_type: "server", weight: 5 },
    DnsSigRule { suffix: "dangbei.com", vendor: "智能电视", os: "Android TV", model: "", device_type: "tv", weight: 3 },
    DnsSigRule { suffix: "roku.com", vendor: "Roku", os: "Roku OS", model: "", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "firetvcaptiveportal.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 5 },
    DnsSigRule { suffix: "dp-discovery-na-ext.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "unagi-na.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "dcape-na.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "device-metrics-us.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "device-metrics-us-2.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "msh.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "mas-sdk.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "arcus-uswest.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "juggler.amazon.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "api.amazonvideo.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "devices.a2z.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 4 },
    DnsSigRule { suffix: "video.a2z.com", vendor: "Amazon", os: "Fire OS", model: "Fire TV", device_type: "tv", weight: 3 },
    DnsSigRule { suffix: "tuyacn.com", vendor: "涂鸦 IoT", os: "智能家居", model: "", device_type: "iot", weight: 4 },
    DnsSigRule { suffix: "tuyaus.com", vendor: "涂鸦 IoT", os: "智能家居", model: "", device_type: "iot", weight: 4 },
    DnsSigRule { suffix: "aqara.com", vendor: "Aqara 绿米", os: "智能家居", model: "", device_type: "iot", weight: 4 },
];

#[derive(Debug, Clone, Default)]
pub(super) struct DnsBehaviorProfile {
    pub vendor: String,
    pub os: String,
    pub model: String,
    pub device_type: String,
    pub score: i32,
    pub matched: Vec<String>,
}

fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    domain == suffix || domain.ends_with(&format!(".{suffix}"))
}

fn classify_domains(domains: &BTreeSet<String>) -> DnsBehaviorProfile {
    struct Bucket {
        vendor: String,
        os: String,
        model: String,
        device_type: String,
        score: i32,
        matched: Vec<String>,
    }
    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();
    let mut seen_rule: BTreeSet<(&str, &str)> = BTreeSet::new();

    for dom in domains {
        if dom.starts_with("avs-alexa")
            && dom.ends_with(".amazon.com")
            && seen_rule.insert(("Amazon", "avs-alexa.amazon.com"))
        {
            let entry = buckets
                .entry("Amazon".to_string())
                .or_insert_with(|| Bucket {
                    vendor: "Amazon".to_string(),
                    os: "Fire OS".to_string(),
                    model: "Fire TV".to_string(),
                    device_type: "tv".to_string(),
                    score: 0,
                    matched: Vec::new(),
                });
            entry.score += 4;
            if entry.matched.len() < 4 {
                entry.matched.push(dom.clone());
            }
        }
        for rule in DNS_SIGNATURE_RULES {
            if !domain_matches_suffix(dom, rule.suffix) {
                continue;
            }
            if !seen_rule.insert((rule.vendor, rule.suffix)) {
                continue;
            }
            let entry = buckets
                .entry(rule.vendor.to_string())
                .or_insert_with(|| Bucket {
                    vendor: rule.vendor.to_string(),
                    os: rule.os.to_string(),
                    model: rule.model.to_string(),
                    device_type: rule.device_type.to_string(),
                    score: 0,
                    matched: Vec::new(),
                });
            entry.score += rule.weight;
            if entry.os == "iOS / macOS" && (rule.os == "macOS" || rule.os == "tvOS") {
                entry.os = rule.os.to_string();
                entry.device_type = rule.device_type.to_string();
            }
            if entry.model.is_empty() && !rule.model.is_empty() {
                entry.model = rule.model.to_string();
            }
            if entry.matched.len() < 4 {
                entry.matched.push(dom.clone());
            }
        }
    }

    let best = buckets
        .into_values()
        .max_by(|a, b| a.score.cmp(&b.score).then_with(|| a.vendor.cmp(&b.vendor)));
    match best {
        Some(b) => DnsBehaviorProfile {
            vendor: b.vendor,
            os: b.os,
            model: b.model,
            device_type: b.device_type,
            score: b.score,
            matched: b.matched,
        },
        None => DnsBehaviorProfile::default(),
    }
}

pub(super) fn analyze_dns_behavior(dns_records: &[Value]) -> HashMap<String, DnsBehaviorProfile> {
    let mut doms_by_ip: HashMap<String, BTreeSet<String>> = HashMap::new();
    for rec in dns_records {
        let client_ip = rec["client_ip"].as_str().unwrap_or("").trim();
        if !is_lan_client_ip(client_ip) {
            continue;
        }
        let bucket = doms_by_ip.entry(client_ip.to_string()).or_default();

        if let Some(arr) = rec["questions_json"].as_array() {
            for q in arr {
                if let Some(n) = q["name"].as_str().or_else(|| q["Name"].as_str()) {
                    let clean = n.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !clean.is_empty() {
                        bucket.insert(clean);
                    }
                }
            }
        } else if let Some(s) = rec["questions_json"].as_str() {
            if let Ok(arr) = serde_json::from_str::<Vec<Value>>(s) {
                for q in arr {
                    if let Some(n) = q["name"].as_str().or_else(|| q["Name"].as_str()) {
                        let clean = n.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !clean.is_empty() {
                            bucket.insert(clean);
                        }
                    }
                }
            }
        }

        if let Some(n) = rec["domain"].as_str().or_else(|| rec["qname"].as_str()) {
            let clean = n.trim().trim_end_matches('.').to_ascii_lowercase();
            if !clean.is_empty() {
                bucket.insert(clean);
            }
        }
    }

    doms_by_ip
        .into_iter()
        .filter_map(|(ip, doms)| {
            let prof = classify_domains(&doms);
            if prof.score > 0 {
                Some((ip, prof))
            } else {
                None
            }
        })
        .collect()
}

pub(super) fn analyze_conn_domains_by_mac(conns: &[Value]) -> HashMap<String, DnsBehaviorProfile> {
    let mut doms_by_mac: HashMap<String, BTreeSet<String>> = HashMap::new();
    for c in conns {
        let Some(mac) = c["mac"].as_str().and_then(super::super::routing::normalize_mac) else {
            continue;
        };
        let Some(dom) = c["domain"]
            .as_str()
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        doms_by_mac.entry(mac).or_default().insert(dom);
    }

    doms_by_mac
        .into_iter()
        .filter_map(|(mac, doms)| {
            let prof = classify_domains(&doms);
            if prof.score > 0 {
                Some((mac, prof))
            } else {
                None
            }
        })
        .collect()
}

/* ---------------- L4: Multi-Signal Device Fingerprint Fusion ---------------- */

pub(super) struct FingerprintInputs<'a> {
    pub ip: &'a str,
    pub mac: &'a str,
    pub alias: &'a str,
    pub is_gateway: bool,
    pub service_hint: Option<&'a HostServiceHint>,
    pub mdns: Option<&'a MdnsHostInfo>,
    pub netbios: Option<&'a str>,
    pub dns: Option<&'a DnsBehaviorProfile>,
}

#[derive(Debug, Clone)]
pub(super) struct DeviceFingerprint {
    pub brand: String,
    pub vendor: String,
    pub model: String,
    pub os: String,
    pub device_type: String,
    pub hostname: String,
    pub display_name: String,
    pub random_mac: bool,
    pub confidence: &'static str,
    pub evidence: String,
    pub sources: Vec<String>,
}

fn clean_hostname(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    for suf in [".", ".local", ".lan", ".home", ".arpa"] {
        if s.to_ascii_lowercase().ends_with(suf) {
            let new_len = s.len() - suf.len();
            s.truncate(new_len);
        }
    }
    let s = s
        .chars()
        .filter(|&c| c >= ' ' && c != '\x7f')
        .collect::<String>()
        .trim()
        .to_string();
    if s.is_empty() || s.eq_ignore_ascii_case("localhost") || s.parse::<std::net::IpAddr>().is_ok() {
        return String::new();
    }
    s
}

fn prettify_apple_model(raw: &str) -> String {
    let s = raw.trim();
    let low = s.to_ascii_lowercase();
    match low.as_str() {
        "iphone17,1" => "iPhone 16 Pro",
        "iphone17,2" => "iPhone 16 Pro Max",
        "iphone17,3" => "iPhone 16",
        "iphone17,4" => "iPhone 16 Plus",
        "iphone16,1" => "iPhone 15 Pro",
        "iphone16,2" => "iPhone 15 Pro Max",
        "iphone15,4" => "iPhone 15",
        "iphone15,5" => "iPhone 15 Plus",
        "iphone15,2" => "iPhone 14 Pro",
        "iphone15,3" => "iPhone 14 Pro Max",
        "iphone14,7" => "iPhone 14",
        "iphone14,8" => "iPhone 14 Plus",
        "iphone14,2" => "iPhone 13 Pro",
        "iphone14,3" => "iPhone 13 Pro Max",
        "iphone14,5" => "iPhone 13",
        "appletv14,1" => "Apple TV 4K (3rd)",
        "appletv11,1" => "Apple TV 4K (2nd)",
        "appletv6,2" => "Apple TV 4K",
        "appletv5,3" => "Apple TV HD",
        "mac16,1" => "MacBook Pro M4",
        "mac16,2" => "iMac M4",
        "mac16,10" => "Mac mini M4",
        "mac16,11" => "Mac mini M4 Pro",
        "mac15,3" => "MacBook Pro M3",
        "mac15,6" => "MacBook Pro M3 Pro",
        "mac15,12" => "MacBook Air M3",
        "mac15,13" => "MacBook Air 15 M3",
        "mac14,2" => "MacBook Air M2",
        "mac14,3" => "Mac mini M2",
        "ipad16,3" => "iPad Pro M4",
        "ipad16,5" => "iPad Pro 13 M4",
        "ipad14,3" => "iPad Pro M2",
        "ipad13,16" => "iPad Air M1",
        "audioaccessory6,1" => "HomePod (2nd)",
        "audioaccessory5,1" => "HomePod mini",
        _ if low.starts_with("appletv") => "Apple TV",
        _ if low.starts_with("iphone") => "iPhone",
        _ if low.starts_with("ipad") => "iPad",
        _ if low.starts_with("macbookpro") => "MacBook Pro",
        _ if low.starts_with("macbookair") => "MacBook Air",
        _ if low.starts_with("macbook") => "MacBook",
        _ if low.starts_with("macmini") => "Mac mini",
        _ if low.starts_with("macstudio") => "Mac Studio",
        _ if low.starts_with("imac") => "iMac",
        _ if low.starts_with("mac") => "Mac",
        _ if low.starts_with("audioaccessory") || low.starts_with("homepod") => "HomePod",
        _ => return s.to_string(),
    }
    .to_string()
}

fn is_generic_hostname(hostname: &str) -> bool {
    matches!(
        hostname.trim().to_ascii_lowercase().as_str(),
        "android" | "localhost" | "localhost.localdomain" | "unknown"
    )
}

fn infer_from_hostname_and_services(
    hostname: &str,
    model: &str,
    services: &[String],
) -> (String, String, String) {
    let s = format!("{} {}", hostname, model).to_ascii_lowercase();
    let svc_joined = services.join(" ").to_ascii_lowercase();
    let h_low = hostname.to_ascii_lowercase();

    if s.contains("apple tv") || s.contains("appletv") || svc_joined.contains("_airplay._tcp") {
        return ("Apple".into(), "tvOS".into(), "tv".into());
    }
    if s.contains("iphone") {
        return ("Apple".into(), "iOS".into(), "phone".into());
    }
    if s.contains("ipad") {
        return ("Apple".into(), "iPadOS".into(), "phone".into());
    }
    if s.contains("macbook")
        || s.contains("imac")
        || s.contains("mac mini")
        || s.contains("mac studio")
        || h_low.starts_with("mac-")
    {
        return ("Apple".into(), "macOS".into(), "laptop".into());
    }
    if s.contains("homepod") {
        return ("Apple".into(), "HomePod".into(), "iot".into());
    }
    if svc_joined.contains("_remotepairing._tcp") || svc_joined.contains("_companion-link._tcp") {
        return ("Apple".into(), "iOS / iPadOS".into(), "phone".into());
    }
    if h_low.starts_with("desktop-") || h_low.starts_with("laptop-") || h_low.starts_with("win-")
    {
        return ("Microsoft".into(), "Windows".into(), "laptop".into());
    }
    if s.contains("synology")
        || s.contains("diskstation")
        || s.contains("qnap")
        || s.contains("fnos")
        || s.contains("truenas")
        || s.contains("unraid")
        || s.contains("pve")
        || s.contains("esxi")
        || s.contains("nas")
    {
        return (String::new(), "NAS / 服务器".into(), "server".into());
    }
    if s.contains("openwrt")
        || s.contains("immortalwrt")
        || s.contains("ikuai")
        || s.contains("router")
        || h_low.starts_with("rt-")
    {
        return (String::new(), "路由器".into(), "router".into());
    }
    if s.contains("playstation") || s.contains("ps5") || s.contains("ps4") {
        return ("Sony".into(), "PlayStation".into(), "game".into());
    }
    if s.contains("switch") || s.contains("nintendo") {
        return ("Nintendo".into(), "Switch".into(), "game".into());
    }
    if s.contains("xbox") {
        return ("Microsoft".into(), "Xbox".into(), "game".into());
    }
    if s.contains("chromecast")
        || svc_joined.contains("_googlecast._tcp")
        || s.contains("fire tv")
        || s.contains("firetv")
        || s.contains("shield")
        || s.contains("roku")
    {
        return (String::new(), String::new(), "tv".into());
    }
    if s.contains("mi-") || s.contains("redmi") || s.contains("xiaomi") {
        return ("小米".into(), "Android".into(), "phone".into());
    }
    if s.contains("huawei") || s.contains("honor") || s.contains("mate") {
        return ("华为 / 荣耀".into(), "HarmonyOS".into(), "phone".into());
    }
    if s.contains("galaxy") || s.contains("samsung") {
        return ("三星".into(), "Android".into(), "phone".into());
    }
    if s.contains("pixel") || s.contains("android") {
        return (String::new(), "Android".into(), "phone".into());
    }
    if svc_joined.contains("_smb._tcp") {
        return (String::new(), String::new(), "server".into());
    }
    (String::new(), String::new(), String::new())
}

fn resolve_brand_key(vendor: &str, os_hint: &str, model: &str, hostname: &str, dtype: &str) -> String {
    let s = format!("{vendor} {os_hint} {model} {hostname}").to_ascii_lowercase();
    let h_low = hostname.to_ascii_lowercase();
    if s.contains("apple")
        || s.contains("iphone")
        || s.contains("ipad")
        || s.contains("macbook")
        || s.contains("macos")
        || s.contains("ios")
        || s.contains("tvos")
        || s.contains("homepod")
        || s.contains("imac")
    {
        "apple"
    } else if s.contains("vmware") {
        "vmware"
    } else if s.contains("proxmox") || s.contains("pve") || s.contains("qemu") || s.contains("kvm") {
        "proxmox"
    } else if s.contains("docker") {
        "docker"
    } else if s.contains("synology") || s.contains("群晖") || s.contains("diskstation") {
        "synology"
    } else if s.contains("qnap") || s.contains("威联通") {
        "qnap"
    } else if s.contains("fnos") || s.contains("飞牛") {
        "fnos"
    } else if s.contains("playstation") || s.contains("ps5") || s.contains("ps4") || s.contains("sony") {
        "playstation"
    } else if s.contains("nintendo") || s.contains("switch") {
        "nintendo"
    } else if s.contains("xbox") {
        "xbox"
    } else if s.contains("windows")
        || s.contains("microsoft")
        || h_low.starts_with("desktop-")
        || h_low.starts_with("laptop-")
    {
        "windows"
    } else if s.contains("小米")
        || s.contains("xiaomi")
        || s.contains("redmi")
        || s.contains("miui")
        || s.contains("hyperos")
        || s.contains("米家")
    {
        "xiaomi"
    } else if s.contains("mikrotik") || s.contains("routeros") {
        "mikrotik"
    } else if s.contains("openwrt") || s.contains("immortalwrt") {
        "openwrt"
    } else if s.contains("ikuai") || s.contains("爱快") {
        "ikuai"
    } else if s.contains("h3c") || s.contains("新华三") {
        "h3c"
    } else if s.contains("honor") || s.contains("荣耀") {
        "honor"
    } else if s.contains("华为") || s.contains("huawei") || s.contains("harmonyos") {
        "huawei"
    } else if s.contains("oppo")
        || s.contains("一加")
        || s.contains("oneplus")
        || s.contains("coloros")
    {
        "oppo"
    } else if s.contains("vivo") || s.contains("originos") {
        "vivo"
    } else if s.contains("三星") || s.contains("samsung") || s.contains("galaxy") {
        "samsung"
    } else if s.contains("google") || s.contains("pixel") || s.contains("chromecast") {
        "google"
    } else if s.contains("amazon") || s.contains("fire tv") || s.contains("fire os") {
        "tv"
    } else if s.contains("android") {
        "android"
    } else if s.contains("asus") || s.contains("华硕") {
        "asus"
    } else if s.contains("tp-link") || s.contains("tplink") {
        "tplink"
    } else if s.contains("ubiquiti") || s.contains("unifi") {
        "ubiquiti"
    } else if s.contains("nvidia") || s.contains("shield") {
        "nvidia"
    } else if s.contains("raspberry") {
        "raspberry"
    } else if s.contains("intel") {
        "intel"
    } else if s.contains("lenovo") || s.contains("联想") {
        "lenovo"
    } else if s.contains("debian") {
        "debian"
    } else if s.contains("ubuntu") {
        "ubuntu"
    } else if s.contains("freebsd") || s.contains("pfsense") || s.contains("opnsense") {
        "freebsd"
    } else if s.contains("comware") || s.contains("交换") {
        "switch"
    } else if s.contains("dell") {
        "dell"
    } else if s.contains("linux") {
        "linux"
    } else if dtype == "router" {
        "router"
    } else {
        ""
    }
    .to_string()
}

fn dns_conflicts_with_locked_oui(oui_vendor: &str, dns_vendor: &str) -> bool {
    !dns_vendor.is_empty()
        && dns_vendor != oui_vendor
        && matches!(
            oui_vendor,
            "Apple"
                | "Amazon"
                | "Nintendo"
                | "Sony PlayStation"
                | "Roku"
                | "Synology 群晖"
                | "QNAP 威联通"
                | "Sonos"
                | "海康威视"
                | "涂鸦 IoT"
                | "Aqara 绿米"
        )
}

pub(super) fn fuse_device_fingerprint(input: FingerprintInputs<'_>) -> DeviceFingerprint {
    let oui = if !input.mac.is_empty() {
        lookup_oui_detail(input.mac)
    } else {
        OuiLookupResult::default()
    };
    let random_mac = !input.mac.is_empty() && is_random_mac(input.mac) && oui.vendor.is_empty();

    let mut sources: Vec<String> = Vec::new();
    let mut evidence: Vec<String> = Vec::new();
    let add_source = |sources: &mut Vec<String>, s: &str| {
        if !sources.iter().any(|x| x == s) {
            sources.push(s.to_string());
        }
    };

    if !input.mac.is_empty() {
        add_source(&mut sources, "neigh");
    }

    let mut hostname = input
        .mdns
        .map(|m| clean_hostname(&m.hostname))
        .unwrap_or_default();
    if !hostname.is_empty() {
        add_source(&mut sources, "mdns");
        evidence.push(format!("mDNS: {hostname}"));
    }

    let mut model = input
        .mdns
        .filter(|m| !m.model.is_empty())
        .map(|m| {
            add_source(&mut sources, "mdns");
            evidence.push(format!("型号: {}", m.model));
            prettify_apple_model(&m.model)
        })
        .unwrap_or_default();

    if let Some(svc_list) = input.mdns.map(|m| &m.services).filter(|v| !v.is_empty()) {
        add_source(&mut sources, "mdns");
        evidence.push(format!("服务: {}", svc_list.iter().take(2).cloned().collect::<Vec<_>>().join(", ")));
    }

    if let Some(nb) = input.netbios.map(clean_hostname).filter(|s| !s.is_empty()) {
        add_source(&mut sources, "netbios");
        if hostname.is_empty() {
            hostname = nb.clone();
        }
        evidence.push(format!("NetBIOS: {nb}"));
    }

    if let Some(dns) = input
        .dns
        .filter(|d| d.score > 0 && !dns_conflicts_with_locked_oui(&oui.vendor, &d.vendor))
    {
        add_source(&mut sources, "dns");
        if !dns.matched.is_empty() {
            let joined = dns.matched.iter().take(2).cloned().collect::<Vec<_>>().join(", ");
            evidence.push(format!("DNS: {joined}"));
        }
    }

    if let Some(sh) = input.service_hint.filter(|s| !s.evidence.is_empty()) {
        add_source(&mut sources, "service");
        evidence.push(sh.evidence.clone());
    }

    if !oui.vendor.is_empty() {
        add_source(&mut sources, "oui");
        evidence.push(format!("OUI: {}", oui.vendor));
    } else if random_mac {
        evidence.push("随机私有 MAC".to_string());
    }

    if input.is_gateway {
        add_source(&mut sources, "route");
        evidence.push("默认网关".to_string());
    }

    let svc = input.service_hint;
    let dns = input
        .dns
        .filter(|d| !dns_conflicts_with_locked_oui(&oui.vendor, &d.vendor));

    let mut vendor = if input.is_gateway && svc.map(|s| !s.vendor.is_empty()).unwrap_or(false) {
        svc.unwrap().vendor.clone()
    } else if svc
        .map(|s| {
            !s.vendor.is_empty()
                && (oui.vendor.is_empty()
                    || oui.device_type == "server"
                    || s.brand == "apple"
                    || s.brand == "switch")
        })
        .unwrap_or(false)
    {
        svc.unwrap().vendor.clone()
    } else if dns
        .map(|d| {
            let dns_is_generic_android = d.vendor == "Android";
            !d.vendor.is_empty()
                && (oui.vendor.is_empty()
                    || (!dns_is_generic_android && (oui.device_type == "server" || d.score >= 3)))
        })
        .unwrap_or(false)
    {
        dns.unwrap().vendor.clone()
    } else if !oui.vendor.is_empty() {
        oui.vendor.clone()
    } else {
        dns.map(|d| d.vendor.clone()).unwrap_or_default()
    };

    let mut os = if let Some(s) = svc.filter(|s| !s.os.is_empty()) {
        if model.is_empty() && !s.model.is_empty() {
            model = s.model.clone();
        }
        if s.brand == "mikrotik" && oui.device_type == "server" && !model.contains("CHR") {
            model = "RouterOS CHR".to_string();
            "RouterOS CHR".to_string()
        } else {
            s.os.clone()
        }
    } else if let Some(d) = dns.filter(|d| {
        !d.os.is_empty()
            && !(d.vendor == "Android" && matches!(oui.device_type.as_str(), "server" | "router" | "tv"))
    }) {
        d.os.clone()
    } else if oui.vendor == "Amazon" {
        "Fire OS".to_string()
    } else {
        String::new()
    };

    if model.is_empty() {
        if let Some(d) = dns.filter(|d| !d.model.is_empty()) {
            model = d.model.clone();
        }
    }

    let mdns_svcs = input.mdns.map(|m| m.services.as_slice()).unwrap_or(&[]);
    let (host_vendor, host_os, host_type) = infer_from_hostname_and_services(&hostname, &model, mdns_svcs);
    if vendor.is_empty() && !host_vendor.is_empty() {
        vendor = host_vendor;
    }
    if (os.is_empty() || (os == "iOS / macOS" && !host_os.is_empty())) && !host_os.is_empty() {
        os = host_os;
    }
    if os.is_empty() && oui.vendor == "VMware" {
        os = "VMware 虚拟机".to_string();
    }

    let device_type = if input.is_gateway {
        "router".to_string()
    } else if let Some(s) = svc.filter(|s| !s.device_type.is_empty() && s.device_type != "device") {
        s.device_type.clone()
    } else if !host_type.is_empty()
        && host_type != "device"
        && !(is_generic_hostname(&hostname)
            && host_type == "phone"
            && matches!(oui.device_type.as_str(), "tv" | "server" | "router"))
    {
        host_type
    } else if let Some(d) = dns.filter(|d| {
        !d.device_type.is_empty()
            && d.device_type != "device"
            && !(d.vendor == "Android" && matches!(oui.device_type.as_str(), "server" | "router" | "tv"))
    }) {
        d.device_type.clone()
    } else if !oui.device_type.is_empty() && oui.device_type != "device" {
        oui.device_type.clone()
    } else if vendor == "Apple" && random_mac {
        "phone".to_string()
    } else {
        "device".to_string()
    };

    let brand = if svc.map(|s| !s.brand.is_empty()).unwrap_or(false) {
        svc.unwrap().brand.clone()
    } else if !oui.brand.is_empty() && (vendor == oui.vendor || vendor.is_empty()) {
        oui.brand.clone()
    } else {
        resolve_brand_key(&vendor, &os, &model, &hostname, &device_type)
    };

    let display_name = if !input.alias.trim().is_empty() {
        add_source(&mut sources, "alias");
        input.alias.trim().to_string()
    } else if input.is_gateway {
        if !model.is_empty() {
            model.clone()
        } else if !hostname.is_empty()
        && !(is_generic_hostname(&hostname) && (!model.is_empty() || !vendor.is_empty()))
    {
            format!("主路由 · {hostname}")
        } else if !vendor.is_empty() {
            format!("主路由 ({vendor})")
        } else {
            "主路由 / 上级网关".to_string()
        }
    } else if !hostname.is_empty()
        && !(is_generic_hostname(&hostname) && (!model.is_empty() || !vendor.is_empty()))
    {
        if !model.is_empty()
            && !hostname.to_ascii_lowercase().contains(&model.to_ascii_lowercase())
        {
            format!("{hostname} ({model})")
        } else {
            hostname.clone()
        }
    } else if !model.is_empty() {
        if !vendor.is_empty()
            && !model.to_ascii_lowercase().contains(&vendor.to_ascii_lowercase())
        {
            format!("{vendor} {model}")
        } else {
            model.clone()
        }
    } else if !vendor.is_empty() && !os.is_empty() {
        if os.to_ascii_lowercase().contains(&vendor.to_ascii_lowercase()) {
            os.clone()
        } else {
            format!("{vendor} · {os}")
        }
    } else if !os.is_empty() {
        os.clone()
    } else if !vendor.is_empty() {
        if device_type == "server"
            && matches!(
                vendor.as_str(),
                "VMware" | "VirtualBox" | "QEMU / KVM" | "Proxmox VE"
            )
        {
            format!("{vendor} 虚拟机 ({})", input.ip)
        } else {
            format!("{vendor} ({})", input.ip)
        }
    } else {
        input.ip.to_string()
    };

    let confidence = if !input.alias.trim().is_empty()
        || !hostname.is_empty()
        || !model.is_empty()
        || svc.map(|s| !s.brand.is_empty()).unwrap_or(false)
        || dns.map(|d| d.score >= 3).unwrap_or(false)
        || input.is_gateway
    {
        "high"
    } else if dns.map(|d| d.score >= 1).unwrap_or(false) || !oui.vendor.is_empty() {
        "medium"
    } else {
        "low"
    };

    DeviceFingerprint {
        brand,
        vendor,
        model,
        os,
        device_type,
        hostname,
        display_name,
        random_mac,
        confidence,
        evidence: evidence.join(" · "),
        sources,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn loads_embedded_ieee_oui_and_detects_virtualizer_and_random_macs() {
        assert!(!oui_db().oui24.is_empty());
        assert!(oui_db().oui24.len() > 30_000);

        let vmw = lookup_oui_detail("00:0c:29:96:3a:b3");
        assert_eq!(vmw.vendor, "VMware");
        assert_eq!(vmw.brand, "vmware");

        let apple = lookup_oui_detail("f4:5c:89:a1:20:09");
        assert_eq!(apple.vendor, "Apple");
        assert_eq!(apple.brand, "apple");

        let qemu = lookup_oui_detail("52:54:00:12:34:56");
        assert_eq!(qemu.vendor, "QEMU / KVM");
        assert!(!is_random_mac("00:0c:29:96:3a:b3"));
        assert!(is_random_mac("c2:36:98:06:98:10"));
        assert_eq!(lookup_oui_detail("c2:36:98:06:98:10").vendor, "");
    }

    #[test]
    fn parses_real_mdns_ptr_and_remotepairing_and_txt_model() {
        // Real reverse PTR response from 192.168.0.28 -> ff.local
        let ptr_pkt: &[u8] = b"\x12\x34\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\
            \x0228\x010\x03168\x03192\x07in-addr\x04arpa\x00\x00\x0c\x00\x01\
            \xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\x0a\x00\x0a\x02ff\x05local\x00";
        // Real _services._dns-sd PTR response -> _remotepairing._tcp.local
        let svc_pkt: &[u8] = b"\x12\x34\x84\x00\x00\x01\x00\x01\x00\x00\x00\x00\
            \x09_services\x07_dns-sd\x04_udp\x05local\x00\x00\x0c\x00\x01\
            \xc0\x0c\x00\x0c\x00\x01\x00\x00\x00\x0a\x00\x16\x0e_remotepairing\x04_tcp\xc0#";

        let mut info = MdnsHostInfo::default();
        parse_mdns_response(ptr_pkt, &mut info);
        parse_mdns_response(svc_pkt, &mut info);
        assert_eq!(info.hostname, "ff");
        assert!(info.services.iter().any(|s| s == "_remotepairing._tcp"));
    }

    #[test]
    fn fuses_random_mac_apple_device_with_mdns_and_dns_into_apple_phone() {
        let dns_records = vec![json!({
            "client_ip": "192.168.0.28",
            "questions_json": "[{\"name\":\"fpinit.itunes.apple.com.\"},{\"name\":\"mask.icloud.com.\"}]"
        })];
        let by_ip = analyze_dns_behavior(&dns_records);
        let mdns = MdnsHostInfo {
            hostname: "ff".into(),
            model: String::new(),
            services: vec!["_remotepairing._tcp".into()],
        };
        let fp = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.28",
            mac: "c2:36:98:06:98:10",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: Some(&mdns),
            netbios: None,
            dns: by_ip.get("192.168.0.28"),
        });

        assert_eq!(fp.brand, "apple");
        assert_eq!(fp.vendor, "Apple");
        assert_eq!(fp.display_name, "ff");
        assert_eq!(fp.device_type, "phone");
        assert!(fp.random_mac);
        assert_eq!(fp.confidence, "high");
        assert!(fp.sources.contains(&"mdns".to_string()));
        assert!(fp.sources.contains(&"dns".to_string()));
    }

    #[test]
    fn fuses_random_mac_windows_and_xiaomi_via_dns_behavior_alone() {
        let recs = vec![
            json!({"client_ip": "192.168.0.50", "questions_json": [{"name": "msftconnecttest.com."}]}),
            json!({"client_ip": "192.168.0.51", "questions_json": "[{\"name\":\"xmpush.xiaomi.com.\"}]" }),
        ];
        let by_ip = analyze_dns_behavior(&recs);
        let win = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.50",
            mac: "2a:11:22:33:44:55",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: None,
            netbios: None,
            dns: by_ip.get("192.168.0.50"),
        });
        assert_eq!(win.brand, "windows");
        assert_eq!(win.os, "Windows");
        assert_eq!(win.device_type, "laptop");

        let mi = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.51",
            mac: "da:11:22:33:44:55",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: None,
            netbios: None,
            dns: by_ip.get("192.168.0.51"),
        });
        assert_eq!(mi.brand, "xiaomi");
        assert_eq!(mi.os, "HyperOS / MIUI");
        assert_eq!(mi.device_type, "phone");
    }

    #[test]
    fn fuses_gateway_routeros_on_vmware_as_routeros_chr() {
        let hint = HostServiceHint {
            brand: "mikrotik".into(),
            vendor: "MikroTik".into(),
            model: "RouterOS".into(),
            os: "RouterOS".into(),
            device_type: "router".into(),
            evidence: "端口 8291: Winbox".into(),
        };
        let fp = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.254",
            mac: "00:0c:29:e3:8a:f7",
            alias: "",
            is_gateway: true,
            service_hint: Some(&hint),
            mdns: None,
            netbios: None,
            dns: None,
        });
        assert_eq!(fp.brand, "mikrotik");
        assert_eq!(fp.device_type, "router");
        assert_eq!(fp.model, "RouterOS CHR");
        assert_eq!(fp.display_name, "RouterOS CHR");
    }

    #[test]
    fn classifies_and_fuses_gateway_pfsense_on_vmware() {
        let hint = classify_http_banner(
            "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n<html><head><title>pfSense - Login</title></head></html>",
        )
        .expect("should detect pfSense");
        assert_eq!(hint.brand, "freebsd");
        assert_eq!(hint.model, "pfSense");

        let fp = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.254",
            mac: "00:0c:29:e3:8a:f7",
            alias: "",
            is_gateway: true,
            service_hint: Some(&hint),
            mdns: None,
            netbios: None,
            dns: None,
        });
        assert_eq!(fp.brand, "freebsd");
        assert_eq!(fp.model, "pfSense");
        assert_eq!(fp.os, "pfSense (FreeBSD)");
        assert_eq!(fp.display_name, "pfSense");
        assert_eq!(fp.device_type, "router");
        assert!(fp.evidence.contains("HTTP: pfSense"));
    }

    #[test]
    fn inspur_server_oui_is_not_overridden_by_generic_android_dns() {
        let dns_records = vec![json!({
            "client_ip": "192.168.0.222",
            "domain": "connectivitycheck.gstatic.com"
        })];
        let by_ip = analyze_dns_behavior(&dns_records);
        let fp = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.222",
            mac: "6c:92:bf:13:d5:b9",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: None,
            netbios: None,
            dns: by_ip.get("192.168.0.222"),
        });
        assert_eq!(fp.vendor, "浪潮 Inspur");
        assert_eq!(fp.device_type, "server");
        assert_ne!(fp.os, "Android");
    }

    #[test]
    fn amazon_fire_tv_classified_from_oui_and_conn_domains() {
        let conns = vec![
            json!({
                "src_ip": "192.168.0.222",
                "mac": "a0:d2:b1:bc:73:42",
                "domain": "avs-alexa-18-na.amazon.com"
            }),
            json!({
                "src_ip": "192.168.0.222",
                "mac": "a0:d2:b1:bc:73:42",
                "domain": "dp-discovery-na-ext.amazon.com"
            }),
        ];
        let by_mac = analyze_conn_domains_by_mac(&conns);
        let fp = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.222",
            mac: "a0:d2:b1:bc:73:42",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: None,
            netbios: None,
            dns: by_mac.get("a0:d2:b1:bc:73:42"),
        });
        assert_eq!(fp.vendor, "Amazon");
        assert_eq!(fp.model, "Fire TV");
        assert_eq!(fp.os, "Fire OS");
        assert_eq!(fp.device_type, "tv");
        assert_eq!(fp.display_name, "Amazon Fire TV");
    }

    #[test]
    fn classifies_esxi_authd_port_902_on_inspur_hardware() {
        let hint = classify_esxi_banner(
            "220 VMware Authentication Daemon Version 1.10: SSL Required, ServerDaemonProtocol:SOAP\r\n",
        )
        .expect("should detect VMware ESXi on port 902");
        assert_eq!(hint.brand, "vmware");
        assert_eq!(hint.vendor, "VMware");
        assert_eq!(hint.model, "ESXi");

        let fp = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.222",
            mac: "6c:92:bf:13:d5:b9",
            alias: "",
            is_gateway: false,
            service_hint: Some(&hint),
            mdns: None,
            netbios: None,
            dns: None,
        });
        assert_eq!(fp.brand, "vmware");
        assert_eq!(fp.vendor, "VMware");
        assert_eq!(fp.model, "ESXi");
        assert_eq!(fp.os, "VMware ESXi");
        assert_eq!(fp.device_type, "server");
        assert_eq!(fp.display_name, "VMware ESXi");
    }

    #[test]
    fn amazon_fire_tv_not_polluted_by_apple_tv_app_domain() {
        let apple_only_dns = analyze_dns_behavior(&[json!({
            "client_ip": "192.168.0.228",
            "domain": "tv.apple.com"
        })]);
        let fp_only = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.228",
            mac: "a0:d2:b1:bc:73:42",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: None,
            netbios: None,
            dns: apple_only_dns.get("192.168.0.228"),
        });
        assert_eq!(fp_only.vendor, "Amazon");
        assert_eq!(fp_only.os, "Fire OS");
        assert_eq!(fp_only.device_type, "tv");
        assert_ne!(fp_only.brand, "apple");
        assert!(!fp_only.evidence.contains("tv.apple.com"));

        let mixed_dns = analyze_dns_behavior(&[
            json!({ "client_ip": "192.168.0.228", "domain": "tv.apple.com" }),
            json!({ "client_ip": "192.168.0.228", "domain": "msh.amazon.com" }),
            json!({ "client_ip": "192.168.0.228", "domain": "firetvcaptiveportal.com" }),
        ]);
        let fp_mixed = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.228",
            mac: "a0:d2:b1:bc:73:42",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: None,
            netbios: None,
            dns: mixed_dns.get("192.168.0.228"),
        });
        assert_eq!(fp_mixed.display_name, "Amazon Fire TV");
        assert_eq!(fp_mixed.os, "Fire OS");
        assert_eq!(fp_mixed.device_type, "tv");
    }

    #[test]
    fn amazon_fire_tv_with_generic_android_mdns_keeps_tv_type_and_clean_name() {
        let mdns = MdnsHostInfo {
            hostname: "Android".into(),
            model: String::new(),
            services: vec![],
        };
        let dns_map = analyze_dns_behavior(&[
            json!({ "client_ip": "192.168.0.228", "domain": "msh.amazon.com" }),
            json!({ "client_ip": "192.168.0.228", "domain": "firetvcaptiveportal.com" }),
        ]);

        let fp_with_dns = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.228",
            mac: "a0:d2:b1:bc:73:42",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: Some(&mdns),
            netbios: None,
            dns: dns_map.get("192.168.0.228"),
        });
        assert_eq!(fp_with_dns.display_name, "Amazon Fire TV");
        assert_eq!(fp_with_dns.device_type, "tv");
        assert_eq!(fp_with_dns.os, "Fire OS");
        assert_eq!(fp_with_dns.brand, "tv");

        let fp_oui_only = fuse_device_fingerprint(FingerprintInputs {
            ip: "192.168.0.228",
            mac: "a0:d2:b1:bc:73:42",
            alias: "",
            is_gateway: false,
            service_hint: None,
            mdns: Some(&mdns),
            netbios: None,
            dns: None,
        });
        assert_eq!(fp_oui_only.display_name, "Amazon · Fire OS");
        assert_eq!(fp_oui_only.device_type, "tv");
        assert_eq!(fp_oui_only.os, "Fire OS");
        assert_eq!(fp_oui_only.brand, "tv");
    }
}

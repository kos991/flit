//! Zero-dependency V2Ray `geoip.dat` & `geosite.dat` protobuf parser for `core7`.
//!
//! Loads `geoip:cn` IPv4 CIDRs directly for kernel `BPF_MAP_TYPE_LPM_TRIE` insertion
//! (~20 ns in-kernel CN direct bypass) and `geosite:cn` domain suffixes for userspace
//! SNI & OxiDNS `:9526` projection classification.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::Path;

use anyhow::{Context, Result};

#[derive(Debug, Clone, Copy)]
pub struct Ipv4Cidr {
    pub ip: Ipv4Addr,
    pub prefix: u32,
}

#[derive(Debug, Default)]
pub struct CnDomainMatcher {
    exact: HashSet<String>,
    suffix: HashSet<String>,
}

impl CnDomainMatcher {
    pub fn add_direct_suffix(&mut self, s: &str) {
        let norm = s.trim().trim_start_matches('.').to_ascii_lowercase();
        if !norm.is_empty() {
            self.suffix.insert(norm);
        }
    }

    pub fn add_exact(&mut self, s: &str) {
        let norm = s.trim().trim_end_matches('.').to_ascii_lowercase();
        if !norm.is_empty() {
            self.exact.insert(norm);
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        if self.exact.contains(&d) || self.suffix.contains(&d) {
            return true;
        }
        let mut rest = d.as_str();
        while let Some(pos) = rest.find('.') {
            rest = &rest[pos + 1..];
            if self.suffix.contains(rest) {
                return true;
            }
        }
        false
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len()
    }
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return None;
    }
    let slice = &buf[*pos..*pos + len];
    *pos += len;
    Some(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            read_varint(buf, pos)?;
        }
        1 => {
            if *pos + 8 > buf.len() {
                return None;
            }
            *pos += 8;
        }
        2 => {
            read_bytes(buf, pos)?;
        }
        5 => {
            if *pos + 4 > buf.len() {
                return None;
            }
            *pos += 4;
        }
        _ => return None,
    }
    Some(())
}

/// Parse `geoip.dat` (V2Ray GeoIPList protobuf) and extract all IPv4 CIDRs for `target_code` (e.g. "cn").
pub fn load_geoip_v4_cidrs(path: &Path, target_code: &str) -> Result<Vec<Ipv4Cidr>> {
    let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let Some(tag) = read_varint(&data, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wt = tag & 7;
        if field == 1 && wt == 2 {
            let Some(entry) = read_bytes(&data, &mut pos) else {
                break;
            };
            parse_geoip_entry(entry, target_code, &mut out);
        } else if skip_field(&data, &mut pos, wt).is_none() {
            break;
        }
    }
    Ok(out)
}

fn parse_geoip_entry(buf: &[u8], target_code: &str, out: &mut Vec<Ipv4Cidr>) {
    let mut pos = 0usize;
    let mut code: Option<&str> = None;
    let mut raw_cidrs: Vec<&[u8]> = Vec::new();

    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => {
                if let Some(b) = read_bytes(buf, &mut pos) {
                    code = std::str::from_utf8(b).ok();
                }
            }
            (2, 2) => {
                if let Some(b) = read_bytes(buf, &mut pos) {
                    raw_cidrs.push(b);
                }
            }
            _ => {
                if skip_field(buf, &mut pos, wt).is_none() {
                    break;
                }
            }
        }
    }

    if !code.is_some_and(|c| c.eq_ignore_ascii_case(target_code)) {
        return;
    }

    for cb in raw_cidrs {
        let mut cp = 0usize;
        let mut ip_bytes: Option<&[u8]> = None;
        let mut prefix = 32u32;
        while cp < cb.len() {
            let Some(tag) = read_varint(cb, &mut cp) else {
                break;
            };
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 2) => ip_bytes = read_bytes(cb, &mut cp),
                (2, 0) => {
                    if let Some(v) = read_varint(cb, &mut cp) {
                        prefix = v as u32;
                    }
                }
                _ => {
                    if skip_field(cb, &mut cp, wt).is_none() {
                        break;
                    }
                }
            }
        }
        if let Some(ipb) = ip_bytes
            && ipb.len() == 4
            && prefix <= 32
        {
            out.push(Ipv4Cidr {
                ip: Ipv4Addr::new(ipb[0], ipb[1], ipb[2], ipb[3]),
                prefix,
            });
        }
    }
}

/// Environment variable with comma-separated domains that must always be
/// treated as direct, e.g. `node.example.com,example.org`. Matching applies to
/// the listed domain and all of its subdomains.
pub const DIRECT_SUFFIXES_ENV: &str = "FLIT_DIRECT_SUFFIXES";

fn configured_direct_suffixes() -> Vec<String> {
    std::env::var(DIRECT_SUFFIXES_ENV)
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Parse `geosite.dat` (V2Ray GeoSiteList protobuf) and extract domains for `target_code` (e.g. "cn").
pub fn load_geosite_domains(path: &Path, target_code: &str) -> Result<CnDomainMatcher> {
    load_geosite_domains_multi(path, &[target_code])
}

/// Parse `geosite.dat` and extract domains matching any of `target_codes` (e.g. `["cn", "apple-cn", "tencent"]`).
pub fn load_geosite_domains_multi(path: &Path, target_codes: &[&str]) -> Result<CnDomainMatcher> {
    let data = std::fs::read(path).with_context(|| format!("read {}", path.display()))?;
    let mut matcher = CnDomainMatcher::default();
    // Keep only the public Apple push suffix in-tree. Operator-specific proxy
    // node domains are supplied at runtime through FLIT_DIRECT_SUFFIXES so a
    // public checkout does not embed private infrastructure names.
    matcher.add_direct_suffix("push.apple.com");
    for suffix in configured_direct_suffixes() {
        matcher.add_direct_suffix(&suffix);
    }

    let mut pos = 0usize;
    while pos < data.len() {
        let Some(tag) = read_varint(&data, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wt = tag & 7;
        if field == 1 && wt == 2 {
            let Some(entry) = read_bytes(&data, &mut pos) else {
                break;
            };
            parse_geosite_entry(entry, target_codes, &mut matcher);
        } else if skip_field(&data, &mut pos, wt).is_none() {
            break;
        }
    }
    Ok(matcher)
}

fn parse_geosite_entry(buf: &[u8], target_codes: &[&str], matcher: &mut CnDomainMatcher) {
    let mut pos = 0usize;
    let mut code: Option<&str> = None;
    let mut raw_domains: Vec<&[u8]> = Vec::new();

    while pos < buf.len() {
        let Some(tag) = read_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => {
                if let Some(b) = read_bytes(buf, &mut pos) {
                    code = std::str::from_utf8(b).ok();
                }
            }
            (2, 2) => {
                if let Some(b) = read_bytes(buf, &mut pos) {
                    raw_domains.push(b);
                }
            }
            _ => {
                if skip_field(buf, &mut pos, wt).is_none() {
                    break;
                }
            }
        }
    }

    if !code.is_some_and(|c| target_codes.iter().any(|t| c.eq_ignore_ascii_case(t))) {
        return;
    }

    for db in raw_domains {
        let mut dp = 0usize;
        let mut dtype = 0u64; // 0=Plain, 1=Regex, 2=RootDomain(suffix), 3=Full
        let mut val: Option<&str> = None;
        while dp < db.len() {
            let Some(tag) = read_varint(db, &mut dp) else {
                break;
            };
            let field = tag >> 3;
            let wt = tag & 7;
            match (field, wt) {
                (1, 0) => {
                    if let Some(v) = read_varint(db, &mut dp) {
                        dtype = v;
                    }
                }
                (2, 2) => {
                    if let Some(b) = read_bytes(db, &mut dp) {
                        val = std::str::from_utf8(b).ok();
                    }
                }
                _ => {
                    if skip_field(db, &mut dp, wt).is_none() {
                        break;
                    }
                }
            }
        }
        if let Some(v) = val {
            match dtype {
                2 => matcher.add_direct_suffix(v),
                3 => matcher.add_exact(v),
                _ => {}
            }
        }
    }
}

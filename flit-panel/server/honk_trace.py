#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Minimal localhost/LAN NextTrace bridge for the honk web panel.

Exposes:
    GET /healthz
    GET /trace?target=<ipv4|host>&mode=<icmp|tcp|udp>&port=<n>&hops=<n>
    GET /target?node_id=<id>
    GET /devices
    GET /geo[?refresh=1]

Authentication:
    Every non-healthz request must carry a Bearer token accepted by honk's own API,
    so this process cannot be used as an open traceroute relay.
"""

import base64
import ipaddress
import json
import math
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

NEXTTRACE = "/var/lib/honk/tools/nexttrace"
HONK_API = "http://192.168.0.142:9527"
LISTEN = ("192.168.0.142", 9530)

MODES = {
    "icmp": ["-4"],
    "tcp": ["-4", "-T"],
    "udp": ["-4", "-U"],
}
ALLOWED_PORTS = {53, 80, 443, 8080, 8443, 20086}
MAX_HOPS_LIMIT = 30
ALLOWED_ORIGIN = "http://192.168.0.142:9527"
TRACE_SLOTS = threading.BoundedSemaphore(2)
GEO_LOCK = threading.Lock()
GEO_CACHE = {}  # ip -> {"ts": float, "data": dict}
DNS_CACHE = {}  # host -> {"ts": float, "ip": str}
GEO_TTL = 6 * 3600
DNS_TTL = 600
SUB_LOCK = threading.Lock()
SUB_CACHE = {}  # (url, ua) -> {"ts": float, "hosts": dict}
SUB_TTL = 600


class BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(8)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        request.settimeout(10)
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def valid_target(t):
    if not isinstance(t, str) or not t or len(t) > 253:
        return False
    try:
        return ipaddress.ip_address(t).version == 4
    except ValueError:
        if re.fullmatch(r"[\d.]+", t):
            return False
        return all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                   for label in t.split("."))


def verify_token(token):
    if not token or len(token) > 4096 or any(ord(c) < 33 or ord(c) > 126 for c in token):
        return False
    try:
        with urllib.request.urlopen(HONK_API + "/api/v1/version", timeout=8):
            return False
    except urllib.error.HTTPError as error:
        if error.code != 401:
            return False
    except (urllib.error.URLError, TimeoutError):
        return False
    req = urllib.request.Request(
        HONK_API + "/api/v1/version",
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status == 200
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError):
        return False


RAW_FIELDS = 12


def parse_raw(raw):
    hops = []
    map_url = None
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("MapTrace URL:"):
            map_url = line.split(":", 1)[1].strip()
            continue
        if "|" not in line:
            continue

        parts = line.split("|")
        if len(parts) < RAW_FIELDS:
            parts += [""] * (RAW_FIELDS - len(parts))

        try:
            hop = int(parts[0])
        except ValueError:
            continue

        ip = parts[1].strip()
        if not ip or ip == "*":
            hops.append({"hop": hop, "ip": None})
            continue

        def num(v):
            try:
                number = float(v)
                return round(number, 2) if math.isfinite(number) and number >= 0 else None
            except (TypeError, ValueError):
                return None

        def looks_like_addr(v):
            try:
                address = ipaddress.ip_address(v)
                return bool(address)
            except ValueError:
                return False

        masked = not looks_like_addr(ip)

        hops.append(
            {
                "hop": hop,
                "ip": None if masked else ip,
                "ip_masked": masked,
                "hostname": parts[2].strip() or None,
                "rtt_ms": num(parts[3]),
                "as": parts[4].strip() or None,
                "country": parts[5].strip() or None,
                "prov": parts[6].strip() or None,
                "city": parts[7].strip() or None,
                "owner": parts[9].strip() or None,
            }
        )
    return hops, map_url


def run_trace(target, mode="icmp", port=None, max_hops=15, queries=1):
    if not valid_target(target) or mode not in MODES or not 1 <= max_hops <= MAX_HOPS_LIMIT or queries != 1:
        raise ValueError("invalid_trace_options")
    args = [NEXTTRACE] + MODES[mode]
    if mode in ("tcp", "udp"):
        if port not in ALLOWED_PORTS:
            raise ValueError("port not allowed")
        args += ["-p", str(port)]
    args += ["-m", str(max_hops), "-q", str(queries), "--raw", "--show-ips", target]

    proc = subprocess.run(args, capture_output=True, timeout=75)
    raw = proc.stdout.decode("utf-8", "replace")
    if not raw.strip():
        raise RuntimeError(proc.stderr.decode("utf-8", "replace")[:400] or "empty output")

    hops, map_url = parse_raw(raw)
    if not hops:
        raise RuntimeError("no hops parsed")

    reached = any(h.get("ip") == target for h in hops)
    reason = "destination_reached" if reached else (
        "process_failed" if proc.returncode else
        "max_hops" if hops[-1]["hop"] >= max_hops else "unknown"
    )
    return {
        "target": target,
        "mode": mode,
        "port": port,
        "hops": hops,
        "stop": {"hop": hops[-1]["hop"], "reason": reason},
        "map": map_url,
    }


COUNTRY_FLAG_MAP = {
    "美国": "us", "united states": "us", "usa": "us", "us": "us",
    "香港": "hk", "中国香港": "hk", "hong kong": "hk", "hk": "hk",
    "台湾": "tw", "中国台湾": "tw", "taiwan": "tw", "tw": "tw",
    "新加坡": "sg", "singapore": "sg", "sg": "sg",
    "日本": "jp", "japan": "jp", "jp": "jp",
    "韩国": "kr", "south korea": "kr", "korea": "kr", "kr": "kr",
    "德国": "de", "germany": "de", "de": "de",
    "荷兰": "nl", "netherlands": "nl", "nl": "nl",
    "英国": "gb", "united kingdom": "gb", "uk": "gb", "gb": "gb",
    "法国": "fr", "france": "fr", "fr": "fr",
    "俄罗斯": "ru", "russia": "ru", "ru": "ru",
    "加拿大": "ca", "canada": "ca", "ca": "ca",
    "澳大利亚": "au", "australia": "au", "au": "au",
}

COUNTRY_COORDS = {
    "us": (37.7749, -122.4194, 10),
    "hk": (22.3193, 114.1694, 11),
    "tw": (25.0330, 121.5654, 11),
    "sg": (1.3521, 103.8198, 11),
    "jp": (35.6762, 139.6503, 10),
    "kr": (37.5665, 126.9780, 10),
    "de": (50.1109, 8.6821, 10),
    "nl": (52.3676, 4.9041, 10),
    "gb": (51.5072, -0.1276, 10),
    "fr": (48.8566, 2.3522, 10),
    "ru": (55.7558, 37.6173, 10),
    "ca": (43.6532, -79.3832, 10),
    "au": (-33.8688, 151.2093, 10),
}

CITY_COORDS = {
    "洛杉矶": (34.0522, -118.2437, 10), "los angeles": (34.0522, -118.2437, 10),
    "西雅图": (47.6062, -122.3321, 10), "seattle": (47.6062, -122.3321, 10),
    "圣何塞": (37.3382, -121.8863, 10), "san jose": (37.3382, -121.8863, 10),
    "旧金山": (37.7749, -122.4194, 10), "san francisco": (37.7749, -122.4194, 10),
    "弗里蒙特": (37.5485, -121.9886, 10), "fremont": (37.5485, -121.9886, 10),
    "纽约": (40.7128, -74.0060, 10), "new york": (40.7128, -74.0060, 10),
    "达拉斯": (32.7767, -96.7970, 10), "dallas": (32.7767, -96.7970, 10),
    "芝加哥": (41.8781, -87.6298, 10), "chicago": (41.8781, -87.6298, 10),
    "迈阿密": (25.7617, -80.1918, 10), "miami": (25.7617, -80.1918, 10),
    "阿什本": (39.0438, -77.4874, 10), "ashburn": (39.0438, -77.4874, 10),
    "凤凰城": (33.4484, -112.0740, 10), "phoenix": (33.4484, -112.0740, 10),
    "波特兰": (45.5152, -122.6784, 10), "portland": (45.5152, -122.6784, 10),
    "香港": (22.3193, 114.1694, 11), "hong kong": (22.3193, 114.1694, 11),
    "葵涌": (22.3560, 114.1300, 11),
    "台北": (25.0330, 121.5654, 11), "taipei": (25.0330, 121.5654, 11),
    "彰化": (23.9833, 120.4500, 11), "changhua": (23.9833, 120.4500, 11),
    "台中": (24.1477, 120.6736, 11), "taichung": (24.1477, 120.6736, 11),
    "高雄": (22.6273, 120.3014, 11), "kaohsiung": (22.6273, 120.3014, 11),
    "新加坡": (1.3521, 103.8198, 11), "singapore": (1.3521, 103.8198, 11),
    "东京": (35.6762, 139.6503, 10), "tokyo": (35.6762, 139.6503, 10),
    "大阪": (34.6937, 135.5023, 10), "osaka": (34.6937, 135.5023, 10),
    "首尔": (37.5665, 126.9780, 10), "seoul": (37.5665, 126.9780, 10),
    "法兰克福": (50.1109, 8.6821, 10), "frankfurt": (50.1109, 8.6821, 10),
    "阿姆斯特丹": (52.3676, 4.9041, 10), "amsterdam": (52.3676, 4.9041, 10),
    "伦敦": (51.5072, -0.1276, 10), "london": (51.5072, -0.1276, 10),
    "巴黎": (48.8566, 2.3522, 10), "paris": (48.8566, 2.3522, 10),
    "莫斯科": (55.7558, 37.6173, 10), "moscow": (55.7558, 37.6173, 10),
    "圣彼得堡": (59.9311, 30.3609, 10), "saint petersburg": (59.9311, 30.3609, 10),
    "多伦多": (43.6532, -79.3832, 10), "toronto": (43.6532, -79.3832, 10),
    "温哥华": (49.2827, -123.1207, 10), "vancouver": (49.2827, -123.1207, 10),
    "悉尼": (-33.8688, 151.2093, 10), "sydney": (-33.8688, 151.2093, 10),
    "墨尔本": (-37.8136, 144.9631, 10), "melbourne": (-37.8136, 144.9631, 10),
}

RESIDENTIAL_KEYWORDS = (
    "hinet", "chunghwa", "hkt", "pccw", "hkbn", "comcast", "xfinity",
    "verizon", "spectrum", "cox", "att", "ntt", "kddi", "softbank",
    "telekom", "orange", "vodafone", "residential", "broadband", "home",
)


def resolve_ipv4(host):
    if not host:
        return None
    try:
        ip = ipaddress.ip_address(host)
        return str(ip) if ip.version == 4 else None
    except ValueError:
        pass
    now = time.time()
    with GEO_LOCK:
        cached = DNS_CACHE.get(host)
        if cached and now - cached["ts"] < DNS_TTL:
            return cached["ip"]
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        ip = infos[0][4][0] if infos else None
    except OSError:
        ip = None
    if ip:
        with GEO_LOCK:
            DNS_CACHE[host] = {"ts": now, "ip": ip}
    return ip


def infer_flag(country, prov, city):
    for text in (city, prov, country):
        if not text:
            continue
        low = text.strip().lower()
        if low in COUNTRY_FLAG_MAP:
            return COUNTRY_FLAG_MAP[low]
        for k, code in COUNTRY_FLAG_MAP.items():
            if k in low and len(k) >= 2:
                return code
    return ""


def infer_coords(flag, prov, city):
    for text in (city, prov):
        if not text:
            continue
        low = text.strip().lower()
        if low in CITY_COORDS:
            return CITY_COORDS[low]
        for k, coords in CITY_COORDS.items():
            if k in low:
                return coords
    if flag and flag in COUNTRY_COORDS:
        return COUNTRY_COORDS[flag]
    return (None, None, 10)


def parse_nali_line(line):
    m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*\[([^\]]+)\]", line.strip())
    if not m:
        return None, None
    ip = m.group(1)
    tokens = [t.strip() for t in m.group(2).split(",") if t.strip()]
    asn = ""
    if tokens and re.fullmatch(r"AS\d+", tokens[0], re.I):
        asn = tokens.pop(0).upper()
    owner = ""
    if len(tokens) >= 2 and (
        "." in tokens[-1]
        or re.search(r"[A-Za-z]{2,}", tokens[-1])
        or "公司" in tokens[-1]
        or "电信" in tokens[-1]
        or "联通" in tokens[-1]
        or "移动" in tokens[-1]
    ):
        owner = tokens.pop()

    country = tokens[0] if len(tokens) >= 1 else ""
    prov = tokens[1] if len(tokens) >= 2 else ""
    city = tokens[2] if len(tokens) >= 3 else ""

    if country == "中国" and prov in ("香港", "台湾", "澳门"):
        country = "中国" + prov
        prov = city
        city = ""

    flag = infer_flag(country, prov, city)
    lat, lon, z = infer_coords(flag, prov, city)

    region_parts = []
    if country:
        region_parts.append(country)
    place = city or prov
    if place and place != country and place not in country:
        region_parts.append(place)
    region = " · ".join(region_parts) if region_parts else (owner or ip)

    owner_low = owner.lower()
    is_res = any(k in owner_low for k in RESIDENTIAL_KEYWORDS)
    kind = "住宅/宽带 IP" if is_res else "机房 IP"

    return ip, {
        "ip": ip,
        "as": asn or None,
        "country": country or None,
        "prov": prov or None,
        "city": city or None,
        "owner": owner or None,
        "region": region,
        "flag": flag,
        "kind": kind,
        "lat": lat,
        "lon": lon,
        "z": z,
        "source": "nexttrace",
    }


def _run_nali_batch(ips):
    if not ips:
        return {}
    payload = "\n".join(ips) + "\n"
    proc = subprocess.run(
        [NEXTTRACE, "--nali", "--no-color", "-g", "cn"],
        input=payload.encode("utf-8"),
        capture_output=True,
        timeout=25,
    )
    out = proc.stdout.decode("utf-8", "replace")
    parsed = {}
    for line in out.splitlines():
        ip, info = parse_nali_line(line)
        if ip and info:
            parsed[ip] = info
    return parsed


def batch_lookup_geo(ips, force_refresh=False):
    now = time.time()
    result = {}
    missing = []
    with GEO_LOCK:
        for ip in ips:
            if not ip:
                continue
            cached = GEO_CACHE.get(ip)
            if not force_refresh and cached and now - cached["ts"] < GEO_TTL:
                result[ip] = cached["data"]
            elif ip not in missing:
                missing.append(ip)

    if missing:
        parsed = {}
        try:
            parsed = _run_nali_batch(missing)
        except Exception:
            parsed = {}
        # Retry any dropped IPs individually (nexttrace --nali can occasionally drop a tail line)
        still_missing = [ip for ip in missing if ip not in parsed]
        for ip in still_missing[:8]:
            try:
                single = _run_nali_batch([ip])
                if ip in single:
                    parsed[ip] = single[ip]
            except Exception:
                pass
        with GEO_LOCK:
            for ip, info in parsed.items():
                GEO_CACHE[ip] = {"ts": now, "data": info}
                result[ip] = info
    return result


def fetch_honk_nodes(token):
    req = urllib.request.Request(HONK_API + "/api/v1/nodes", headers={
        "Authorization": "Bearer " + token, "Accept": "application/json",
    })
    with urllib.request.urlopen(req, timeout=8) as response:
        payload = json.load(response)
    return payload.get("nodes", [])


def _b64_decode_str(raw):
    s = re.sub(r"\s+", "", raw or "")
    if not s:
        return ""
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * ((4 - len(s) % 4) % 4)
    return base64.b64decode(s).decode("utf-8", "replace")


def _extract_name_and_host_from_link(link):
    raw = (link or "").strip().strip("'" + '"')
    if not raw or "://" not in raw:
        return None, None
    low = raw.lower()
    if low.startswith("vmess://"):
        body = raw[8:].split("#", 1)[0].strip()
        try:
            data = json.loads(_b64_decode_str(body))
            host = (data.get("add") or data.get("host") or "").strip()
            name = (data.get("ps") or "").strip()
            return (name or None), (host if valid_target(host) else None)
        except Exception:
            return None, None
    if low.startswith("ssr://"):
        body = raw[6:].split("#", 1)[0].strip()
        try:
            decoded = _b64_decode_str(body)
            main, _, query = decoded.partition("/?")
            host = main.split(":", 1)[0].strip()
            name = None
            if query:
                qs = parse_qs(query)
                if "remarks" in qs and qs["remarks"]:
                    name = _b64_decode_str(qs["remarks"][0]).strip()
            return (name or None), (host if valid_target(host) else None)
        except Exception:
            return None, None
    frag = ""
    if "#" in raw:
        frag = unquote(raw.split("#", 1)[1]).strip()
    if low.startswith("ss://") and "@" not in raw.split("#", 1)[0]:
        body = raw[5:].split("#", 1)[0].split("?", 1)[0].strip()
        try:
            decoded = _b64_decode_str(body)
            if "@" in decoded:
                hostport = decoded.rsplit("@", 1)[1]
                host = hostport.rsplit(":", 1)[0].strip("[]")
                return (frag or None), (host if valid_target(host) else None)
        except Exception:
            return None, None
    try:
        u = urlparse(raw)
        host = (u.hostname or "").strip()
        return (frag or None), (host if valid_target(host) else None)
    except Exception:
        return None, None


def _extract_named_blocks(content, block_name):
    blocks = []
    pat = re.compile(r"(?:^|\n)[ \t]*" + re.escape(block_name) + r"[ \t]*\{")
    pos = 0
    n = len(content)
    while True:
        m = pat.search(content, pos)
        if not m:
            break
        i = m.end()
        depth = 1
        quote = None
        in_comment = False
        while i < n and depth > 0:
            ch = content[i]
            if in_comment:
                if ch == "\n":
                    in_comment = False
            elif quote:
                if ch == "\\" and quote == '"' and i + 1 < n:
                    i += 1
                elif ch == quote:
                    quote = None
            else:
                if ch == "#":
                    in_comment = True
                elif ch in ("'", '"'):
                    quote = ch
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            i += 1
        blocks.append(content[m.end(): max(m.end(), i - 1)])
        pos = i
    return blocks


def _unescape_yaml_scalar(val):
    s = (val or "").strip()
    if not s:
        return ""
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        def _repl(match):
            seq = match.group(0)
            if seq.startswith("\\U") and len(seq) == 10:
                return chr(int(seq[2:], 16))
            if seq.startswith("\\u") and len(seq) == 6:
                return chr(int(seq[2:], 16))
            if seq.startswith("\\x") and len(seq) == 4:
                return chr(int(seq[2:], 16))
            mapping = {'\\"': '"', "\\\\": "\\", "\\n": "\n", "\\t": "\t", "\\r": "\r", "\\/": "/"}
            return mapping.get(seq, seq)
        try:
            return re.sub(r"\\U[0-9a-fA-F]{8}|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}|\\.", _repl, inner)
        except Exception:
            return inner
    # Strip trailing inline YAML comment for unquoted scalars
    s = re.sub(r"\s+#.*$", "", s).strip()
    return s


_FLOW_FIELD_RE = re.compile(
    r"""(?:^|[{,\s])(name|server)\s*:\s*("(?:\\.|[^"\\])*"|'(?:''|[^'])*'|[^,}\]]+)"""
)


def _parse_clash_yaml_proxies(text):
    hosts = {}
    lines = text.splitlines()
    in_proxies = False
    proxies_indent = -1
    cur_name = None
    cur_server = None
    item_indent = None

    def _flush():
        nonlocal cur_name, cur_server
        if cur_name and cur_server and valid_target(cur_server):
            hosts[cur_name] = cur_server
            hosts[cur_name.strip()] = cur_server
        cur_name = None
        cur_server = None

    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if not in_proxies:
            if re.match(r"^proxies\s*:\s*(#.*)?$", stripped):
                in_proxies = True
                proxies_indent = indent
            continue
        if indent <= proxies_indent and not stripped.startswith("-"):
            _flush()
            in_proxies = False
            continue
        if stripped.startswith("- "):
            _flush()
            item_indent = indent
            rest = stripped[2:].strip()
            if rest.startswith("{"):
                found = {}
                for fm in _FLOW_FIELD_RE.finditer(rest):
                    found[fm.group(1)] = _unescape_yaml_scalar(fm.group(2))
                n_val = found.get("name")
                s_val = found.get("server")
                if n_val and s_val and valid_target(s_val):
                    hosts[n_val] = s_val
                    hosts[n_val.strip()] = s_val
                continue
            m = re.match(r"^(name|server)\s*:\s*(.+)$", rest)
            if m:
                if m.group(1) == "name":
                    cur_name = _unescape_yaml_scalar(m.group(2))
                else:
                    cur_server = _unescape_yaml_scalar(m.group(2))
        elif item_indent is not None and indent > item_indent:
            m = re.match(r"^(name|server)\s*:\s*(.+)$", stripped)
            if m:
                if m.group(1) == "name":
                    cur_name = _unescape_yaml_scalar(m.group(2))
                else:
                    cur_server = _unescape_yaml_scalar(m.group(2))
    _flush()
    return hosts


def _parse_subscription_body(text):
    hosts = {}
    s = (text or "").strip()
    if not s:
        return hosts
    # 1. JSON (sing-box outbounds or clash json)
    if s[0] in ("{", "["):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                for item in obj.get("outbounds") or []:
                    if isinstance(item, dict):
                        tag = (item.get("tag") or "").strip()
                        srv = (item.get("server") or "").strip()
                        if tag and srv and valid_target(srv):
                            hosts[tag] = srv
                for item in obj.get("proxies") or []:
                    if isinstance(item, dict):
                        name = (item.get("name") or "").strip()
                        srv = (item.get("server") or "").strip()
                        if name and srv and valid_target(srv):
                            hosts[name] = srv
            if hosts:
                return hosts
        except Exception:
            pass
    # 2. Clash / Mihomo YAML
    if re.search(r"(?m)^[ \t]*proxies\s*:", s):
        hosts = _parse_clash_yaml_proxies(s)
        if hosts:
            return hosts
    # 3. Plain URI lines or Base64-encoded URI lines
    uri_text = s
    if "://" not in uri_text:
        try:
            decoded = _b64_decode_str(uri_text)
            if "://" in decoded:
                uri_text = decoded
        except Exception:
            pass
    for line in uri_text.splitlines():
        line = line.strip()
        if "://" not in line:
            continue
        name, host = _extract_name_and_host_from_link(line)
        if name and host:
            hosts[name] = host
            hosts[name.strip()] = host
    return hosts


def _fetch_subscription_hosts(url, ua="", force_refresh=False):
    key = (url, ua or "")
    now = time.time()
    cached_hosts = None
    with SUB_LOCK:
        cached = SUB_CACHE.get(key)
        if cached:
            cached_hosts = cached["hosts"]
            if not force_refresh and now - cached["ts"] < SUB_TTL:
                return cached_hosts
    try:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": ua or "mihomo/1.19.9",
                "Accept": "*/*",
            },
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            raw = resp.read(8 * 1024 * 1024)
        text = raw.decode("utf-8", "replace")
        parsed = _parse_subscription_body(text)
        with SUB_LOCK:
            SUB_CACHE[key] = {"ts": time.time(), "hosts": parsed}
        return parsed
    except Exception:
        return cached_hosts or {}


_NAMED_NODE_RE = re.compile(
    r"""^[ \t]*(?:'([^']+)'|"([^"]+)"|([A-Za-z0-9_.-]+))[ \t]*:[ \t]*['"]([a-zA-Z0-9+.-]+://[^'"]+)['"]""",
    re.M,
)
_BARE_NODE_RE = re.compile(
    r"""^[ \t]*['"]([a-zA-Z0-9+.-]+://[^'"]+)['"]""",
    re.M,
)
_SUB_BLOCK_ENTRY_RE = re.compile(
    r"""(?:^|\n)[ \t]*(?:'[^']+'|"[^"]+"|[A-Za-z0-9_.-]+)[ \t]*:[ \t]*\{([^{}]*)\}""",
)
_SUB_KV_URL_RE = re.compile(r"""(?:^|\n)[ \t]*url[ \t]*:[ \t]*['"](https?://[^'"]+)['"]""")
_SUB_KV_UA_RE = re.compile(r"""(?:^|\n)[ \t]*ua[ \t]*:[ \t]*['"]([^'"]+)['"]""")
_SUB_SIMPLE_URL_RE = re.compile(r"""(?:^|\n)[ \t]*(?:(?:'[^']+'|"[^"]+"|[A-Za-z0-9_.-]+)[ \t]*:[ \t]*)?['"](https?://[^'"]+)['"]""")


def fetch_config_node_hosts(token, force_refresh=False):
    hosts = {}
    sub_specs = []
    inline_hosts = {}
    try:
        req = urllib.request.Request(HONK_API + "/api/v1/config", headers={
            "Authorization": "Bearer " + token, "Accept": "application/json",
        })
        with urllib.request.urlopen(req, timeout=8) as response:
            cfg = json.load(response)
    except Exception:
        return hosts

    for src in cfg.get("sources") or []:
        content = src.get("content") or ""
        # Parse only node { ... } blocks
        for block in _extract_named_blocks(content, "node"):
            for m in _NAMED_NODE_RE.finditer(block):
                name = (m.group(1) or m.group(2) or m.group(3) or "").strip()
                link = m.group(4)
                _, host = _extract_name_and_host_from_link(link)
                if name and host:
                    inline_hosts[name] = host
            for m in _BARE_NODE_RE.finditer(block):
                link = m.group(1)
                name, host = _extract_name_and_host_from_link(link)
                if name and host and name not in inline_hosts:
                    inline_hosts[name] = host

        # Parse subscription { ... } blocks
        for block in _extract_named_blocks(content, "subscription"):
            seen_urls = set()
            for bm in _SUB_BLOCK_ENTRY_RE.finditer(block):
                inner = bm.group(1)
                um = _SUB_KV_URL_RE.search(inner)
                if not um:
                    continue
                url = um.group(1).strip()
                uam = _SUB_KV_UA_RE.search(inner)
                ua = uam.group(1).strip() if uam else ""
                if url not in seen_urls:
                    seen_urls.add(url)
                    sub_specs.append((url, ua))
            # Strip nested {...} entries so simple key: 'https://...' lines don't double-match
            flat = _SUB_BLOCK_ENTRY_RE.sub("", block)
            for sm in _SUB_SIMPLE_URL_RE.finditer(flat):
                url = sm.group(1).strip()
                if url not in seen_urls:
                    seen_urls.add(url)
                    sub_specs.append((url, ""))

    for url, ua in sub_specs:
        sub_hosts = _fetch_subscription_hosts(url, ua, force_refresh=force_refresh)
        hosts.update(sub_hosts)

    # Inline nodes take precedence over subscription nodes on name collision
    hosts.update(inline_hosts)
    return hosts


def node_host(node, config_hosts=None):
    for field in ("address", "server", "host"):
        value = node.get(field)
        if isinstance(value, str) and valid_target(value):
            return value
    if config_hosts:
        raw_name = node.get("name") or ""
        if raw_name in config_hosts:
            return config_hosts[raw_name]
        stripped = raw_name.strip()
        if stripped and stripped in config_hosts:
            return config_hosts[stripped]
    return None


def node_target(token, node_id):
    config_hosts = fetch_config_node_hosts(token)
    for node in fetch_honk_nodes(token):
        if node.get("id") != node_id:
            continue
        host = node_host(node, config_hosts)
        if host:
            return host
    return None


def nodes_geo(token, force_refresh=False):
    nodes = fetch_honk_nodes(token)
    config_hosts = fetch_config_node_hosts(token, force_refresh=force_refresh)
    node_entries = []
    ips = []
    for node in nodes:
        proto = (node.get("protocol") or "").lower()
        if proto in ("direct", "block"):
            continue
        nid = node.get("id")
        name = node.get("name") or ""
        host = node_host(node, config_hosts)
        if not nid or not host:
            continue
        ip = resolve_ipv4(host)
        node_entries.append((nid, name, host, ip))
        if ip:
            ips.append(ip)

    geo_by_ip = batch_lookup_geo(ips, force_refresh=force_refresh)
    out = {}
    for nid, name, host, ip in node_entries:
        if ip and ip in geo_by_ip:
            item = dict(geo_by_ip[ip])
            item["name"] = name
            item["host"] = host
            out[nid] = item
    return {"nodes": out}


class Handler(BaseHTTPRequestHandler):
    server_version = "honk-trace/1"

    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if self.headers.get("Origin") == ALLOWED_ORIGIN:
            self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Vary", "Origin")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt, *args):
        pass

    def do_OPTIONS(self):
        if self.headers.get("Origin") != ALLOWED_ORIGIN:
            return self._send(403, {"error": "origin_denied"})
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", ALLOWED_ORIGIN)
        self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Authorization")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)

        if parsed.path == "/healthz":
            return self._send(200, {"ok": True, "nexttrace": os.path.exists(NEXTTRACE)})

        if self.headers.get("Origin") not in (None, ALLOWED_ORIGIN):
            return self._send(403, {"error": "origin_denied"})
        if parsed.path not in ("/trace", "/target", "/devices", "/geo"):
            return self._send(404, {"error": "not_found"})

        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        if not verify_token(token):
            return self._send(401, {"error": "unauthorized"})

        q = parse_qs(parsed.query)
        if parsed.path == "/devices":
            try:
                proc = subprocess.run(["ip", "-json", "neigh", "show", "dev", "ens192"], capture_output=True, timeout=5)
                raw_neigh = json.loads(proc.stdout.decode("utf-8", "replace")) if proc.returncode == 0 else []
                devices = []
                for entry in raw_neigh:
                    ip = entry.get("dst")
                    mac = entry.get("lladdr")
                    if ip and mac and ":" in mac and "." in ip:
                        devices.append({"ip": ip, "mac": mac.lower()})
                return self._send(200, {"devices": devices})
            except Exception as e:
                return self._send(500, {"error": str(e)})

        if parsed.path == "/geo":
            try:
                refresh = (q.get("refresh") or ["0"])[0] in ("1", "true", "yes")
                return self._send(200, nodes_geo(token, force_refresh=refresh))
            except Exception:
                return self._send(502, {"error": "geo_lookup_failed"})

        if parsed.path == "/target":
            try:
                target = node_target(token, (q.get("node_id") or [""])[0])
                return self._send(200, {"target": target})
            except Exception:
                return self._send(502, {"error": "target_lookup_failed"})
        target = (q.get("target") or [""])[0].strip()
        mode = (q.get("mode") or ["icmp"])[0].strip()
        port_raw = (q.get("port") or [""])[0].strip()
        hops_raw = (q.get("hops") or ["15"])[0].strip()

        if not valid_target(target):
            return self._send(400, {"error": "invalid_target"})
        if mode not in MODES:
            return self._send(400, {"error": "invalid_mode"})

        port = None
        if mode in ("tcp", "udp"):
            if not port_raw.isdigit():
                return self._send(400, {"error": "port_required"})
            port = int(port_raw)

        try:
            max_hops = max(1, min(MAX_HOPS_LIMIT, int(hops_raw)))
        except ValueError:
            max_hops = 15

        if not TRACE_SLOTS.acquire(blocking=False):
            return self._send(429, {"error": "trace_busy"})
        try:
            return self._send(200, run_trace(target, mode, port, max_hops))
        except ValueError as e:
            return self._send(400, {"error": str(e)})
        except subprocess.TimeoutExpired:
            return self._send(504, {"error": "trace_timeout"})
        except Exception:
            return self._send(500, {"error": "trace_failed"})
        finally:
            TRACE_SLOTS.release()


if __name__ == "__main__":
    srv = BoundedHTTPServer(LISTEN, Handler)
    print("honk-trace listening on %s:%d" % LISTEN, flush=True)
    srv.serve_forever()
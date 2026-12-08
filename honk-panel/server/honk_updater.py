#!/usr/bin/env python3
"""Kernel upgrade helper for the honk panel.

Checks upstream GitHub releases (daeuniverse/honk) and performs verified,
atomic honk-core upgrades with automatic health-check rollback.
Every endpoint (except /healthz) requires a valid honk Bearer token verified
against honk's own native API (fail-closed).
"""

import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

HONK_API = os.environ.get("HONK_API", "http://192.168.0.142:9527").rstrip("/")
LISTEN_HOST = os.environ.get("HONK_UPDATER_HOST", "192.168.0.142")
LISTEN_PORT = int(os.environ.get("HONK_UPDATER_PORT", "9531"))
HONK_BIN = "/usr/local/bin/honk-core"
DATA_DIR = "/var/lib/honk"
UI_META_PATH = os.path.join(DATA_DIR, "ui-meta.json")
UI_INDEX_PATH = os.path.join(DATA_DIR, "ui", "index.html")
DEFAULT_CONSOLE_TITLE = "honk 控制台"
UI_META_LOCK = threading.Lock()
RELEASES_API = "https://api.github.com/repos/daeuniverse/honk/releases?per_page=10"
GEODATA_SOURCES = {
    "geoip": {
        "filename": "geoip.dat",
        "sha256_url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geoip.dat.sha256sum",
    },
    "geosite": {
        "filename": "geosite.dat",
        "sha256_url": "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/release/geosite.dat.sha256sum",
    },
}

UPGRADE_LOCK = threading.Lock()
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


class BoundedHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16


def allowed_origin(origin):
    if not origin:
        return None
    if origin == HONK_API:
        return origin
    if re.match(r"^https?://(localhost|127\.0\.0\.1|192\.168\.\d+\.\d+)(:\d+)?$", origin):
        return origin
    return None


def verify_token_and_version(token):
    if not token or len(token) > 4096 or any(ord(c) < 33 or ord(c) > 126 for c in token):
        return False, None
    # Fail closed if /api/v1/version ever stops requiring auth.
    try:
        with urllib.request.urlopen(HONK_API + "/api/v1/version", timeout=8):
            return False, None
    except urllib.error.HTTPError as err:
        if err.code != 401:
            return False, None
    except (urllib.error.URLError, TimeoutError):
        return False, None

    req = urllib.request.Request(
        HONK_API + "/api/v1/version",
        headers={"Authorization": "Bearer " + token, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status != 200:
                return False, None
            payload = json.load(resp)
            ver = (payload.get("engine") or {}).get("version")
            return True, ver
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, ValueError):
        return False, None


def local_binary_version():
    try:
        proc = subprocess.run([HONK_BIN, "--version"], capture_output=True, timeout=5)
        out = proc.stdout.decode("utf-8", "replace").strip()
        m = re.search(r"v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", out)
        if m:
            v = m.group(0)
            return v if v.startswith("v") else "v" + v
    except Exception:
        pass
    return None


def parse_semver(tag):
    if not isinstance(tag, str):
        return None
    m = SEMVER_RE.match(tag.strip())
    if not m:
        return None
    major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
    pre = m.group(4)
    if not pre:
        # Final release sorts higher than any prerelease of same X.Y.Z
        return (major, minor, patch, 1, ())
    parts = []
    for seg in pre.split("."):
        if seg.isdigit():
            parts.append((0, int(seg), ""))
        else:
            parts.append((1, 0, seg))
    return (major, minor, patch, 0, tuple(parts))


def detect_arch():
    mach = os.uname().machine.lower()
    if mach in ("x86_64", "amd64"):
        return "x86_64"
    if mach in ("aarch64", "arm64"):
        return "aarch64"
    return mach


def fetch_latest_release(current_ver):
    current = current_ver or local_binary_version() or "v0.0.0"
    if not current.startswith("v") and re.match(r"^\d+\.", current):
        current = "v" + current

    req = urllib.request.Request(
        RELEASES_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "honk-panel-updater/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=12) as resp:
        releases = json.load(resp)

    candidates = []
    for rel in releases if isinstance(releases, list) else []:
        if rel.get("draft"):
            continue
        tag = (rel.get("tag_name") or "").strip()
        sv = parse_semver(tag)
        if sv is not None:
            candidates.append((sv, rel))

    if not candidates:
        raise RuntimeError("no_valid_release_found")

    candidates.sort(key=lambda item: item[0], reverse=True)
    best_sv, best_rel = candidates[0]
    latest_tag = best_rel["tag_name"].strip()
    cur_sv = parse_semver(current)
    has_update = bool(cur_sv is None or best_sv > cur_sv) if latest_tag != current else False

    arch = detect_arch()
    expected_name = f"honk-core-{latest_tag}-{arch}-unknown-linux-gnu-full.tar.gz"
    asset_url = None
    sums_url = None
    for asset in best_rel.get("assets") or []:
        name = asset.get("name") or ""
        if name == expected_name:
            asset_url = asset.get("browser_download_url")
        elif name == "SHA256SUMS":
            sums_url = asset.get("browser_download_url")

    return {
        "current": current,
        "latest": latest_tag,
        "has_update": has_update,
        "published_at": best_rel.get("published_at"),
        "html_url": best_rel.get("html_url"),
        "asset_name": expected_name,
        "asset_url": asset_url,
        "sums_url": sums_url,
    }


def download_file(url, dest_path, timeout=120):
    req = urllib.request.Request(url, headers={"User-Agent": "honk-panel-updater/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(dest_path, "wb") as out:
        shutil.copyfileobj(resp, out)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def fetch_remote_sha256(url, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": "honk-panel-updater/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        text = resp.read(512).decode("utf-8", "replace").strip()
    token = (text.split()[0] if text else "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", token):
        raise RuntimeError(f"invalid_sha256:{token[:16]}")
    return token


def check_geodata_update():
    results = {}

    def _check_one(kind, spec):
        local_path = os.path.join(DATA_DIR, spec["filename"])
        local_sha = sha256_file(local_path) if os.path.exists(local_path) else None
        try:
            remote_sha = fetch_remote_sha256(spec["sha256_url"])
            results[kind] = {
                "checked": True,
                "has_update": bool(local_sha != remote_sha),
                "local_sha256": local_sha,
                "remote_sha256": remote_sha,
            }
        except Exception as exc:
            results[kind] = {
                "checked": False,
                "has_update": False,
                "local_sha256": local_sha,
                "remote_sha256": None,
                "error": str(exc),
            }

    threads = [
        threading.Thread(target=_check_one, args=(k, v), daemon=True)
        for k, v in GEODATA_SOURCES.items()
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)

    checked = any(item.get("checked") for item in results.values())
    has_update = any(bool(item.get("checked") and item.get("has_update")) for item in results.values())
    return {
        "checked": checked,
        "has_update": has_update,
        "assets": results,
    }


def normalize_console_title(raw):
    if not isinstance(raw, str):
        return DEFAULT_CONSOLE_TITLE
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", " ", raw).strip()[:48]
    return cleaned or DEFAULT_CONSOLE_TITLE


def read_ui_meta():
    try:
        with open(UI_META_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            return {"console_title": normalize_console_title(data.get("console_title", ""))}
    except Exception:
        pass
    return {"console_title": DEFAULT_CONSOLE_TITLE}


def write_ui_meta(console_title):
    normalized = normalize_console_title(console_title)
    payload = {"console_title": normalized, "updated_at": int(time.time())}
    with UI_META_LOCK:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp_meta = UI_META_PATH + ".tmp"
        with open(tmp_meta, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        os.replace(tmp_meta, UI_META_PATH)

        if os.path.isfile(UI_INDEX_PATH):
            try:
                with open(UI_INDEX_PATH, "r", encoding="utf-8") as f:
                    src_html = f.read()
                escaped = html.escape(normalized, quote=True)
                updated_html, count = re.subn(
                    r"<title>[^<]*</title>",
                    lambda _m: f"<title>{escaped}</title>",
                    src_html,
                    count=1,
                )
                if count > 0 and updated_html != src_html:
                    tmp_idx = UI_INDEX_PATH + ".tmp"
                    with open(tmp_idx, "w", encoding="utf-8") as f:
                        f.write(updated_html)
                    os.chmod(tmp_idx, 0o644)
                    os.replace(tmp_idx, UI_INDEX_PATH)
            except Exception:
                pass
    return {"console_title": normalized}


def wait_honk_healthy(timeout_sec=25.0):
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(HONK_API + "/api", timeout=2.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def perform_upgrade(current_ver):
    info = fetch_latest_release(current_ver)
    if not info["has_update"]:
        return {
            "status": "up_to_date",
            "current": info["current"],
            "latest": info["latest"],
            "published_at": info["published_at"],
            "message": f"当前内核 {info['current']} 已是上游最新版本",
        }

    if not info["asset_url"] or not info["sums_url"]:
        raise RuntimeError("release_asset_missing")

    tag = re.sub(r"[^0-9A-Za-z._-]", "", info["latest"])
    stage_dir = os.path.join(DATA_DIR, f"upgrade-{tag}")
    os.makedirs(stage_dir, exist_ok=True)

    sums_path = os.path.join(stage_dir, "SHA256SUMS")
    archive_path = os.path.join(stage_dir, info["asset_name"])

    download_file(info["sums_url"], sums_path, timeout=30)
    expected_sha = None
    with open(sums_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split()
            if len(parts) >= 2 and parts[-1].lstrip("*") == info["asset_name"]:
                expected_sha = parts[0].lower()
                break
    if not expected_sha:
        raise RuntimeError("checksum_entry_missing")

    if not (os.path.exists(archive_path) and sha256_file(archive_path) == expected_sha):
        download_file(info["asset_url"], archive_path, timeout=180)
        actual_sha = sha256_file(archive_path)
        if actual_sha != expected_sha:
            try:
                os.remove(archive_path)
            except OSError:
                pass
            raise RuntimeError("checksum_mismatch")

    with tempfile.TemporaryDirectory(dir=stage_dir) as extract_dir:
        with tarfile.open(archive_path, "r:gz") as tar:
            for member in tar.getmembers():
                resolved = os.path.realpath(os.path.join(extract_dir, member.name))
                if not resolved.startswith(os.path.realpath(extract_dir) + os.sep):
                    raise RuntimeError("unsafe_archive_path")
            tar.extractall(extract_dir)

        candidate_bin = None
        for root, _, files in os.walk(extract_dir):
            if "honk-core" in files:
                candidate_bin = os.path.join(root, "honk-core")
                break
        if not candidate_bin:
            raise RuntimeError("binary_not_in_archive")

        os.chmod(candidate_bin, 0o755)
        check_proc = subprocess.run([candidate_bin, "--version"], capture_output=True, timeout=8)
        if check_proc.returncode != 0:
            raise RuntimeError("binary_sanity_check_failed")

        backup_path = os.path.join(DATA_DIR, f"honk-core.bak-{int(time.time())}")
        shutil.copy2(HONK_BIN, backup_path)

        tmp_target = HONK_BIN + ".new"
        shutil.copy2(candidate_bin, tmp_target)
        os.chmod(tmp_target, 0o755)
        os.replace(tmp_target, HONK_BIN)

    try:
        subprocess.run(["systemctl", "restart", "honk-core.service"], check=True, timeout=30)
        if not wait_honk_healthy(25.0):
            raise RuntimeError("health_check_timeout")
    except Exception:
        # Roll back atomically
        tmp_rb = HONK_BIN + ".rollback"
        shutil.copy2(backup_path, tmp_rb)
        os.chmod(tmp_rb, 0o755)
        os.replace(tmp_rb, HONK_BIN)
        subprocess.run(["systemctl", "restart", "honk-core.service"], timeout=30)
        raise RuntimeError("upgrade_rolled_back")

    return {
        "status": "upgraded",
        "previous": info["current"],
        "version": info["latest"],
        "message": f"内核已成功升级至 {info['latest']}",
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "honk-updater/1"

    def _cors_headers(self):
        origin = allowed_origin(self.headers.get("Origin"))
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Vary", "Origin")

    def _send(self, code, payload):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._cors_headers()
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, fmt, *args):
        pass

    def do_OPTIONS(self):
        if not allowed_origin(self.headers.get("Origin")):
            return self._send(403, {"error": "origin_denied"})
        self.send_response(204)
        self._cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _authenticate(self):
        raw_origin = self.headers.get("Origin")
        if raw_origin and not allowed_origin(raw_origin):
            self._send(403, {"error": "origin_denied"})
            return False, None
        auth = self.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else ""
        ok, ver = verify_token_and_version(token)
        if not ok:
            self._send(401, {"error": "unauthorized", "message": "登录已失效，请重新登录"})
            return False, None
        return True, ver

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/healthz":
            return self._send(200, {"ok": True})
        if parsed.path == "/ui-meta":
            raw_origin = self.headers.get("Origin")
            if raw_origin and not allowed_origin(raw_origin):
                return self._send(403, {"error": "origin_denied"})
            return self._send(200, read_ui_meta())
        if parsed.path != "/check":
            return self._send(404, {"error": "not_found"})

        ok, ver = self._authenticate()
        if not ok:
            return

        core_box = {}
        geo_box = {}

        def _run_core():
            try:
                core_box["info"] = fetch_latest_release(ver)
            except Exception as exc:
                core_box["err"] = exc

        def _run_geo():
            geo_box["info"] = check_geodata_update()

        t_core = threading.Thread(target=_run_core, daemon=True)
        t_geo = threading.Thread(target=_run_geo, daemon=True)
        t_core.start()
        t_geo.start()
        t_core.join(timeout=14)
        t_geo.join(timeout=10)

        geo_info = geo_box.get("info") or {"checked": False, "has_update": False, "assets": {}}
        if "info" in core_box:
            info = core_box["info"]
            return self._send(
                200,
                {
                    "core_checked": True,
                    "current": info["current"],
                    "latest": info["latest"],
                    "has_update": info["has_update"],
                    "published_at": info["published_at"],
                    "html_url": info["html_url"],
                    "asset_name": info["asset_name"],
                    "geodata": geo_info,
                },
            )

        core_err = core_box.get("err") or RuntimeError("core_check_timeout")
        if geo_info.get("checked"):
            cur = ver or local_binary_version() or "v0.0.0"
            if not cur.startswith("v") and re.match(r"^\d+\.", cur):
                cur = "v" + cur
            return self._send(
                200,
                {
                    "core_checked": False,
                    "core_error": str(core_err),
                    "current": cur,
                    "latest": None,
                    "has_update": False,
                    "geodata": geo_info,
                },
            )

        return self._send(502, {"error": "check_failed", "message": f"检查上游版本失败 ({core_err})"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/ui-meta":
            ok, _ver = self._authenticate()
            if not ok:
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = 0
            if length < 0 or length > 4096:
                return self._send(400, {"error": "payload_too_large"})
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except Exception:
                return self._send(400, {"error": "invalid_json"})
            raw_title = body.get("console_title", "") if isinstance(body, dict) else ""
            saved = write_ui_meta(raw_title)
            return self._send(200, {"ok": True, **saved})
        if parsed.path != "/upgrade":
            return self._send(404, {"error": "not_found"})

        ok, ver = self._authenticate()
        if not ok:
            return

        if not UPGRADE_LOCK.acquire(blocking=False):
            return self._send(409, {"error": "upgrade_busy", "message": "内核升级正在进行中，请勿重复操作"})
        try:
            res = perform_upgrade(ver)
            return self._send(200, res)
        except RuntimeError as e:
            code = str(e)
            msg_map = {
                "upgrade_rolled_back": "新内核启动自检超时，已自动回滚至原版本",
                "checksum_mismatch": "安装包 SHA256 校验未通过，已中止升级",
                "release_asset_missing": "上游发布中未找到当前架构安装包",
            }
            return self._send(500, {"error": code, "message": msg_map.get(code, f"升级失败: {code}")})
        except Exception:
            return self._send(500, {"error": "upgrade_failed", "message": "升级过程出现异常，原内核未受影响"})
        finally:
            UPGRADE_LOCK.release()


if __name__ == "__main__":
    srv = BoundedHTTPServer((LISTEN_HOST, LISTEN_PORT), Handler)
    print(f"honk-updater listening on {LISTEN_HOST}:{LISTEN_PORT}", flush=True)
    srv.serve_forever()

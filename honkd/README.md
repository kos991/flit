# honkd

`honkd` is a zero-external-dependency, single-binary lightweight control plane for `honk-core` + `honk-panel`.

It bundles the compiled `honk-panel` web UI via `//go:embed`, reverse-proxies `/api` and `/api/*` (including SSE streams) to `honk-core`, exposes authenticated host management endpoints under `/sys/*`, and provides CLI commands for installation, diagnostics, systemd service management, and configuration backup/restore.

## Build

From `honkd/`:

```powershell
# Run unit tests
go test -v ./...

# Sync ../honk-panel/dist, run tests, and cross-compile linux/amd64 + linux/arm64 binaries
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

Build artifacts are placed in `honkd/dist/`:
- `honkd-linux-amd64` + `honkd-linux-amd64.sha256sum`
- `honkd-linux-arm64` + `honkd-linux-arm64.sha256sum`

## Usage

### 1. Initialize Configuration (`install`)

Creates `/etc/honk` skeleton templates (`config.dae`, `api.dae`, `config.d/10-nodes.dae` .. `40-dns.dae`) and systemd unit files (`honk-core.service`, `honkd.service`) without overwriting existing files unless `--force-config` is passed:

```bash
# Preview changes safely without root or modifying disk
honkd install --dry-run

# Apply defaults (auto-detects primary non-loopback LAN interface)
sudo honkd install

# Customize interface and listen addresses
sudo honkd install --lan-if eth0 --listen :9528 --honk-listen 127.0.0.1:9527
```

### 2. Run Control Plane Server (`serve`)

```bash
honkd serve \
  --listen :9528 \
  --upstream http://127.0.0.1:9527 \
  --config-dir /etc/honk \
  --service-name honk-core
```

Optional `--ui-dir /path/to/dist` overrides the embedded web UI for local UI development.

Routes served:
- `/` → `302` redirect to `/ui/`
- `/ui` → `301` redirect to `/ui/`
- `/ui/` → Embedded `honk-panel` SPA (fallback to `index.html`)
- `/api`, `/api/*` → Reverse proxy to `--upstream` (`FlushInterval: -1` for zero-buffer SSE streaming)
- `/sys/health` → Public JSON health check (`status`, `version`, `uptime_sec`, `upstream`, `upstream_ok`)
- Authenticated `/sys/*` endpoints (validated against `<upstream>/api/v1/status` with `Authorization: Bearer <token>` or `?token=...`, 10s TTL cache):
  - `GET /sys/doctor` — host diagnostic report
  - `GET /sys/interfaces` — non-loopback network interfaces
  - `GET|POST /sys/service/status`, `POST /sys/service/{start|stop|restart|reload}` — systemd control
  - `POST /sys/subscription/fetch` — server-side `http`/`https` subscription fetcher (`url`, `ua`, `hwid`, `timeout_sec`)
  - `GET|POST /sys/backup` — download `tar.gz` backup of `--config-dir`
  - `GET /sys/kernel` — host kernel, BTF, x86-64 psABI level, and repository status
  - `GET /sys/tune` — current TCP sysctl values, host CPU/RAM, and active tuning profile
  - `POST /sys/tune/apply` — render/apply TCP sysctl tuning (`profile`, `bandwidth_mbps`, `rtt_ms`, `cc`, `qdisc`, `dry_run`)
  - `POST /sys/tune/rollback` — restore latest sysctl backup or remove `/etc/sysctl.d/99-honk-tcp.conf` and reload sysctl
  - `GET /sys/network` — inspect detected network backend (`ifupdown` supported), configured/runtime IPv4 address & gateway, and pending switch state
  - `POST /sys/network/apply` — preview (`dry_run`) or apply static IPv4 CIDR/gateway change on Debian `ifupdown` with 60s auto-rollback protection and one-time confirm nonce
  - `POST /sys/network/confirm` — confirm pending network change using Bearer auth or one-time `{"nonce":"..."}`
  - `POST /sys/network/rollback` — immediately roll back pending network change

### 3. Host Diagnostics (`doctor`)

```bash
honkd doctor
honkd doctor --json --config-dir /etc/honk
```

Checks OS/arch, kernel version, BTF (`/sys/kernel/btf/vmlinux`), `nft`, `systemctl`, non-loopback interfaces, `honk-core` binary, config files, geodata (`geoip.dat` / `geosite.dat`), and `honk-core.service` status.

### 4. Service Control (`service`)

```bash
honkd service status
sudo honkd service restart
sudo honkd service reload
```

### 5. Backup & Restore (`backup`, `restore`)

```bash
# Archive /etc/honk into a tar.gz file
honkd backup --config-dir /etc/honk -o honk-backup.tar.gz

# Safely restore (validates archive paths & takes a pre-restore snapshot first)
sudo honkd restore --config-dir /etc/honk honk-backup.tar.gz
```

### 6. Kernel Status & Upgrade (`kernel`)

```bash
# Inspect current kernel, BTF, x86-64 psABI level, and recommended package
honkd kernel status
honkd kernel status --json

# Preview XanMod or Debian backports upgrade without modifying host
honkd kernel upgrade --dry-run
honkd kernel upgrade --flavor xanmod --branch lts --level auto --dry-run
honkd kernel upgrade --flavor debian-backports --dry-run

# Apply kernel upgrade (pass --reboot to reboot immediately after install)
sudo honkd kernel upgrade --yes
```

### 7. TCP Sysctl Tuning (`tune`)

```bash
# Inspect current sysctl parameters and host CPU/RAM
honkd tune status
honkd tune status --json

# Preview rendered /etc/sysctl.d/99-honk-tcp.conf and diff without applying
honkd tune apply --profile auto --bw 500 --rtt 150 --cc bbr --qdisc fq --dry-run

# Apply tuning profile (backs up existing file and reloads sysctl)
sudo honkd tune apply --profile balanced --bw 1000 --rtt 120 --qdisc fq

# Roll back to the latest .bak-* backup or remove 99-honk-tcp.conf
sudo honkd tune rollback
```

### 8. Administrator Initialization & Reset (`admin`)

Manage first-time administrator setup and credential resets against `honk-core`.
For `status` and `setup`, upstream URL resolution follows: `--upstream` flag → `HONKD_UPSTREAM` env → `--upstream` in `/etc/systemd/system/honkd.service` → `http://127.0.0.1:9527`.

```bash
# Check whether honk-core still requires first-time admin initialization
honkd admin status
honkd admin status --upstream http://127.0.0.1:9527 --json

# Initialize the admin account with an auto-generated 16-character strong password
honkd admin setup --username admin --generate

# Or supply a password explicitly, from a file, or via stdin (8..128 chars)
honkd admin setup --username admin --password-file /run/secrets/honk-admin-pass
printf '%s\n' 'MyStrongPass123' | honkd admin setup --username admin --password-stdin

# Preview resetting admin credentials (stops honk-core if active, runs reset, restarts it)
honkd admin reset --dry-run

# Execute admin reset (requires --yes; pass --start to start honk-core even if it was stopped)
sudo honkd admin reset --yes
```

### 9. Version (`version`)

```bash
honkd version
honkd version --json
```

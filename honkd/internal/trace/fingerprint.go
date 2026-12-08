package trace

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultOxiDNSAPI   = "http://127.0.0.1:9099"
	DeviceCacheTTL     = 15 * time.Second
	deviceAliasFile    = "device-aliases.json"
	maxOxiDNSRecords   = 600
	mdnsMulticastAddr  = "224.0.0.251:5353"
	maxDeviceAliasLen  = 48
)

// DeviceAliasEntry represents a user-defined device note persisted on the gateway.
type DeviceAliasEntry struct {
	Alias      string `json:"alias"`
	DeviceType string `json:"device_type,omitempty"`
	UpdatedAt  string `json:"updated_at,omitempty"`
}

type deviceAliasFileData struct {
	Aliases map[string]DeviceAliasEntry `json:"aliases"`
}

type mdnsHostInfo struct {
	Hostname string
	Model    string
	Friendly string
	Services []string
}

type dnsBehaviorProfile struct {
	Vendor     string
	OS         string
	Model      string
	DeviceType string
	Score      int
	Matched    []string
}

type deviceCacheEntry struct {
	ts      time.Time
	devices []Device
}

// loadDeviceAliases reads <DataDir>/device-aliases.json (best effort).
func (h *Handler) loadDeviceAliases() map[string]DeviceAliasEntry {
	out := make(map[string]DeviceAliasEntry)
	p := h.deviceAliasPath()
	if p == "" {
		return out
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return out
	}
	var doc deviceAliasFileData
	if err := json.Unmarshal(raw, &doc); err != nil {
		return out
	}
	for k, v := range doc.Aliases {
		nk := normalizeAliasKey(k)
		if nk != "" && strings.TrimSpace(v.Alias) != "" {
			out[nk] = v
		}
	}
	return out
}

func (h *Handler) deviceAliasPath() string {
	dir := strings.TrimSpace(h.cfg.DataDir)
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, deviceAliasFile)
}

func normalizeAliasKey(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	s = strings.TrimPrefix(s, "mac:")
	s = strings.TrimPrefix(s, "ip:")
	return s
}

// SaveDeviceAlias creates, updates, or deletes a persistent device alias in
// <DataDir>/device-aliases.json and invalidates the device list cache.
func (h *Handler) SaveDeviceAlias(key, mac, ip, alias, deviceType string) (map[string]DeviceAliasEntry, error) {
	p := h.deviceAliasPath()
	if p == "" {
		return nil, errors.New("data_dir is not configured")
	}

	targetKey := normalizeAliasKey(key)
	if targetKey == "" {
		targetKey = normalizeAliasKey(mac)
	}
	if targetKey == "" {
		targetKey = normalizeAliasKey(ip)
	}
	if targetKey == "" {
		return nil, errors.New("missing device mac or ip key")
	}

	cleanAlias := strings.TrimSpace(alias)
	if len([]rune(cleanAlias)) > maxDeviceAliasLen {
		cleanAlias = string([]rune(cleanAlias)[:maxDeviceAliasLen])
	}
	cleanType := sanitizeDeviceType(deviceType)

	h.aliasMu.Lock()
	defer h.aliasMu.Unlock()

	aliases := h.loadDeviceAliases()
	if cleanAlias == "" {
		delete(aliases, targetKey)
		if nm := normalizeAliasKey(mac); nm != "" {
			delete(aliases, nm)
		}
		if ni := normalizeAliasKey(ip); ni != "" {
			delete(aliases, ni)
		}
	} else {
		aliases[targetKey] = DeviceAliasEntry{
			Alias:      cleanAlias,
			DeviceType: cleanType,
			UpdatedAt:  time.Now().UTC().Format(time.RFC3339),
		}
	}

	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	payload, err := json.MarshalIndent(deviceAliasFileData{Aliases: aliases}, "", "  ")
	if err != nil {
		return nil, err
	}
	payload = append(payload, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}

	h.deviceMu.Lock()
	h.deviceCache = nil
	h.deviceMu.Unlock()

	return aliases, nil
}

func sanitizeDeviceType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "phone", "laptop", "tv", "game", "server", "router", "iot", "device":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return ""
	}
}

func (h *Handler) handleDeviceAlias(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method_not_allowed"})
		return
	}
	var req struct {
		Key        string `json:"key"`
		MAC        string `json:"mac"`
		IP         string `json:"ip"`
		Alias      string `json:"alias"`
		DeviceType string `json:"device_type"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json"})
		return
	}
	aliases, err := h.SaveDeviceAlias(req.Key, req.MAC, req.IP, req.Alias, req.DeviceType)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "alias_save_failed", "detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"aliases": aliases,
	})
}

// enrichDevices applies the 4-layer fingerprint pipeline (Aliases + L1 mDNS/NetBIOS/PTR
// + L2 OxiDNS DNS behavior + L3 MAC OUI/Random-MAC/Gateway) to raw ARP neighbors.
func (h *Handler) enrichDevices(ctx context.Context, raw []Device) []Device {
	if len(raw) == 0 {
		return raw
	}

	h.aliasMu.Lock()
	aliases := h.loadDeviceAliases()
	h.aliasMu.Unlock()

	defaultGW := h.detectDefaultGatewayIP(ctx)

	var (
		dnsByIP     map[string]dnsBehaviorProfile
		mdnsByIP    map[string]mdnsHostInfo
		netbiosByIP map[string]string
		ptrByIP     map[string]string
		svcByIP     map[string]hostServiceHint
		gwHint      gatewayRouterHint
	)

	if !h.cfg.DisableLiveProbe {
		probeCtx, cancel := context.WithTimeout(ctx, 1100*time.Millisecond)
		defer cancel()

		var wg sync.WaitGroup
		wg.Add(6)

		go func() {
			defer wg.Done()
			dnsByIP = h.probeOxiDNSBehavior(probeCtx)
		}()

		go func() {
			defer wg.Done()
			mdnsByIP = probeMDNSServices(probeCtx)
		}()

		go func() {
			defer wg.Done()
			netbiosByIP = probeNetBIOSBatch(probeCtx, raw)
		}()

		go func() {
			defer wg.Done()
			ptrByIP = probeReversePTRBatch(probeCtx, raw, defaultGW)
		}()

		go func() {
			defer wg.Done()
			gwHint = probeGatewayRouter(probeCtx, defaultGW)
		}()

		go func() {
			defer wg.Done()
			svcByIP = probeHostServicesBatch(probeCtx, raw)
		}()

		wg.Wait()
	}

	enriched := make([]Device, len(raw))
	for i, d := range raw {
		mdnsInfo := mdnsByIP[d.IP]
		dnsProf := dnsByIP[d.IP]
		nbName := netbiosByIP[d.IP]
		ptrName := ptrByIP[d.IP]

		var aliasEntry DeviceAliasEntry
		if a, ok := aliases[normalizeAliasKey(d.MAC)]; ok {
			aliasEntry = a
		} else if a, ok := aliases[normalizeAliasKey(d.IP)]; ok {
			aliasEntry = a
		}

		var hint gatewayRouterHint
		if defaultGW != "" && d.IP == defaultGW {
			hint = gwHint
		}

		enriched[i] = fuseDeviceFingerprint(d, fingerprintInputs{
			Alias:       aliasEntry,
			DefaultGW:   defaultGW,
			GatewayHint: hint,
			ServiceHint: svcByIP[d.IP],
			MDNS:        mdnsInfo,
			NetBIOS:     nbName,
			PTR:         ptrName,
			DNS:         dnsProf,
		})
	}
	return enriched
}

type gatewayRouterHint struct {
	Brand    string
	Vendor   string
	Model    string
	OS       string
	Evidence string
}

type hostServiceHint struct {
	Brand      string
	Vendor     string
	Model      string
	OS         string
	DeviceType string
	Evidence   string
}

type fingerprintInputs struct {
	Alias       DeviceAliasEntry
	DefaultGW   string
	GatewayHint gatewayRouterHint
	ServiceHint hostServiceHint
	MDNS        mdnsHostInfo
	NetBIOS     string
	PTR         string
	DNS         dnsBehaviorProfile
}

func fuseDeviceFingerprint(base Device, in fingerprintInputs) Device {
	d := Device{
		IP:  base.IP,
		MAC: strings.ToLower(strings.TrimSpace(base.MAC)),
	}

	d.RandomMAC = IsRandomMAC(d.MAC)
	ouiRes := LookupOUIDetail(d.MAC)
	ouiVendor, ouiBrand, ouiType := ouiRes.Vendor, ouiRes.Brand, ouiRes.DeviceType
	// Known virtualizer LAA prefixes (QEMU/Docker/PVE) are not random Wi-Fi MACs.
	if ouiVendor != "" {
		d.RandomMAC = false
	}

	isGW := in.DefaultGW != "" && d.IP == in.DefaultGW

	var sources []string
	var evidence []string
	addSource := func(s string) {
		for _, ex := range sources {
			if ex == s {
				return
			}
		}
		sources = append(sources, s)
	}

	// Layer 1: Hostname & mDNS model/services
	hostname := cleanHostname(in.MDNS.Hostname)
	if hostname != "" {
		addSource("mdns")
		evidence = append(evidence, "mDNS: "+hostname)
	}
	if in.MDNS.Model != "" {
		addSource("mdns")
		d.Model = prettifyAppleModel(in.MDNS.Model)
		evidence = append(evidence, "型号: "+in.MDNS.Model)
	}
	if nb := cleanHostname(in.NetBIOS); nb != "" {
		addSource("netbios")
		if hostname == "" {
			hostname = nb
		}
		evidence = append(evidence, "NetBIOS: "+nb)
	}
	if ptr := cleanHostname(in.PTR); ptr != "" {
		addSource("ptr")
		if hostname == "" {
			hostname = ptr
		}
		evidence = append(evidence, "PTR: "+ptr)
	}
	d.Hostname = hostname

	// Layer 2: DNS behavior profile (OxiDNS)
	if in.DNS.Score > 0 {
		addSource("dns")
		if len(in.DNS.Matched) > 0 {
			maxShow := len(in.DNS.Matched)
			if maxShow > 2 {
				maxShow = 2
			}
			evidence = append(evidence, "DNS: "+strings.Join(in.DNS.Matched[:maxShow], ", "))
		}
	}

	// Layer 3: MAC OUI / Host Service Probe / Gateway OS probe
	if in.ServiceHint.Evidence != "" {
		addSource("service")
		evidence = append(evidence, in.ServiceHint.Evidence)
	}
	if ouiVendor != "" {
		addSource("oui")
		evidence = append(evidence, "OUI: "+ouiVendor)
	} else if d.RandomMAC {
		evidence = append(evidence, "随机私有 MAC")
	}
	if isGW {
		addSource("route")
		if in.GatewayHint.Evidence != "" {
			evidence = append(evidence, in.GatewayHint.Evidence)
		} else {
			evidence = append(evidence, "默认网关")
		}
	}

	// Fuse Vendor
	switch {
	case isGW && in.GatewayHint.Vendor != "":
		d.Vendor = in.GatewayHint.Vendor
	case in.ServiceHint.Vendor != "" && (ouiVendor == "" || ouiType == "server" || in.ServiceHint.Brand == "apple" || in.ServiceHint.Brand == "switch"):
		d.Vendor = in.ServiceHint.Vendor
	case in.DNS.Vendor != "" && (ouiVendor == "" || ouiType == "server" || in.DNS.Score >= 3):
		d.Vendor = in.DNS.Vendor
	case ouiVendor != "":
		d.Vendor = ouiVendor
	case in.DNS.Vendor != "":
		d.Vendor = in.DNS.Vendor
	}

	// Fuse OS & Model from GatewayHint + ServiceHint + DNS + mDNS + Hostname
	if isGW && in.GatewayHint.OS != "" {
		d.OS = in.GatewayHint.OS
		if in.GatewayHint.Model != "" {
			d.Model = in.GatewayHint.Model
			// RouterOS on VMware/KVM/PVE/VirtualBox is RouterOS CHR
			if in.GatewayHint.Brand == "mikrotik" && ouiType == "server" && !strings.Contains(d.Model, "CHR") {
				d.Model = "RouterOS CHR"
				d.OS = "RouterOS CHR"
			}
		}
	} else if in.ServiceHint.OS != "" {
		d.OS = in.ServiceHint.OS
		if d.Model == "" && in.ServiceHint.Model != "" {
			d.Model = in.ServiceHint.Model
		}
	} else if in.DNS.OS != "" {
		d.OS = in.DNS.OS
	}
	if d.Model == "" && in.DNS.Model != "" {
		d.Model = in.DNS.Model
	}
	if d.Model == "" && ouiVendor != "" && ouiType == "server" && (d.OS != "" && d.OS != "VMware 虚拟机") {
		d.Model = ouiVendor
	}
	if in.MDNS.Friendly != "" && d.Hostname == "" {
		d.Hostname = in.MDNS.Friendly
	}

	// Infer hints from hostname & mDNS services
	hostVendor, hostOS, hostType := inferFromHostnameAndServices(d.Hostname, d.Model, in.MDNS.Services)
	if d.Vendor == "" && hostVendor != "" {
		d.Vendor = hostVendor
	}
	if d.OS == "" && hostOS != "" {
		d.OS = hostOS
	}
	if d.OS == "" && ouiVendor == "VMware" {
		d.OS = "VMware 虚拟机"
	}

	// Fuse DeviceType (priority: gateway > ServiceHint > explicit model/host > mDNS service > DNS > OUI > default)
	switch {
	case isGW:
		d.DeviceType = "router"
	case in.ServiceHint.DeviceType != "" && in.ServiceHint.DeviceType != "device":
		d.DeviceType = in.ServiceHint.DeviceType
	case hostType != "" && hostType != "device":
		d.DeviceType = hostType
	case in.DNS.DeviceType != "" && in.DNS.DeviceType != "device":
		d.DeviceType = in.DNS.DeviceType
	case ouiType != "" && ouiType != "device":
		d.DeviceType = ouiType
	case d.Vendor == "Apple" && d.RandomMAC:
		d.DeviceType = "phone"
	default:
		d.DeviceType = "device"
	}

	// Normalized brand key for native frontend brand logos
	switch {
	case isGW && in.GatewayHint.Brand != "":
		d.Brand = in.GatewayHint.Brand
	case in.ServiceHint.Brand != "":
		d.Brand = in.ServiceHint.Brand
	case ouiBrand != "" && (d.Vendor == ouiVendor || d.Vendor == ""):
		d.Brand = ouiBrand
	default:
		d.Brand = resolveBrandKey(d.Vendor, d.OS, d.Model, d.Hostname, d.DeviceType)
	}

	// Build concise human-readable DisplayName
	d.DisplayName = buildAutoDisplayName(d, isGW)

	// Confidence level
	switch {
	case d.Hostname != "" || d.Model != "" || in.ServiceHint.Brand != "" || (in.DNS.Score >= 4) || isGW:
		d.Confidence = "high"
	case in.DNS.Score >= 2 || ouiVendor != "":
		d.Confidence = "medium"
	case d.RandomMAC:
		d.Confidence = "low"
	default:
		d.Confidence = "low"
	}

	// Layer 4: User alias (server-side persisted)
	if strings.TrimSpace(in.Alias.Alias) != "" {
		d.Alias = strings.TrimSpace(in.Alias.Alias)
		if in.Alias.DeviceType != "" {
			d.DeviceType = in.Alias.DeviceType
		}
		addSource("alias")
	}

	d.Sources = sources
	d.Evidence = strings.Join(evidence, " · ")
	return d
}

func buildAutoDisplayName(d Device, isGW bool) string {
	if isGW {
		if d.Model != "" {
			return d.Model
		}
		if d.Hostname != "" {
			return fmt.Sprintf("主路由 · %s", d.Hostname)
		}
		if d.Vendor != "" {
			return fmt.Sprintf("主路由 (%s)", d.Vendor)
		}
		return "主路由 / 上级网关"
	}
	if d.Hostname != "" {
		if d.Model != "" && !strings.Contains(strings.ToLower(d.Hostname), strings.ToLower(d.Model)) {
			return fmt.Sprintf("%s (%s)", d.Hostname, d.Model)
		}
		return d.Hostname
	}
	if d.Model != "" {
		if d.Vendor != "" && !strings.Contains(strings.ToLower(d.Model), strings.ToLower(d.Vendor)) {
			return fmt.Sprintf("%s %s", d.Vendor, d.Model)
		}
		return d.Model
	}
	if d.Vendor != "" && d.OS != "" {
		if strings.Contains(strings.ToLower(d.OS), strings.ToLower(d.Vendor)) {
			return d.OS
		}
		return fmt.Sprintf("%s · %s", d.Vendor, d.OS)
	}
	if d.OS != "" {
		return d.OS
	}
	if d.Vendor != "" {
		if d.DeviceType == "server" && (d.Vendor == "VMware" || d.Vendor == "VirtualBox" || d.Vendor == "QEMU / KVM" || d.Vendor == "Hyper-V" || d.Vendor == "Proxmox VE") {
			return d.Vendor + " 虚拟机"
		}
		return d.Vendor
	}
	if d.RandomMAC {
		return "无线终端 (随机 MAC)"
	}
	return ""
}

func cleanHostname(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimSuffix(s, ".local")
	s = strings.TrimSuffix(s, ".lan")
	s = strings.TrimSuffix(s, ".home")
	s = strings.TrimSuffix(s, ".arpa")
	s = strings.TrimSpace(s)
	if s == "" || s == "localhost" || net.ParseIP(s) != nil {
		return ""
	}
	// Strip control chars
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func resolveBrandKey(vendor, osHint, model, hostname, deviceType string) string {
	s := strings.ToLower(strings.Join([]string{vendor, osHint, model, hostname}, " "))
	switch {
	case strings.Contains(s, "apple") || strings.Contains(s, "iphone") || strings.Contains(s, "ipad") || strings.Contains(s, "macbook") || strings.Contains(s, "macos") || strings.Contains(s, "ios") || strings.Contains(s, "tvos") || strings.Contains(s, "homepod") || strings.Contains(s, "imac"):
		return "apple"
	case strings.Contains(s, "vmware"):
		return "vmware"
	case strings.Contains(s, "proxmox") || strings.Contains(s, "pve") || strings.Contains(s, "qemu") || strings.Contains(s, "kvm"):
		return "proxmox"
	case strings.Contains(s, "docker"):
		return "docker"
	case strings.Contains(s, "synology") || strings.Contains(s, "群晖") || strings.Contains(s, "diskstation"):
		return "synology"
	case strings.Contains(s, "qnap") || strings.Contains(s, "威联通"):
		return "qnap"
	case strings.Contains(s, "fnos") || strings.Contains(s, "飞牛"):
		return "fnos"
	case strings.Contains(s, "playstation") || strings.Contains(s, "ps5") || strings.Contains(s, "ps4") || strings.Contains(s, "sony"):
		return "playstation"
	case strings.Contains(s, "nintendo") || strings.Contains(s, "switch"):
		return "nintendo"
	case strings.Contains(s, "xbox"):
		return "xbox"
	case strings.Contains(s, "windows") || strings.Contains(s, "microsoft") || strings.HasPrefix(strings.ToLower(hostname), "desktop-") || strings.HasPrefix(strings.ToLower(hostname), "laptop-"):
		return "windows"
	case strings.Contains(s, "小米") || strings.Contains(s, "xiaomi") || strings.Contains(s, "redmi") || strings.Contains(s, "miui") || strings.Contains(s, "hyperos") || strings.Contains(s, "米家"):
		return "xiaomi"
	case strings.Contains(s, "mikrotik") || strings.Contains(s, "routeros"):
		return "mikrotik"
	case strings.Contains(s, "openwrt") || strings.Contains(s, "immortalwrt"):
		return "openwrt"
	case strings.Contains(s, "ikuai") || strings.Contains(s, "爱快"):
		return "ikuai"
	case strings.Contains(s, "h3c") || strings.Contains(s, "新华三"):
		return "h3c"
	case strings.Contains(s, "honor") || strings.Contains(s, "荣耀"):
		return "honor"
	case strings.Contains(s, "华为") || strings.Contains(s, "huawei") || strings.Contains(s, "harmonyos"):
		return "huawei"
	case strings.Contains(s, "oppo") || strings.Contains(s, "一加") || strings.Contains(s, "oneplus") || strings.Contains(s, "coloros"):
		return "oppo"
	case strings.Contains(s, "vivo") || strings.Contains(s, "originos"):
		return "vivo"
	case strings.Contains(s, "三星") || strings.Contains(s, "samsung") || strings.Contains(s, "galaxy"):
		return "samsung"
	case strings.Contains(s, "google") || strings.Contains(s, "pixel") || strings.Contains(s, "chromecast"):
		return "google"
	case strings.Contains(s, "android"):
		return "android"
	case strings.Contains(s, "asus") || strings.Contains(s, "华硕"):
		return "asus"
	case strings.Contains(s, "tp-link") || strings.Contains(s, "tplink"):
		return "tplink"
	case strings.Contains(s, "ubiquiti") || strings.Contains(s, "unifi"):
		return "ubiquiti"
	case strings.Contains(s, "nvidia") || strings.Contains(s, "shield"):
		return "nvidia"
	case strings.Contains(s, "raspberry"):
		return "raspberry"
	case strings.Contains(s, "intel"):
		return "intel"
	case strings.Contains(s, "lenovo") || strings.Contains(s, "联想"):
		return "lenovo"
	case strings.Contains(s, "debian"):
		return "debian"
	case strings.Contains(s, "ubuntu"):
		return "ubuntu"
	case strings.Contains(s, "freebsd"):
		return "freebsd"
	case strings.Contains(s, "comware") || strings.Contains(s, "交换"):
		return "switch"
	case strings.Contains(s, "dell"):
		return "dell"
	case strings.Contains(s, "linux") || strings.Contains(s, "ubuntu") || strings.Contains(s, "debian") || strings.Contains(s, "openwrt"):
		return "linux"
	case deviceType == "router":
		return "router"
	default:
		return ""
	}
}

var appleExactModels = map[string]string{
	"iphone17,1": "iPhone 16 Pro",
	"iphone17,2": "iPhone 16 Pro Max",
	"iphone17,3": "iPhone 16",
	"iphone17,4": "iPhone 16 Plus",
	"iphone16,1": "iPhone 15 Pro",
	"iphone16,2": "iPhone 15 Pro Max",
	"iphone15,4": "iPhone 15",
	"iphone15,5": "iPhone 15 Plus",
	"iphone15,2": "iPhone 14 Pro",
	"iphone15,3": "iPhone 14 Pro Max",
	"iphone14,7": "iPhone 14",
	"iphone14,8": "iPhone 14 Plus",
	"iphone14,2": "iPhone 13 Pro",
	"iphone14,3": "iPhone 13 Pro Max",
	"iphone14,5": "iPhone 13",
	"appletv14,1": "Apple TV 4K (3rd)",
	"appletv11,1": "Apple TV 4K (2nd)",
	"appletv6,2":  "Apple TV 4K",
	"appletv5,3":  "Apple TV HD",
	"mac16,1":     "MacBook Pro M4",
	"mac16,2":     "iMac M4",
	"mac16,10":    "Mac mini M4",
	"mac16,11":    "Mac mini M4 Pro",
	"mac15,3":     "MacBook Pro M3",
	"mac15,6":     "MacBook Pro M3 Pro",
	"mac15,12":    "MacBook Air M3",
	"mac15,13":    "MacBook Air 15 M3",
	"mac14,2":     "MacBook Air M2",
	"mac14,3":     "Mac mini M2",
	"mac14,5":     "MacBook Pro M2 Max",
	"mac14,9":     "MacBook Pro M2 Pro",
	"mac14,13":    "Mac Studio M2",
	"ipad16,3":    "iPad Pro M4",
	"ipad16,5":    "iPad Pro 13 M4",
	"ipad14,3":    "iPad Pro M2",
	"ipad13,16":   "iPad Air M1",
	"audioaccessory6,1": "HomePod (2nd)",
	"audioaccessory5,1": "HomePod mini",
}

func prettifyAppleModel(raw string) string {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if exact, ok := appleExactModels[low]; ok {
		return exact
	}
	switch {
	case strings.HasPrefix(low, "appletv"):
		return "Apple TV"
	case strings.HasPrefix(low, "iphone"):
		return "iPhone"
	case strings.HasPrefix(low, "ipad"):
		return "iPad"
	case strings.HasPrefix(low, "macbookpro"):
		return "MacBook Pro"
	case strings.HasPrefix(low, "macbookair"):
		return "MacBook Air"
	case strings.HasPrefix(low, "macbook"):
		return "MacBook"
	case strings.HasPrefix(low, "macmini"):
		return "Mac mini"
	case strings.HasPrefix(low, "macstudio"):
		return "Mac Studio"
	case strings.HasPrefix(low, "imac"):
		return "iMac"
	case strings.HasPrefix(low, "mac"):
		return "Mac"
	case strings.HasPrefix(low, "audioaccessory"), strings.HasPrefix(low, "homepod"):
		return "HomePod"
	default:
		return s
	}
}

func inferFromHostnameAndServices(hostname, model string, services []string) (vendor, osHint, devType string) {
	s := strings.ToLower(hostname + " " + model)
	svcJoined := strings.ToLower(strings.Join(services, " "))

	switch {
	case strings.Contains(s, "apple tv") || strings.Contains(s, "appletv") || strings.Contains(svcJoined, "_airplay._tcp"):
		vendor, osHint, devType = "Apple", "tvOS", "tv"
	case strings.Contains(s, "iphone"):
		vendor, osHint, devType = "Apple", "iOS", "phone"
	case strings.Contains(s, "ipad"):
		vendor, osHint, devType = "Apple", "iPadOS", "phone"
	case strings.Contains(s, "macbook") || strings.Contains(s, "imac") || strings.Contains(s, "mac mini") || strings.Contains(s, "mac studio") || strings.HasPrefix(strings.ToLower(hostname), "mac-"):
		vendor, osHint, devType = "Apple", "macOS", "laptop"
	case strings.Contains(s, "homepod"):
		vendor, osHint, devType = "Apple", "HomePod", "iot"
	case strings.HasPrefix(strings.ToLower(hostname), "desktop-") || strings.HasPrefix(strings.ToLower(hostname), "laptop-") || strings.HasPrefix(strings.ToLower(hostname), "win-"):
		vendor, osHint, devType = "Microsoft", "Windows", "laptop"
	case strings.Contains(s, "synology") || strings.Contains(s, "diskstation") || strings.Contains(s, "qnap") || strings.Contains(s, "fnos") || strings.Contains(s, "truenas") || strings.Contains(s, "unraid") || strings.Contains(s, "pve") || strings.Contains(s, "esxi") || strings.Contains(s, "nas"):
		osHint, devType = "NAS / 服务器", "server"
	case strings.Contains(s, "openwrt") || strings.Contains(s, "immortalwrt") || strings.Contains(s, "ikuai") || strings.Contains(s, "router") || strings.HasPrefix(strings.ToLower(hostname), "rt-"):
		osHint, devType = "路由器", "router"
	case strings.Contains(s, "playstation") || strings.Contains(s, "ps5") || strings.Contains(s, "ps4"):
		vendor, osHint, devType = "Sony", "PlayStation", "game"
	case strings.Contains(s, "switch") || strings.Contains(s, "nintendo"):
		vendor, osHint, devType = "Nintendo", "Switch", "game"
	case strings.Contains(s, "xbox"):
		vendor, osHint, devType = "Microsoft", "Xbox", "game"
	case strings.Contains(s, "chromecast") || strings.Contains(svcJoined, "_googlecast._tcp") || strings.Contains(s, "shield") || strings.Contains(s, "roku") || strings.Contains(s, "tv"):
		devType = "tv"
	case strings.Contains(s, "mi-") || strings.Contains(s, "redmi") || strings.Contains(s, "xiaomi"):
		vendor, osHint, devType = "小米", "Android", "phone"
	case strings.Contains(s, "huawei") || strings.Contains(s, "honor") || strings.Contains(s, "mate"):
		vendor, osHint, devType = "华为 / 荣耀", "HarmonyOS", "phone"
	case strings.Contains(s, "galaxy") || strings.Contains(s, "samsung"):
		vendor, osHint, devType = "三星", "Android", "phone"
	case strings.Contains(s, "pixel") || strings.Contains(s, "android"):
		osHint, devType = "Android", "phone"
	case strings.Contains(svcJoined, "_companion-link._tcp"):
		vendor, devType = "Apple", "phone"
	case strings.Contains(svcJoined, "_smb._tcp"):
		devType = "server"
	}
	return
}

/* ---------------- L2: OxiDNS Recorder DNS Behavior Fingerprinting ---------------- */

type dnsSignatureRule struct {
	Suffix     string
	Vendor     string
	OS         string
	Model      string
	DeviceType string
	Weight     int
}

var dnsSignatureRules = []dnsSignatureRule{
	// Apple macOS specific
	{Suffix: "swscan.apple.com", Vendor: "Apple", OS: "macOS", DeviceType: "laptop", Weight: 4},
	{Suffix: "swcdn.apple.com", Vendor: "Apple", OS: "macOS", DeviceType: "laptop", Weight: 4},
	{Suffix: "osxapps.itunes.apple.com", Vendor: "Apple", OS: "macOS", DeviceType: "laptop", Weight: 4},
	// Apple TV specific
	{Suffix: "uts-api.itunes.apple.com", Vendor: "Apple", OS: "tvOS", Model: "Apple TV", DeviceType: "tv", Weight: 3},
	// Apple iOS / iPadOS / general Apple ecosystem (both global and .cn)
	{Suffix: "gateway.icloud.com.cn", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "icloud.com.cn", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 2},
	{Suffix: "gateway.icloud.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "setup.icloud.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "mask.icloud.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "gspe1-ssl.ls.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "gspe35-ssl.ls.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "bag.itunes.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 2},
	{Suffix: "mesu.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "captive.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 2},
	{Suffix: "push.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 2},
	{Suffix: "init.ess.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 2},
	{Suffix: "guzzoni.apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 3},
	{Suffix: "apple-dns.net", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 2},
	{Suffix: "icloud.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 1},
	{Suffix: "apple.com", Vendor: "Apple", OS: "iOS / macOS", DeviceType: "phone", Weight: 1},

	// Linux distros (Debian / Ubuntu)
	{Suffix: "deb.debian.org", Vendor: "Debian", OS: "Debian Linux", DeviceType: "server", Weight: 4},
	{Suffix: "security.debian.org", Vendor: "Debian", OS: "Debian Linux", DeviceType: "server", Weight: 4},
	{Suffix: "ftp.debian.org", Vendor: "Debian", OS: "Debian Linux", DeviceType: "server", Weight: 3},
	{Suffix: "archive.ubuntu.com", Vendor: "Ubuntu", OS: "Ubuntu Linux", DeviceType: "server", Weight: 4},
	{Suffix: "security.ubuntu.com", Vendor: "Ubuntu", OS: "Ubuntu Linux", DeviceType: "server", Weight: 4},

	// Windows
	{Suffix: "msftconnecttest.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 4},
	{Suffix: "msftncsi.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 4},
	{Suffix: "settings-win.data.microsoft.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 4},
	{Suffix: "v10.events.data.microsoft.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 3},
	{Suffix: "sls.update.microsoft.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 4},
	{Suffix: "windowsupdate.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 3},
	{Suffix: "ctldl.windowsupdate.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 3},
	{Suffix: "wns.windows.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 3},
	{Suffix: "edge.microsoft.com", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Weight: 2},

	// Android brand-specific
	{Suffix: "miui.com", Vendor: "小米", OS: "HyperOS / MIUI", DeviceType: "phone", Weight: 4},
	{Suffix: "xmpush.xiaomi.com", Vendor: "小米", OS: "HyperOS / MIUI", DeviceType: "phone", Weight: 4},
	{Suffix: "iot.mi.com", Vendor: "小米", OS: "米家 IoT", DeviceType: "iot", Weight: 3},
	{Suffix: "xiaomi.net", Vendor: "小米", OS: "Android", DeviceType: "phone", Weight: 2},
	{Suffix: "xiaomi.com", Vendor: "小米", OS: "Android", DeviceType: "phone", Weight: 2},

	{Suffix: "hicloud.com", Vendor: "华为 / 荣耀", OS: "HarmonyOS", DeviceType: "phone", Weight: 4},
	{Suffix: "dbankcloud.com", Vendor: "华为 / 荣耀", OS: "HarmonyOS", DeviceType: "phone", Weight: 4},
	{Suffix: "dbankcloud.cn", Vendor: "华为 / 荣耀", OS: "HarmonyOS", DeviceType: "phone", Weight: 4},
	{Suffix: "hihonorcloud.com", Vendor: "荣耀", OS: "MagicOS", DeviceType: "phone", Weight: 4},

	{Suffix: "heytapmobi.com", Vendor: "OPPO / 一加", OS: "ColorOS", DeviceType: "phone", Weight: 4},
	{Suffix: "heytapdl.com", Vendor: "OPPO / 一加", OS: "ColorOS", DeviceType: "phone", Weight: 4},
	{Suffix: "coloros.com", Vendor: "OPPO / 一加", OS: "ColorOS", DeviceType: "phone", Weight: 4},
	{Suffix: "oppomobile.com", Vendor: "OPPO / 一加", OS: "ColorOS", DeviceType: "phone", Weight: 3},

	{Suffix: "vivo.com.cn", Vendor: "vivo", OS: "OriginOS", DeviceType: "phone", Weight: 4},
	{Suffix: "vivoglobal.com", Vendor: "vivo", OS: "OriginOS", DeviceType: "phone", Weight: 4},

	{Suffix: "samsungcloud.com", Vendor: "三星", OS: "One UI / Android", DeviceType: "phone", Weight: 4},
	{Suffix: "samsungapps.com", Vendor: "三星", OS: "One UI / Android", DeviceType: "phone", Weight: 3},
	{Suffix: "samsungosp.com", Vendor: "三星", OS: "One UI / Android", DeviceType: "phone", Weight: 3},

	// Generic Android
	{Suffix: "connectivitycheck.gstatic.com", Vendor: "Android", OS: "Android", DeviceType: "phone", Weight: 3},
	{Suffix: "android.clients.google.com", Vendor: "Android", OS: "Android", DeviceType: "phone", Weight: 3},
	{Suffix: "mtalk.google.com", Vendor: "Android", OS: "Android", DeviceType: "phone", Weight: 2},

	// Game consoles
	{Suffix: "playstation.net", Vendor: "Sony", OS: "PlayStation", Model: "PlayStation", DeviceType: "game", Weight: 5},
	{Suffix: "playstation.com", Vendor: "Sony", OS: "PlayStation", Model: "PlayStation", DeviceType: "game", Weight: 4},
	{Suffix: "nintendo.net", Vendor: "Nintendo", OS: "Switch", Model: "Nintendo Switch", DeviceType: "game", Weight: 5},
	{Suffix: "nintendowifi.net", Vendor: "Nintendo", OS: "Switch", Model: "Nintendo Switch", DeviceType: "game", Weight: 5},
	{Suffix: "xboxlive.com", Vendor: "Microsoft", OS: "Xbox", Model: "Xbox", DeviceType: "game", Weight: 4},

	// NAS & Smart TV / IoT
	{Suffix: "synology.com", Vendor: "Synology 群晖", OS: "DSM NAS", DeviceType: "server", Weight: 5},
	{Suffix: "quickconnect.to", Vendor: "Synology 群晖", OS: "DSM NAS", DeviceType: "server", Weight: 5},
	{Suffix: "myqnapcloud.com", Vendor: "QNAP 威联通", OS: "QTS NAS", DeviceType: "server", Weight: 5},
	{Suffix: "fnnas.com", Vendor: "飞牛 fnOS", OS: "fnOS NAS", DeviceType: "server", Weight: 5},
	{Suffix: "dangbei.com", Vendor: "智能电视", OS: "Android TV", DeviceType: "tv", Weight: 3},
	{Suffix: "roku.com", Vendor: "Roku", OS: "Roku OS", DeviceType: "tv", Weight: 4},
	{Suffix: "tuyacn.com", Vendor: "涂鸦 IoT", OS: "智能家居", DeviceType: "iot", Weight: 4},
	{Suffix: "tuyaus.com", Vendor: "涂鸦 IoT", OS: "智能家居", DeviceType: "iot", Weight: 4},
	{Suffix: "aqara.com", Vendor: "Aqara 绿米", OS: "智能家居", DeviceType: "iot", Weight: 4},
}

func domainMatchesSuffix(domain, suffix string) bool {
	if domain == suffix {
		return true
	}
	return strings.HasSuffix(domain, "."+suffix)
}

// classifyDomains infers vendor, OS, and device type from the unique domains queried by one LAN IP.
func classifyDomains(domains []string) dnsBehaviorProfile {
	type bucket struct {
		vendor     string
		os         string
		model      string
		deviceType string
		score      int
		matched    []string
	}
	buckets := make(map[string]*bucket)

	seenRule := make(map[string]bool)
	for _, raw := range domains {
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if dom == "" {
			continue
		}
		for _, rule := range dnsSignatureRules {
			if !domainMatchesSuffix(dom, rule.Suffix) {
				continue
			}
			key := rule.Vendor + "|" + rule.OS + "|" + rule.DeviceType
			ruleDedup := key + "|" + rule.Suffix
			if seenRule[ruleDedup] {
				break
			}
			seenRule[ruleDedup] = true
			b, ok := buckets[key]
			if !ok {
				b = &bucket{
					vendor:     rule.Vendor,
					os:         rule.OS,
					model:      rule.Model,
					deviceType: rule.DeviceType,
				}
				buckets[key] = b
			}
			b.score += rule.Weight
			b.matched = append(b.matched, rule.Suffix)
			break
		}
	}

	var best *bucket
	for _, b := range buckets {
		if best == nil || b.score > best.score || (b.score == best.score && b.vendor != "Android" && best.vendor == "Android") {
			best = b
		}
	}
	if best == nil {
		return dnsBehaviorProfile{}
	}
	// If Apple macOS had strong signal alongside generic iOS/macOS, prefer macOS.
	if best.vendor == "Apple" && best.os == "iOS / macOS" {
		if macB, ok := buckets["Apple|macOS|laptop"]; ok && macB.score >= 4 {
			best = macB
		}
	}
	// If specific Android brand matched alongside generic Android, prefer the brand.
	if best.vendor == "Android" {
		for _, b := range buckets {
			if b.vendor != "Android" && b.deviceType == "phone" && b.score >= 3 {
				best = b
				break
			}
		}
	}

	sort.Strings(best.matched)
	return dnsBehaviorProfile{
		Vendor:     best.vendor,
		OS:         best.os,
		Model:      best.model,
		DeviceType: best.deviceType,
		Score:      best.score,
		Matched:    best.matched,
	}
}

func (h *Handler) probeOxiDNSBehavior(ctx context.Context) map[string]dnsBehaviorProfile {
	out := make(map[string]dnsBehaviorProfile)
	apiBase := strings.TrimRight(strings.TrimSpace(h.cfg.OxiDNSAPI), "/")
	if apiBase == "" {
		apiBase = DefaultOxiDNSAPI
	}

	domainsByIP := make(map[string]map[string]struct{})
	cursor := ""
	for page := 0; page < 8; page++ {
		url := fmt.Sprintf("%s/api/plugins/recorder/records?limit=500", apiBase)
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			break
		}
		resp, err := h.client.Do(req)
		if err != nil {
			break
		}
		var payload struct {
			OK         bool   `json:"ok"`
			NextCursor string `json:"next_cursor"`
			Records    []struct {
				ClientIP      string `json:"client_ip"`
				QuestionsJSON []struct {
					Name string `json:"name"`
				} `json:"questions_json"`
			} `json:"records"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&payload)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || decErr != nil || len(payload.Records) == 0 {
			break
		}

		for _, rec := range payload.Records {
			ip := strings.TrimSpace(rec.ClientIP)
			if ip == "" || ip == "127.0.0.1" || ip == "::1" {
				continue
			}
			set, ok := domainsByIP[ip]
			if !ok {
				set = make(map[string]struct{})
				domainsByIP[ip] = set
			}
			for _, q := range rec.QuestionsJSON {
				n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(q.Name)), ".")
				if n != "" {
					set[n] = struct{}{}
				}
			}
		}

		if payload.NextCursor == "" || payload.NextCursor == cursor {
			break
		}
		cursor = payload.NextCursor
	}

	for ip, set := range domainsByIP {
		doms := make([]string, 0, len(set))
		for d := range set {
			doms = append(doms, d)
		}
		if prof := classifyDomains(doms); prof.Score > 0 {
			out[ip] = prof
		}
	}
	return out
}

func (h *Handler) detectDefaultGatewayIP(ctx context.Context) string {
	qctx, cancel := context.WithTimeout(ctx, 800*time.Millisecond)
	defer cancel()
	res := h.runCmd(qctx, "ip", []string{"-4", "route", "show", "default"}, nil)
	if res.Err != nil || res.ExitCode != 0 {
		return ""
	}
	fields := strings.Fields(string(res.Stdout))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" && net.ParseIP(fields[i+1]) != nil {
			return fields[i+1]
		}
	}
	return ""
}

/* ---------------- L1a: Pure-Go NetBIOS NBSTAT (UDP 137) ---------------- */

func buildNBSTATQuery(txID uint16) []byte {
	pkt := make([]byte, 50)
	binary.BigEndian.PutUint16(pkt[0:2], txID)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0000) // standard query
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	pkt[12] = 32                                 // label length
	// Encoded wildcard name "*" (0x2a) padded with 15 NULs: "CK" + 30*'A'
	pkt[13] = 'C'
	pkt[14] = 'K'
	for i := 15; i < 45; i++ {
		pkt[i] = 'A'
	}
	pkt[45] = 0x00                               // root terminator
	binary.BigEndian.PutUint16(pkt[46:48], 0x21) // NBSTAT
	binary.BigEndian.PutUint16(pkt[48:50], 0x01) // IN
	return pkt
}

func parseNBSTATResponse(pkt []byte) string {
	if len(pkt) < 57 {
		return ""
	}
	// Skip header (12 bytes) and question/answer name
	off := 12
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))
	if anCount == 0 {
		return ""
	}
	for i := 0; i < qdCount; i++ {
		_, next, ok := skipDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return ""
		}
		off = next + 4
	}
	// First answer RR
	_, next, ok := skipDNSName(pkt, off)
	if !ok || next+10 > len(pkt) {
		return ""
	}
	rdLen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
	rdataStart := next + 10
	if rdataStart+1 > len(pkt) || rdataStart+rdLen > len(pkt) {
		return ""
	}
	numNames := int(pkt[rdataStart])
	pos := rdataStart + 1

	var fallback string
	for i := 0; i < numNames && pos+18 <= rdataStart+rdLen; i++ {
		rawName := strings.TrimSpace(string(pkt[pos : pos+15]))
		suffix := pkt[pos+15]
		flags := binary.BigEndian.Uint16(pkt[pos+16 : pos+18])
		pos += 18
		isGroup := (flags & 0x8000) != 0
		if isGroup || rawName == "" || strings.HasPrefix(rawName, "\x01\x02__MSBROWSE__") {
			continue
		}
		if suffix == 0x00 {
			return rawName
		}
		if suffix == 0x20 && fallback == "" {
			fallback = rawName
		}
	}
	return fallback
}

func probeNetBIOSBatch(ctx context.Context, devices []Device) map[string]string {
	res := make(map[string]string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)

	for i, d := range devices {
		ip := strings.TrimSpace(d.IP)
		if ip == "" || net.ParseIP(ip) == nil {
			continue
		}
		wg.Add(1)
		go func(idx int, targetIP string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			conn, err := net.DialTimeout("udp4", net.JoinHostPort(targetIP, "137"), 180*time.Millisecond)
			if err != nil {
				return
			}
			defer conn.Close()
			dl := time.Now().Add(220 * time.Millisecond)
			if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
				dl = ctxDL
			}
			_ = conn.SetDeadline(dl)
			if _, err := conn.Write(buildNBSTATQuery(uint16(0x4100 + idx))); err != nil {
				return
			}
			buf := make([]byte, 1024)
			n, err := conn.Read(buf)
			if err != nil || n <= 0 {
				return
			}
			if name := parseNBSTATResponse(buf[:n]); name != "" {
				mu.Lock()
				res[targetIP] = name
				mu.Unlock()
			}
		}(i, ip)
	}
	wg.Wait()
	return res
}

/* ---------------- L1b: Pure-Go DNS Wire Parser + Reverse PTR + mDNS ---------------- */

func buildDNSQuery(txID uint16, qname string, qtype uint16) []byte {
	var buf []byte
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	buf = append(buf, hdr...)
	for _, label := range strings.Split(strings.TrimSuffix(qname, "."), ".") {
		if label == "" || len(label) > 63 {
			continue
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf = append(buf, tail...)
	return buf
}

func skipDNSName(pkt []byte, off int) (string, int, bool) {
	var labels []string
	jumped := false
	endOff := off
	steps := 0
	for off < len(pkt) && steps < 64 {
		steps++
		l := int(pkt[off])
		if l == 0 {
			if !jumped {
				endOff = off + 1
			}
			return strings.Join(labels, "."), endOff, true
		}
		if (l & 0xc0) == 0xc0 {
			if off+1 >= len(pkt) {
				return "", off, false
			}
			ptr := int(binary.BigEndian.Uint16(pkt[off:off+2]) & 0x3fff)
			if !jumped {
				endOff = off + 2
				jumped = true
			}
			off = ptr
			continue
		}
		off++
		if off+l > len(pkt) {
			return "", off, false
		}
		labels = append(labels, string(pkt[off:off+l]))
		off += l
	}
	return "", off, false
}

type parsedDNSRR struct {
	Name  string
	Type  uint16
	RData []byte
	Pkt   []byte
	ROff  int
}

func parseDNSRRs(pkt []byte) []parsedDNSRR {
	if len(pkt) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	ns := int(binary.BigEndian.Uint16(pkt[8:10]))
	ar := int(binary.BigEndian.Uint16(pkt[10:12]))

	off := 12
	for i := 0; i < qd; i++ {
		_, next, ok := skipDNSName(pkt, off)
		if !ok || next+4 > len(pkt) {
			return nil
		}
		off = next + 4
	}

	total := an + ns + ar
	if total > 128 {
		total = 128
	}
	out := make([]parsedDNSRR, 0, total)
	for i := 0; i < total; i++ {
		name, next, ok := skipDNSName(pkt, off)
		if !ok || next+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		roff := next + 10
		if roff+rdlen > len(pkt) {
			break
		}
		out = append(out, parsedDNSRR{
			Name:  name,
			Type:  rtype,
			RData: pkt[roff : roff+rdlen],
			Pkt:   pkt,
			ROff:  roff,
		})
		off = roff + rdlen
	}
	return out
}

func reverseIPv4Arpa(ipStr string) string {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", ip[3], ip[2], ip[1], ip[0])
}

func queryPTRSingle(ctx context.Context, serverAddr, arpa string, txID uint16) string {
	conn, err := net.DialTimeout("udp4", serverAddr, 180*time.Millisecond)
	if err != nil {
		return ""
	}
	defer conn.Close()
	dl := time.Now().Add(220 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetDeadline(dl)
	if _, err := conn.Write(buildDNSQuery(txID, arpa, 12)); err != nil {
		return ""
	}
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if err != nil || n <= 12 {
		return ""
	}
	for _, rr := range parseDNSRRs(buf[:n]) {
		if rr.Type == 12 {
			target, _, ok := skipDNSName(rr.Pkt, rr.ROff)
			if ok && target != "" {
				return target
			}
		}
	}
	return ""
}

func probeReversePTRBatch(ctx context.Context, devices []Device, defaultGW string) map[string]string {
	res := make(map[string]string)
	if defaultGW == "" {
		return res
	}
	serverAddr := net.JoinHostPort(defaultGW, "53")
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)

	for i, d := range devices {
		arpa := reverseIPv4Arpa(d.IP)
		if arpa == "" {
			continue
		}
		wg.Add(1)
		go func(idx int, ip, q string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if name := queryPTRSingle(ctx, serverAddr, q, uint16(0x5200+idx)); name != "" {
				mu.Lock()
				res[ip] = name
				mu.Unlock()
			}
		}(i, d.IP, arpa)
	}
	wg.Wait()
	return res
}

func probeMDNSServices(ctx context.Context) map[string]mdnsHostInfo {
	out := make(map[string]mdnsHostInfo)

	laddr := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	conn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return out
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr("udp4", mdnsMulticastAddr)
	if err != nil {
		return out
	}

	services := []string{
		"_airplay._tcp.local",
		"_companion-link._tcp.local",
		"_device-info._tcp.local",
		"_smb._tcp.local",
		"_googlecast._tcp.local",
	}
	for idx, svc := range services {
		q := buildDNSQuery(uint16(idx+1), svc, 12) // PTR
		// Set QU bit (unicast response requested) so replies come back directly to our ephemeral port.
		if len(q) >= 2 {
			q[len(q)-2] |= 0x80
		}
		_, _ = conn.WriteToUDP(q, dst)
	}

	dl := time.Now().Add(260 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetReadDeadline(dl)

	// Collect mappings from all mDNS packets:
	// hostToIP: lowercase hostname -> IPv4
	// svcToHost: instance name -> target hostname
	// instTXT: instance name -> map[k]v
	// instSvc: instance name -> service type
	hostToIP := make(map[string]string)
	ipToHost := make(map[string]string)
	instToHost := make(map[string]string)
	instTXT := make(map[string]map[string]string)
	instSvc := make(map[string]string)

	buf := make([]byte, 4096)
	for {
		n, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil || n < 12 {
			break
		}
		srcIP := ""
		if srcAddr != nil && srcAddr.IP != nil {
			if ip4 := srcAddr.IP.To4(); ip4 != nil {
				srcIP = ip4.String()
			}
		}

		for _, rr := range parseDNSRRs(buf[:n]) {
			nameLow := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
			switch rr.Type {
			case 1: // A
				if len(rr.RData) == 4 {
					ip := net.IP(rr.RData).String()
					hostToIP[nameLow] = ip
					if ipToHost[ip] == "" {
						ipToHost[ip] = strings.TrimSuffix(rr.Name, ".")
					}
				}
			case 12: // PTR
				target, _, ok := skipDNSName(rr.Pkt, rr.ROff)
				if ok && target != "" {
					instLow := strings.ToLower(strings.TrimSuffix(target, "."))
					instSvc[instLow] = nameLow
					if srcIP != "" && ipToHost[srcIP] == "" {
						// Fallback: extract friendly instance prefix before ._xxx._tcp
						if idx := strings.Index(target, "._"); idx > 0 {
							info := out[srcIP]
							if info.Friendly == "" {
								info.Friendly = target[:idx]
							}
							info.Services = appendUniqueStr(info.Services, nameLow)
							out[srcIP] = info
						}
					}
				}
			case 33: // SRV
				if len(rr.RData) > 6 {
					target, _, ok := skipDNSName(rr.Pkt, rr.ROff+6)
					if ok && target != "" {
						instToHost[nameLow] = strings.ToLower(strings.TrimSuffix(target, "."))
						if srcIP != "" && ipToHost[srcIP] == "" {
							ipToHost[srcIP] = strings.TrimSuffix(target, ".")
						}
					}
				}
			case 16: // TXT
				kv := parseTXTRecord(rr.RData)
				if len(kv) > 0 {
					instTXT[nameLow] = kv
					if srcIP != "" {
						info := out[srcIP]
						applyTXTToMDNSInfo(&info, kv)
						out[srcIP] = info
					}
				}
			}
		}
	}

	for ip, host := range ipToHost {
		info := out[ip]
		if info.Hostname == "" {
			info.Hostname = host
		}
		out[ip] = info
	}
	for inst, hostLow := range instToHost {
		ip := hostToIP[hostLow]
		if ip == "" {
			continue
		}
		info := out[ip]
		if info.Hostname == "" {
			info.Hostname = hostLow
		}
		if svc := instSvc[inst]; svc != "" {
			info.Services = appendUniqueStr(info.Services, svc)
		}
		if kv, ok := instTXT[inst]; ok {
			applyTXTToMDNSInfo(&info, kv)
		}
		out[ip] = info
	}

	return out
}

func parseTXTRecord(rdata []byte) map[string]string {
	out := make(map[string]string)
	pos := 0
	for pos < len(rdata) {
		l := int(rdata[pos])
		pos++
		if l == 0 || pos+l > len(rdata) {
			break
		}
		entry := string(rdata[pos : pos+l])
		pos += l
		if eq := strings.IndexByte(entry, '='); eq > 0 {
			k := strings.ToLower(strings.TrimSpace(entry[:eq]))
			v := strings.TrimSpace(entry[eq+1:])
			if v != "" {
				out[k] = v
			}
		}
	}
	return out
}

func applyTXTToMDNSInfo(info *mdnsHostInfo, kv map[string]string) {
	if info.Model == "" {
		if v := kv["model"]; v != "" {
			info.Model = v
		} else if v := kv["md"]; v != "" {
			info.Model = v
		} else if v := kv["rpmd"]; v != "" {
			info.Model = v
		}
	}
	if info.Friendly == "" {
		if v := kv["fn"]; v != "" {
			info.Friendly = v
		}
	}
}

func appendUniqueStr(slice []string, val string) []string {
	if val == "" {
		return slice
	}
	for _, s := range slice {
		if s == val {
			return slice
		}
	}
	return append(slice, val)
}

// probeGatewayRouter inspects ONLY the default gateway IP with a fast (<200ms)
// check for MikroTik RouterOS (WinBox TCP 8291) and common router web UI titles
// (RouterOS WebFig, OpenWrt/ImmortalWrt, iKuai, ASUSWRT, OPNsense/pfSense).
func probeGatewayRouter(ctx context.Context, gwIP string) gatewayRouterHint {
	if gwIP == "" || net.ParseIP(gwIP) == nil {
		return gatewayRouterHint{}
	}

	// 1. MikroTik RouterOS WinBox port 8291 (exclusive signature, <1ms on LAN)
	dialer := net.Dialer{Timeout: 160 * time.Millisecond}
	if conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(gwIP, "8291")); err == nil {
		_ = conn.Close()
		return gatewayRouterHint{
			Brand:    "mikrotik",
			Vendor:   "MikroTik",
			Model:    "RouterOS",
			OS:       "RouterOS",
			Evidence: "主路由 · MikroTik WinBox (:8291)",
		}
	}

	// 2. Fast HTTP :80 banner/title check for OpenWrt / iKuai / RouterOS WebFig / ASUS
	hctx, cancel := context.WithTimeout(ctx, 220*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, "http://"+gwIP+"/", nil)
	if err != nil {
		return gatewayRouterHint{}
	}
	client := &http.Client{
		Timeout: 220 * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return gatewayRouterHint{}
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	sig := strings.ToLower(string(bodyBytes) + " " + resp.Header.Get("Server") + " " + resp.Header.Get("Location"))

	switch {
	case strings.Contains(sig, "routeros") || strings.Contains(sig, "mikrotik") || strings.Contains(sig, "webfig"):
		return gatewayRouterHint{Brand: "mikrotik", Vendor: "MikroTik", Model: "RouterOS", OS: "RouterOS", Evidence: "主路由 · RouterOS WebFig"}
	case strings.Contains(sig, "immortalwrt"):
		return gatewayRouterHint{Brand: "openwrt", Vendor: "ImmortalWrt", Model: "ImmortalWrt", OS: "ImmortalWrt", Evidence: "主路由 · ImmortalWrt LuCI"}
	case strings.Contains(sig, "openwrt") || strings.Contains(sig, "/cgi-bin/luci"):
		return gatewayRouterHint{Brand: "openwrt", Vendor: "OpenWrt", Model: "OpenWrt", OS: "OpenWrt", Evidence: "主路由 · OpenWrt LuCI"}
	case strings.Contains(sig, "ikuai") || strings.Contains(sig, "爱快"):
		return gatewayRouterHint{Brand: "ikuai", Vendor: "爱快 iKuai", Model: "iKuaiOS", OS: "iKuaiOS", Evidence: "主路由 · iKuaiOS"}
	case strings.Contains(sig, "asuswrt") || strings.Contains(sig, "asus wireless router"):
		return gatewayRouterHint{Brand: "asus", Vendor: "ASUS 华硕", Model: "ASUSWRT", OS: "ASUSWRT", Evidence: "主路由 · ASUSWRT"}
	case strings.Contains(sig, "opnsense"):
		return gatewayRouterHint{Brand: "router", Vendor: "OPNsense", Model: "OPNsense", OS: "OPNsense", Evidence: "主路由 · OPNsense"}
	case strings.Contains(sig, "pfsense"):
		return gatewayRouterHint{Brand: "router", Vendor: "pfSense", Model: "pfSense", OS: "pfSense", Evidence: "主路由 · pfSense"}
	}
	return gatewayRouterHint{}
}

// probeHostServicesBatch performs fast parallel LAN service & banner probes
// (SSH :22 OS banner, Apple lockdownd :62078, Windows WSDAPI :5357, and SSDP :1900)
// within ~300ms so VMs (Debian/Ubuntu/FreeBSD) and random-MAC phones (iPhone/Windows)
// are identified reliably even with zero DNS history.
func probeHostServicesBatch(ctx context.Context, devices []Device) map[string]hostServiceHint {
	res := make(map[string]hostServiceHint)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)

	// 1. Multicast SSDP M-SEARCH for UPnP SERVER banners (FreeBSD/Linux/Windows/NAS)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ip, hint := range probeSSDPBanners(ctx) {
			mu.Lock()
			if _, exists := res[ip]; !exists {
				res[ip] = hint
			}
			mu.Unlock()
		}
	}()

	// 2. Per-host fast TCP checks (SSH banner :22, iPhone lockdownd :62078, Windows WSDAPI :5357)
	for _, d := range devices {
		ip := strings.TrimSpace(d.IP)
		if ip == "" || net.ParseIP(ip) == nil {
			continue
		}
		wg.Add(1)
		go func(targetIP string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			hint := probeSingleHostPorts(ctx, targetIP)
			if hint.Brand != "" || hint.OS != "" {
				mu.Lock()
				res[targetIP] = hint
				mu.Unlock()
			}
		}(ip)
	}

	wg.Wait()
	return res
}

func probeSingleHostPorts(ctx context.Context, ip string) hostServiceHint {
	// Run :22 SSH, :62078 Apple iOS lockdownd, and :5357 Windows WSDAPI concurrently for this host
	var (
		sshHint hostServiceHint
		iosOpen bool
		wsdOpen bool
		wg      sync.WaitGroup
	)
	wg.Add(3)

	go func() {
		defer wg.Done()
		sshHint = probeSSHBanner(ctx, ip)
	}()

	go func() {
		defer wg.Done()
		dialer := net.Dialer{Timeout: 160 * time.Millisecond}
		if conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "62078")); err == nil {
			_ = conn.Close()
			iosOpen = true
		}
	}()

	go func() {
		defer wg.Done()
		dialer := net.Dialer{Timeout: 160 * time.Millisecond}
		if conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "5357")); err == nil {
			_ = conn.Close()
			wsdOpen = true
		}
	}()

	wg.Wait()

	if sshHint.OS != "" || sshHint.Brand != "" {
		return sshHint
	}
	if iosOpen {
		return hostServiceHint{
			Brand:      "apple",
			Vendor:     "Apple",
			Model:      "iPhone / iPad",
			OS:         "iOS / iPadOS",
			DeviceType: "phone",
			Evidence:   "Apple lockdownd (:62078)",
		}
	}
	if wsdOpen {
		return hostServiceHint{
			Brand:      "windows",
			Vendor:     "Microsoft",
			OS:         "Windows",
			DeviceType: "laptop",
			Evidence:   "Windows WSDAPI (:5357)",
		}
	}
	return hostServiceHint{}
}

func probeSSHBanner(ctx context.Context, ip string) hostServiceHint {
	dialer := net.Dialer{Timeout: 170 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "22"))
	if err != nil {
		return hostServiceHint{}
	}
	defer conn.Close()

	dl := time.Now().Add(220 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetReadDeadline(dl)

	buf := make([]byte, 192)
	n, _ := conn.Read(buf)
	if n <= 0 {
		return hostServiceHint{}
	}
	line := strings.TrimSpace(strings.SplitN(string(buf[:n]), "\n", 2)[0])
	return parseSSHBanner(line)
}

func parseSSHBanner(banner string) hostServiceHint {
	s := strings.TrimSpace(banner)
	if s == "" {
		return hostServiceHint{}
	}
	low := strings.ToLower(s)
	switch {
	case strings.Contains(low, "debian"):
		return hostServiceHint{
			Brand:      "debian",
			Vendor:     "Debian",
			Model:      "Debian",
			OS:         "Debian Linux",
			DeviceType: "server",
			Evidence:   "SSH: " + s,
		}
	case strings.Contains(low, "ubuntu"):
		return hostServiceHint{
			Brand:      "ubuntu",
			Vendor:     "Ubuntu",
			Model:      "Ubuntu",
			OS:         "Ubuntu Linux",
			DeviceType: "server",
			Evidence:   "SSH: " + s,
		}
	case strings.Contains(low, "comware"):
		return hostServiceHint{
			Brand:      "switch",
			Vendor:     "Comware",
			Model:      "Comware 交换机",
			OS:         "Comware",
			DeviceType: "router",
			Evidence:   "SSH: " + s,
		}
	case strings.Contains(low, "freebsd"):
		return hostServiceHint{
			Brand:      "freebsd",
			Vendor:     "FreeBSD",
			Model:      "FreeBSD",
			OS:         "FreeBSD",
			DeviceType: "server",
			Evidence:   "SSH: " + s,
		}
	case strings.Contains(low, "dropbear"):
		return hostServiceHint{
			Brand:      "openwrt",
			Vendor:     "OpenWrt / Linux",
			Model:      "OpenWrt",
			OS:         "OpenWrt / Linux",
			DeviceType: "router",
			Evidence:   "SSH: " + s,
		}
	case strings.Contains(low, "openssh"):
		return hostServiceHint{
			Brand:      "linux",
			Vendor:     "Linux",
			OS:         "Linux / Unix",
			DeviceType: "server",
			Evidence:   "SSH: " + s,
		}
	default:
		return hostServiceHint{}
	}
}

func probeSSDPBanners(ctx context.Context) map[string]hostServiceHint {
	out := make(map[string]hostServiceHint)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return out
	}
	defer conn.Close()

	dst, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return out
	}
	msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
	_, _ = conn.WriteToUDP([]byte(msg), dst)

	dl := time.Now().Add(260 * time.Millisecond)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		dl = ctxDL
	}
	_ = conn.SetReadDeadline(dl)

	buf := make([]byte, 2048)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil || n <= 0 {
			break
		}
		if addr == nil || addr.IP == nil {
			continue
		}
		ip4 := addr.IP.To4()
		if ip4 == nil {
			continue
		}
		ip := ip4.String()
		if _, exists := out[ip]; exists {
			continue
		}
		text := string(buf[:n])
		for _, line := range strings.Split(text, "\n") {
			low := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(low, "server:") {
				srv := strings.TrimSpace(line[len("server:"):])
				if hint := parseSSDPServerHeader(srv); hint.Brand != "" || hint.OS != "" {
					out[ip] = hint
				}
				break
			}
		}
	}
	return out
}

func parseSSDPServerHeader(server string) hostServiceHint {
	low := strings.ToLower(server)
	switch {
	case strings.Contains(low, "freebsd"):
		return hostServiceHint{Brand: "freebsd", Vendor: "FreeBSD", Model: "FreeBSD", OS: "FreeBSD", DeviceType: "server", Evidence: "SSDP: " + server}
	case strings.Contains(low, "debian"):
		return hostServiceHint{Brand: "debian", Vendor: "Debian", Model: "Debian", OS: "Debian Linux", DeviceType: "server", Evidence: "SSDP: " + server}
	case strings.Contains(low, "ubuntu"):
		return hostServiceHint{Brand: "ubuntu", Vendor: "Ubuntu", Model: "Ubuntu", OS: "Ubuntu Linux", DeviceType: "server", Evidence: "SSDP: " + server}
	case strings.Contains(low, "synology"):
		return hostServiceHint{Brand: "synology", Vendor: "Synology 群晖", OS: "DSM NAS", DeviceType: "server", Evidence: "SSDP: " + server}
	case strings.Contains(low, "windows"):
		return hostServiceHint{Brand: "windows", Vendor: "Microsoft", OS: "Windows", DeviceType: "laptop", Evidence: "SSDP: " + server}
	case strings.Contains(low, "sonos"):
		return hostServiceHint{Brand: "iot", Vendor: "Sonos", OS: "Sonos", DeviceType: "iot", Evidence: "SSDP: " + server}
	case strings.Contains(low, "roku"):
		return hostServiceHint{Brand: "tv", Vendor: "Roku", OS: "Roku OS", DeviceType: "tv", Evidence: "SSDP: " + server}
	default:
		return hostServiceHint{}
	}
}

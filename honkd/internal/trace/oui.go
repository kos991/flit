package trace

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"strconv"
	"strings"
	"sync"
)

//go:embed oui_ieee.tsv.gz
var embeddedIEEEOUIGz []byte

type ouiLookupResult struct {
	Vendor     string
	Brand      string
	DeviceType string
}

var (
	ouiOnce  sync.Once
	oui24Map map[string]string
	oui28Map map[string]string
	oui36Map map[string]string
)

func loadIEEEOUI() {
	ouiOnce.Do(func() {
		oui24Map = make(map[string]string, 42000)
		oui28Map = make(map[string]string, 7000)
		oui36Map = make(map[string]string, 12500)

		gz, err := gzip.NewReader(bytes.NewReader(embeddedIEEEOUIGz))
		if err != nil {
			return
		}
		defer gz.Close()

		sc := bufio.NewScanner(gz)
		sc.Buffer(make([]byte, 64*1024), 512*1024)
		for sc.Scan() {
			line := sc.Text()
			tab := strings.IndexByte(line, '\t')
			if tab <= 0 {
				continue
			}
			key := line[:tab]
			val := strings.TrimSpace(line[tab+1:])
			if val == "" {
				continue
			}
			switch len(key) {
			case 8: // xx:xx:xx
				oui24Map[key] = val
			case 7: // /28 hex7
				oui28Map[key] = val
			case 9: // /36 hex9
				oui36Map[key] = val
			}
		}
	})
}

// IsRandomMAC reports whether mac is a unicast locally-administered address
// (IEEE 802: bit 1 of the first octet is 1 and multicast bit 0 is 0,
// i.e. second hex nibble in {2, 6, a, e}). Modern iOS/macOS/Android/Win11
// Wi-Fi Privacy random MACs always have this bit set.
func IsRandomMAC(mac string) bool {
	s := strings.TrimSpace(strings.ToLower(mac))
	if len(s) < 2 {
		return false
	}
	firstByte, err := strconv.ParseUint(s[:2], 16, 8)
	if err != nil {
		return false
	}
	isMulticast := (firstByte & 0x01) != 0
	isLocal := (firstByte & 0x02) != 0
	return isLocal && !isMulticast
}

// virtualizerOUI holds well-known VM/container LAA prefixes.
var virtualizerOUI = map[string]ouiLookupResult{
	"52:54:00": {Vendor: "QEMU / KVM", Brand: "proxmox", DeviceType: "server"},
	"02:42:ac": {Vendor: "Docker", Brand: "docker", DeviceType: "server"},
	"bc:24:11": {Vendor: "Proxmox VE", Brand: "proxmox", DeviceType: "server"},
}

// LookupOUI maps a MAC address against the embedded official IEEE MA-L/MA-M/MA-S
// registry (58,930 verified entries). Returns ("", "") for random or unknown OUIs.
func LookupOUI(mac string) (vendor string, deviceType string) {
	res := LookupOUIDetail(mac)
	return res.Vendor, res.DeviceType
}

// LookupOUIDetail returns normalized vendor, brand key, and default device type
// from the official IEEE OUI database.
func LookupOUIDetail(mac string) ouiLookupResult {
	prefix24, compactHex := parseMACNormalized(mac)
	if prefix24 == "" {
		return ouiLookupResult{}
	}
	if v, ok := virtualizerOUI[prefix24]; ok {
		return v
	}
	if IsRandomMAC(mac) {
		return ouiLookupResult{}
	}

	loadIEEEOUI()

	var rawOrg string
	if len(compactHex) >= 9 {
		if org, ok := oui36Map[compactHex[:9]]; ok {
			rawOrg = org
		}
	}
	if rawOrg == "" && len(compactHex) >= 7 {
		if org, ok := oui28Map[compactHex[:7]]; ok {
			rawOrg = org
		}
	}
	if rawOrg == "" {
		if org, ok := oui24Map[prefix24]; ok {
			rawOrg = org
		}
	}
	if rawOrg == "" {
		return ouiLookupResult{}
	}
	return normalizeIEEEVendor(rawOrg)
}

func parseMACNormalized(mac string) (prefix24 string, compactHex string) {
	s := strings.TrimSpace(strings.ToLower(mac))
	s = strings.ReplaceAll(s, "-", ":")
	parts := strings.Split(s, ":")
	if len(parts) < 3 {
		return "", ""
	}
	var hb strings.Builder
	for i, p := range parts {
		if len(p) != 2 {
			if i < 3 {
				return "", ""
			}
			break
		}
		if _, err := strconv.ParseUint(p, 16, 8); err != nil {
			if i < 3 {
				return "", ""
			}
			break
		}
		hb.WriteString(p)
	}
	return parts[0] + ":" + parts[1] + ":" + parts[2], hb.String()
}

func normalizeIEEEVendor(rawOrg string) ouiLookupResult {
	low := strings.ToLower(rawOrg)
	switch {
	case strings.Contains(low, "apple"):
		return ouiLookupResult{Vendor: "Apple", Brand: "apple", DeviceType: "device"}
	case strings.Contains(low, "vmware"):
		return ouiLookupResult{Vendor: "VMware", Brand: "vmware", DeviceType: "server"}
	case strings.Contains(low, "mikrotik") || strings.Contains(low, "routerboard"):
		return ouiLookupResult{Vendor: "MikroTik", Brand: "mikrotik", DeviceType: "router"}
	case strings.Contains(low, "honor device"):
		return ouiLookupResult{Vendor: "荣耀 Honor", Brand: "honor", DeviceType: "phone"}
	case strings.Contains(low, "huawei"):
		return ouiLookupResult{Vendor: "华为", Brand: "huawei", DeviceType: "phone"}
	case strings.Contains(low, "xiaomi"):
		return ouiLookupResult{Vendor: "小米", Brand: "xiaomi", DeviceType: "phone"}
	case strings.Contains(low, "vivo mobile") || strings.HasPrefix(low, "vivo "):
		return ouiLookupResult{Vendor: "vivo", Brand: "vivo", DeviceType: "phone"}
	case strings.Contains(low, "oneplus"):
		return ouiLookupResult{Vendor: "一加 OnePlus", Brand: "oppo", DeviceType: "phone"}
	case strings.Contains(low, "oppo ") || strings.Contains(low, "guangdong oppo"):
		return ouiLookupResult{Vendor: "OPPO", Brand: "oppo", DeviceType: "phone"}
	case strings.Contains(low, "samsung"):
		return ouiLookupResult{Vendor: "三星", Brand: "samsung", DeviceType: "phone"}
	case strings.Contains(low, "google"):
		return ouiLookupResult{Vendor: "Google", Brand: "google", DeviceType: "device"}
	case strings.Contains(low, "new h3c") || strings.Contains(low, "hangzhou h3c") || strings.HasPrefix(low, "h3c"):
		return ouiLookupResult{Vendor: "H3C / 交换网络", Brand: "switch", DeviceType: "router"}
	case strings.Contains(low, "synology"):
		return ouiLookupResult{Vendor: "Synology 群晖", Brand: "synology", DeviceType: "server"}
	case strings.Contains(low, "qnap"):
		return ouiLookupResult{Vendor: "QNAP 威联通", Brand: "qnap", DeviceType: "server"}
	case strings.Contains(low, "sony interactive") || strings.Contains(low, "sony computer"):
		return ouiLookupResult{Vendor: "Sony PlayStation", Brand: "playstation", DeviceType: "game"}
	case strings.Contains(low, "nintendo"):
		return ouiLookupResult{Vendor: "Nintendo", Brand: "nintendo", DeviceType: "game"}
	case strings.Contains(low, "microsoft"):
		return ouiLookupResult{Vendor: "Microsoft", Brand: "windows", DeviceType: "laptop"}
	case strings.Contains(low, "asustek") || strings.HasPrefix(low, "asus "):
		return ouiLookupResult{Vendor: "ASUS 华硕", Brand: "asus", DeviceType: "router"}
	case strings.Contains(low, "tp-link"):
		return ouiLookupResult{Vendor: "TP-Link", Brand: "tplink", DeviceType: "router"}
	case strings.Contains(low, "ubiquiti"):
		return ouiLookupResult{Vendor: "Ubiquiti", Brand: "ubiquiti", DeviceType: "router"}
	case strings.Contains(low, "raspberry pi"):
		return ouiLookupResult{Vendor: "Raspberry Pi", Brand: "raspberry", DeviceType: "server"}
	case strings.Contains(low, "espressif"):
		return ouiLookupResult{Vendor: "Espressif IoT", Brand: "iot", DeviceType: "iot"}
	case strings.Contains(low, "tuya"):
		return ouiLookupResult{Vendor: "涂鸦 IoT", Brand: "iot", DeviceType: "iot"}
	case strings.Contains(low, "lumi united"):
		return ouiLookupResult{Vendor: "Aqara 绿米", Brand: "iot", DeviceType: "iot"}
	case strings.Contains(low, "hikvision"):
		return ouiLookupResult{Vendor: "海康威视", Brand: "iot", DeviceType: "iot"}
	case strings.Contains(low, "nvidia"):
		return ouiLookupResult{Vendor: "NVIDIA", Brand: "nvidia", DeviceType: "tv"}
	case strings.Contains(low, "roku"):
		return ouiLookupResult{Vendor: "Roku", Brand: "tv", DeviceType: "tv"}
	case strings.Contains(low, "sonos"):
		return ouiLookupResult{Vendor: "Sonos", Brand: "iot", DeviceType: "iot"}
	case strings.Contains(low, "intel"):
		return ouiLookupResult{Vendor: "Intel", Brand: "intel", DeviceType: "laptop"}
	case strings.Contains(low, "toshiba") || strings.Contains(low, "dynabook"):
		return ouiLookupResult{Vendor: "Toshiba", Brand: "laptop", DeviceType: "laptop"}
	case strings.Contains(low, "dell"):
		return ouiLookupResult{Vendor: "Dell", Brand: "dell", DeviceType: "laptop"}
	case strings.Contains(low, "lenovo"):
		return ouiLookupResult{Vendor: "Lenovo 联想", Brand: "lenovo", DeviceType: "laptop"}
	case strings.Contains(low, "hewlett packard") || strings.HasPrefix(low, "hp inc"):
		return ouiLookupResult{Vendor: "HP", Brand: "laptop", DeviceType: "laptop"}
	case strings.Contains(low, "realtek"):
		return ouiLookupResult{Vendor: "Realtek", Brand: "laptop", DeviceType: "laptop"}
	case strings.Contains(low, "parallels"):
		return ouiLookupResult{Vendor: "Parallels", Brand: "server", DeviceType: "server"}
	case strings.Contains(low, "cadmus") || strings.Contains(low, "pcs computer"):
		return ouiLookupResult{Vendor: "VirtualBox", Brand: "server", DeviceType: "server"}
	case strings.Contains(low, "xensource"):
		return ouiLookupResult{Vendor: "Xen / PVE", Brand: "proxmox", DeviceType: "server"}
	default:
		return ouiLookupResult{Vendor: shortenIEEEOrg(rawOrg), Brand: "", DeviceType: "device"}
	}
}

func shortenIEEEOrg(raw string) string {
	s := strings.TrimSpace(raw)
	for _, suf := range []string{
		", Inc.", " Inc.", ", Inc", " Inc",
		", Ltd.", " Ltd.", ", Ltd", " Ltd",
		" Co., Ltd.", " Co.,Ltd.", " Co., Ltd", " Co.,Ltd",
		" Corporation", " Corporate", " Corp.", " Corp",
		" Technologies", " Technology", " Electronics",
		" International", " Communications", " Limited",
		" GmbH", " S.A.", " LLC",
	} {
		if idx := strings.Index(strings.ToLower(s), strings.ToLower(suf)); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	s = strings.TrimRight(s, ",. ")
	if len(s) > 28 {
		s = strings.TrimSpace(s[:28])
	}
	return s
}

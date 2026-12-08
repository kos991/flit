package trace

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestIsRandomMACAndLookupOUI(t *testing.T) {
	if !IsRandomMAC("ae:75:7f:7d:dd:69") {
		t.Fatal("expected ae:75:7f:7d:dd:69 to be detected as random private MAC")
	}
	if !IsRandomMAC("42:3a:77:fb:50:03") {
		t.Fatal("expected 42:3a:77:fb:50:03 to be detected as random private MAC")
	}
	if IsRandomMAC("00:0c:29:34:b7:3f") {
		t.Fatal("00:0c:29:34:b7:3f is VMware universal MAC, not random")
	}
	if IsRandomMAC("78:7b:8a:da:7b:63") {
		t.Fatal("78:7b:8a:da:7b:63 is Apple universal MAC, not random")
	}

	if v, dt := LookupOUI("00:0c:29:34:b7:3f"); v != "VMware" || dt != "server" {
		t.Fatalf("unexpected VMware OUI lookup: vendor=%q type=%q", v, dt)
	}
	if v, _ := LookupOUI("78:7b:8a:da:7b:63"); v != "Apple" {
		t.Fatalf("expected Apple for 78:7b:8a, got %q", v)
	}
	if v, _ := LookupOUI("14:20:5e:02:a8:62"); v != "Apple" {
		t.Fatalf("expected Apple for 14:20:5e, got %q", v)
	}
	if r := LookupOUIDetail("a0:9a:0c:13:50:ac"); r.Vendor != "荣耀 Honor" || r.Brand != "honor" {
		t.Fatalf("expected Honor for a0:9a:0c, got %+v", r)
	}
	if r := LookupOUIDetail("e4:96:52:24:11:09"); r.Vendor != "vivo" || r.Brand != "vivo" {
		t.Fatalf("expected vivo for e4:96:52, got %+v", r)
	}
	if r := LookupOUIDetail("7c:1e:06:82:c5:a0"); r.Vendor != "H3C / 交换网络" || r.Brand != "switch" {
		t.Fatalf("expected H3C switch for 7c:1e:06, got %+v", r)
	}
	if r := LookupOUIDetail("68:45:f1:30:a6:7a"); r.Vendor != "Toshiba" {
		t.Fatalf("expected Toshiba for 68:45:f1, got %+v", r)
	}
	if r := LookupOUIDetail("18:93:41:7d:1a:09"); r.Vendor != "Intel" || r.Brand != "intel" {
		t.Fatalf("expected Intel for 18:93:41, got %+v", r)
	}
	if v, dt := LookupOUI("52:54:00:12:34:56"); v != "QEMU / KVM" || dt != "server" {
		t.Fatalf("expected QEMU / KVM for 52:54:00, got %q/%q", v, dt)
	}
	if v, _ := LookupOUI("ae:75:7f:7d:dd:69"); v != "" {
		t.Fatalf("expected empty vendor for random MAC, got %q", v)
	}
}

func TestClassifyDomainsAndFusion(t *testing.T) {
	iosProf := classifyDomains([]string{
		"gateway.icloud.com.",
		"gspe1-ssl.ls.apple.com",
		"captive.apple.com",
	})
	if iosProf.Vendor != "Apple" || iosProf.DeviceType != "phone" || iosProf.Score < 5 {
		t.Fatalf("unexpected iOS profile: %+v", iosProf)
	}

	macProf := classifyDomains([]string{
		"gateway.icloud.com",
		"swscan.apple.com",
		"osxapps.itunes.apple.com",
	})
	if macProf.Vendor != "Apple" || macProf.OS != "macOS" || macProf.DeviceType != "laptop" {
		t.Fatalf("unexpected macOS profile: %+v", macProf)
	}

	winProf := classifyDomains([]string{
		"msftconnecttest.com",
		"settings-win.data.microsoft.com",
	})
	if winProf.Vendor != "Microsoft" || winProf.OS != "Windows" || winProf.DeviceType != "laptop" {
		t.Fatalf("unexpected Windows profile: %+v", winProf)
	}

	miProf := classifyDomains([]string{
		"connectivitycheck.gstatic.com",
		"xmpush.xiaomi.com",
		"api.miui.com",
	})
	if miProf.Vendor != "小米" || miProf.DeviceType != "phone" {
		t.Fatalf("unexpected Xiaomi profile: %+v", miProf)
	}

	// Fuse random-MAC Apple iPhone discovered via mDNS + DNS
	dev := fuseDeviceFingerprint(Device{IP: "192.168.8.22", MAC: "ae:75:7f:7d:dd:69"}, fingerprintInputs{
		MDNS: mdnsHostInfo{
			Hostname: "iPhone-16.local",
			Model:    "iPhone17,1",
		},
		DNS: iosProf,
	})
	if dev.Brand != "apple" || !dev.RandomMAC || dev.Model != "iPhone 16 Pro" || dev.DeviceType != "phone" || dev.Confidence != "high" {
		t.Fatalf("unexpected fused iPhone device: %+v", dev)
	}

	// Fuse VMware VM running Debian (SSH banner)
	vmDebian := fuseDeviceFingerprint(Device{IP: "192.168.8.8", MAC: "00:0c:29:5d:a6:86"}, fingerprintInputs{
		ServiceHint: parseSSHBanner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u7"),
	})
	if vmDebian.Brand != "debian" || vmDebian.DisplayName != "Debian" || vmDebian.OS != "Debian Linux" {
		t.Fatalf("unexpected VMware Debian fusion: %+v", vmDebian)
	}

	// Fuse random-MAC iPhone via :62078 lockdownd
	ios62078 := fuseDeviceFingerprint(Device{IP: "192.168.8.22", MAC: "ae:75:7f:7d:dd:69"}, fingerprintInputs{
		ServiceHint: hostServiceHint{
			Brand:      "apple",
			Vendor:     "Apple",
			Model:      "iPhone / iPad",
			OS:         "iOS / iPadOS",
			DeviceType: "phone",
			Evidence:   "Apple lockdownd (:62078)",
		},
	})
	if ios62078.Brand != "apple" || ios62078.DeviceType != "phone" || ios62078.DisplayName != "Apple iPhone / iPad" {
		t.Fatalf("unexpected :62078 iOS fusion: %+v", ios62078)
	}

	// Fuse Comware switch via :22 banner
	sw := fuseDeviceFingerprint(Device{IP: "192.168.0.248", MAC: "7c:1e:06:82:c5:a0"}, fingerprintInputs{
		ServiceHint: parseSSHBanner("SSH-1.99-Comware-5.20"),
	})
	if sw.Brand != "switch" || sw.DisplayName != "Comware 交换机" {
		t.Fatalf("unexpected Comware switch fusion: %+v", sw)
	}

	// Fuse Apple .cn iCloud DNS
	cnApple := classifyDomains([]string{"gateway.icloud.com.cn", "mesu.apple.com"})
	if cnApple.Vendor != "Apple" || cnApple.Score < 5 {
		t.Fatalf("expected Apple for .cn iCloud, got %+v", cnApple)
	}

	// Fuse default gateway VMware VM running RouterOS CHR
	gwRos := fuseDeviceFingerprint(Device{IP: "192.168.8.1", MAC: "00:0c:29:34:b7:3f"}, fingerprintInputs{
		DefaultGW: "192.168.8.1",
		PTR:       "aaa",
		GatewayHint: gatewayRouterHint{
			Brand:    "mikrotik",
			Vendor:   "MikroTik",
			Model:    "RouterOS",
			OS:       "RouterOS",
			Evidence: "主路由 · MikroTik WinBox (:8291)",
		},
	})
	if gwRos.Brand != "mikrotik" || gwRos.DeviceType != "router" || gwRos.DisplayName != "RouterOS CHR" {
		t.Fatalf("unexpected fused RouterOS CHR device: %+v", gwRos)
	}

	// Fuse default gateway VMware VM without OS hint
	gw := fuseDeviceFingerprint(Device{IP: "192.168.8.1", MAC: "00:0c:29:34:b7:3f"}, fingerprintInputs{
		DefaultGW: "192.168.8.1",
	})
	if gw.Brand != "vmware" || gw.DeviceType != "router" || gw.DisplayName != "主路由 (VMware)" {
		t.Fatalf("unexpected fused gateway device: %+v", gw)
	}
}

func TestOxiDNSBehaviorAndAliasPersistence(t *testing.T) {
	oxiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/plugins/recorder/records" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"records": []map[string]any{
				{
					"client_ip": "192.168.8.22",
					"questions_json": []map[string]string{
						{"name": "gateway.icloud.com."},
						{"name": "gspe1-ssl.ls.apple.com."},
					},
				},
				{
					"client_ip": "192.168.8.8",
					"questions_json": []map[string]string{
						{"name": "msftconnecttest.com."},
						{"name": "settings-win.data.microsoft.com."},
					},
				},
			},
		})
	}))
	defer oxiSrv.Close()

	dataDir := t.TempDir()
	h := New(Config{
		DataDir:   dataDir,
		OxiDNSAPI: oxiSrv.URL,
		RunCommand: func(ctx context.Context, name string, args []string, stdin []byte) CmdResult {
			if name == "ip" && len(args) >= 2 && args[1] == "route" {
				return CmdResult{Stdout: []byte("default via 192.168.8.1 dev ens192\n")}
			}
			return CmdResult{}
		},
	})

	prof := h.probeOxiDNSBehavior(context.Background())
	if prof["192.168.8.22"].Vendor != "Apple" {
		t.Fatalf("expected Apple from OxiDNS mock, got %+v", prof["192.168.8.22"])
	}
	if prof["192.168.8.8"].OS != "Windows" {
		t.Fatalf("expected Windows from OxiDNS mock, got %+v", prof["192.168.8.8"])
	}

	// Save & reload alias via HTTP handler
	body, _ := json.Marshal(map[string]string{
		"mac":   "ae:75:7f:7d:dd:69",
		"ip":    "192.168.8.22",
		"alias": "主卧 iPhone",
	})
	req := httptest.NewRequest(http.MethodPut, "/sys/trace/devices/alias", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.handleDeviceAlias(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias save, got %d: %s", rec.Code, rec.Body.String())
	}

	aliases := h.loadDeviceAliases()
	if got := aliases["ae:75:7f:7d:dd:69"].Alias; got != "主卧 iPhone" {
		t.Fatalf("expected persisted alias '主卧 iPhone', got %q", got)
	}

	// Clear alias
	delBody, _ := json.Marshal(map[string]string{
		"mac":   "ae:75:7f:7d:dd:69",
		"alias": "",
	})
	req2 := httptest.NewRequest(http.MethodPut, "/sys/trace/devices/alias", bytes.NewReader(delBody))
	rec2 := httptest.NewRecorder()
	h.handleDeviceAlias(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on alias clear, got %d", rec2.Code)
	}
	if got := h.loadDeviceAliases()["ae:75:7f:7d:dd:69"].Alias; got != "" {
		t.Fatalf("expected cleared alias, got %q", got)
	}
}

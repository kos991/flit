package sysapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"honkd/internal/auth"
	"honkd/internal/netbird"
	"honkd/internal/sysapi"
)

func TestNetbirdEndpoints(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer test-token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    lan_interface: ens192\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "30-routing.dae"), []byte("routing {\n    fallback: Proxy\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	wt0Up := false
	nbMgr := netbird.NewManager(netbird.ManagerOptions{
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		SystemdDir:     filepath.Join(base, "systemd"),
		LogDir:         filepath.Join(base, "log"),
		HonkServiceMgr: &stubHonkSvc{},
		LookPath:       func(string) (string, error) { return "/usr/bin/netbird", nil },
		ServiceActive:  func(context.Context, string) bool { return true },
		IfaceExists:    func(name string) bool { return name == "wt0" && wt0Up },
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if filepath.Base(name) == "netbird" && len(args) > 0 {
				switch args[0] {
				case "up":
					wt0Up = true
				case "down":
					wt0Up = false
				case "status":
					if wt0Up {
						return []byte(`{"daemonVersion":"0.84.1","daemonStatus":"Connected","management":{"url":"https://nb.test.lan","connected":true},"netbirdIp":"100.88.1.5/16","peers":{"total":1,"connected":1,"details":[{"fqdn":"peer.test","netbirdIp":"100.88.1.6","status":"Connected","connectionType":"P2P","latency":5000000}]}}`), nil
					}
					return []byte(`{"daemonVersion":"0.84.1","daemonStatus":"NeedsLogin","management":{"url":"","connected":false},"netbirdIp":"","peers":{"total":0,"connected":0,"details":[]}}`), nil
				}
			}
			return nil, nil
		},
	})

	h := sysapi.New(sysapi.Config{
		Upstream:   upstream.URL,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		Verifier:   auth.NewVerifier(upstream.URL, 5*time.Second),
		NetbirdMgr: nbMgr,
	})
	mux := http.NewServeMux()
	h.Register(mux)

	// Unauthenticated request must fail.
	reqUnauth := httptest.NewRequest(http.MethodGet, "/sys/netbird", nil)
	recUnauth := httptest.NewRecorder()
	mux.ServeHTTP(recUnauth, reqUnauth)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 unauthenticated, got %d", recUnauth.Code)
	}

	// Authenticated GET /sys/netbird
	reqGet := httptest.NewRequest(http.MethodGet, "/sys/netbird", nil)
	reqGet.Header.Set("Authorization", "Bearer test-token")
	recGet := httptest.NewRecorder()
	mux.ServeHTTP(recGet, reqGet)
	if recGet.Code != http.StatusOK {
		t.Fatalf("expected 200 GET /sys/netbird, got %d: %s", recGet.Code, recGet.Body.String())
	}

	// Authenticated POST /sys/netbird/install (idempotent when already installed)
	reqInstall := httptest.NewRequest(http.MethodPost, "/sys/netbird/install", nil)
	reqInstall.Header.Set("Authorization", "Bearer test-token")
	recInstall := httptest.NewRecorder()
	mux.ServeHTTP(recInstall, reqInstall)
	if recInstall.Code != http.StatusOK {
		t.Fatalf("expected 200 POST /sys/netbird/install, got %d: %s", recInstall.Code, recInstall.Body.String())
	}

	// Authenticated POST /sys/netbird/up
	upBody := []byte(`{"management_url":"https://nb.test.lan","setup_key":"KEY-123","hostname":"gw-142","proxy_wt0":true,"disable_dns":true,"auto_routing_bypass":true}`)
	reqUp := httptest.NewRequest(http.MethodPost, "/sys/netbird/up", bytes.NewReader(upBody))
	reqUp.Header.Set("Authorization", "Bearer test-token")
	recUp := httptest.NewRecorder()
	mux.ServeHTTP(recUp, reqUp)
	if recUp.Code != http.StatusOK {
		t.Fatalf("expected 200 POST /sys/netbird/up, got %d: %s", recUp.Code, recUp.Body.String())
	}
	var st netbird.StatusResponse
	if err := json.Unmarshal(recUp.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Connected || !st.Wt0InLan || st.PeersConnected != 1 {
		t.Fatalf("unexpected up status: %+v", st)
	}

	// Invalid management URL must return 400
	badBody := []byte(`{"management_url":"ftp://invalid.host"}`)
	reqBad := httptest.NewRequest(http.MethodPost, "/sys/netbird/config", bytes.NewReader(badBody))
	reqBad.Header.Set("Authorization", "Bearer test-token")
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid management_url, got %d", recBad.Code)
	}

	// Authenticated POST /sys/netbird/down
	reqDown := httptest.NewRequest(http.MethodPost, "/sys/netbird/down", nil)
	reqDown.Header.Set("Authorization", "Bearer test-token")
	recDown := httptest.NewRecorder()
	mux.ServeHTTP(recDown, reqDown)
	if recDown.Code != http.StatusOK {
		t.Fatalf("expected 200 POST /sys/netbird/down, got %d", recDown.Code)
	}
}

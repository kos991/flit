package sysapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"honkd/internal/auth"
	"honkd/internal/doctor"
	"honkd/internal/network"
	"honkd/internal/sysapi"
)

func setupNetworkTestServer(t *testing.T, activeBackend string) (*httptest.Server, string, *network.Manager) {
	t.Helper()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" {
			if r.Header.Get("Authorization") != "Bearer "+testValidToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0-test"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(upstream.Close)

	root := t.TempDir()
	cfgDir := filepath.Join(root, "etc", "honk")
	dataDir := filepath.Join(root, "var", "lib", "honk")
	ifPath := filepath.Join(root, "etc", "network", "interfaces")
	_ = os.MkdirAll(cfgDir, 0o755)
	_ = os.MkdirAll(filepath.Dir(ifPath), 0o755)
	_ = os.WriteFile(filepath.Join(cfgDir, "config.dae"), []byte("global {\n    lan_interface: ens192\n}\n"), 0o600)

	if activeBackend == "ifupdown" {
		content := "auto lo\niface lo inet loopback\n\nauto ens192\niface ens192 inet static\n    address 192.168.8.41/24\n    gateway 192.168.8.2\n    dns-nameservers 127.0.0.1\n"
		_ = os.WriteFile(ifPath, []byte(content), 0o644)
	}

	mgr := network.NewManager(network.ManagerOptions{
		InterfacesPath:    ifPath,
		NetplanDir:        filepath.Join(root, "etc", "netplan"),
		SystemdNetworkDir: filepath.Join(root, "etc", "systemd", "network"),
		SystemdDir:        filepath.Join(root, "etc", "systemd", "system"),
		ConfigDir:         cfgDir,
		DataDir:           dataDir,
		HonkServiceMgr:    &stubHonkSvc{},
		ApplyDelay:        -1,
		RollbackTimeout:   60 * time.Second,
		LookPath:          func(name string) (string, error) { return "/usr/bin/" + name, nil },
		ListInterfaces: func() ([]doctor.InterfaceInfo, error) {
			return []doctor.InterfaceInfo{
				{Name: "ens192", Up: true, IPv4: []string{"192.168.8.41/24"}},
			}, nil
		},
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) >= 2 && args[0] == "is-active" {
				unit := args[1]
				if (activeBackend == "ifupdown" && unit == "networking") ||
					(activeBackend == "networkmanager" && unit == "NetworkManager") {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("inactive")
			}
			if name == "ip" && len(args) >= 4 && args[1] == "-o" && args[2] == "addr" {
				return []byte("2: ens192    inet 192.168.8.41/24 scope global ens192\n"), nil
			}
			if name == "ip" && len(args) >= 4 && args[1] == "route" && args[2] == "show" {
				return []byte("default via 192.168.8.2 dev ens192\n"), nil
			}
			return nil, nil
		},
	})

	mux := http.NewServeMux()
	h := sysapi.New(sysapi.Config{
		Upstream:   upstream.URL,
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		Verifier:   auth.NewVerifier(upstream.URL, 10*time.Second),
		NetworkMgr: mgr,
	})
	h.Register(mux)

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts, ifPath, mgr
}

func doNetReq(t *testing.T, method, url, token, body string) *http.Response {
	t.Helper()
	var buf *bytes.Buffer
	if body != "" {
		buf = bytes.NewBufferString(body)
	} else {
		buf = &bytes.Buffer{}
	}
	req, err := http.NewRequest(method, url, buf)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func assertErrorCode(t *testing.T, resp *http.Response, wantStatus int, wantCode string) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("status = %d, want %d", resp.StatusCode, wantStatus)
	}
	var payload struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode error JSON: %v", err)
	}
	if payload.Error.Code != wantCode {
		t.Fatalf("error.code = %q, want %q", payload.Error.Code, wantCode)
	}
}

func TestSysNetworkEndpointsLifecycle(t *testing.T) {
	ts, _, _ := setupNetworkTestServer(t, "ifupdown")

	// Auth checks on protected routes
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/sys/network"},
		{http.MethodPost, "/sys/network/apply"},
		{http.MethodPost, "/sys/network/rollback"},
	} {
		resp := doNetReq(t, tc.method, ts.URL+tc.path, "", "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without token = %d, want 401", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Confirm without Bearer and without nonce -> 401
	resp := doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", "", `{}`)
	assertErrorCode(t, resp, http.StatusUnauthorized, "unauthorized")

	// Confirm with nonce when no pending -> 409 no_pending
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", "", `{"nonce":"abc"}`)
	assertErrorCode(t, resp, http.StatusConflict, "no_pending")

	// Confirm with Bearer when no pending -> 409 no_pending
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", testValidToken, "")
	assertErrorCode(t, resp, http.StatusConflict, "no_pending")

	// Rollback when no pending -> 409 no_pending
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/rollback", testValidToken, "")
	assertErrorCode(t, resp, http.StatusConflict, "no_pending")

	// GET /sys/network
	resp = doNetReq(t, http.MethodGet, ts.URL+"/sys/network", testValidToken, "")
	var st network.Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Backend != "ifupdown" || !st.Supported || st.Interface != "ens192" || st.Address != "192.168.8.41/24" {
		t.Fatalf("unexpected GET /sys/network: code=%d st=%+v", resp.StatusCode, st)
	}

	// Apply invalid_network -> 400
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.0/24","gateway":"192.168.8.2"}`)
	assertErrorCode(t, resp, http.StatusBadRequest, "invalid_network")

	// Apply no_change -> 400
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.41/24","gateway":"192.168.8.2"}`)
	assertErrorCode(t, resp, http.StatusBadRequest, "no_change")

	// Apply dry_run -> 200
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.50/24","gateway":"192.168.8.2","dry_run":true}`)
	var dryRes network.ApplyResult
	if err := json.NewDecoder(resp.Body).Decode(&dryRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !dryRes.OK || !dryRes.DryRun || !strings.Contains(dryRes.After, "192.168.8.50/24") {
		t.Fatalf("unexpected dry_run response: code=%d res=%+v", resp.StatusCode, dryRes)
	}

	// Apply live -> 200 with confirm_nonce
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.50/24","gateway":"192.168.8.2"}`)
	var applyRes network.ApplyResult
	if err := json.NewDecoder(resp.Body).Decode(&applyRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !applyRes.OK || applyRes.ConfirmNonce == "" || applyRes.Pending == nil {
		t.Fatalf("unexpected live apply response: code=%d res=%+v", resp.StatusCode, applyRes)
	}

	// Second apply while pending -> 409 network_pending
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.51/24","gateway":"192.168.8.2"}`)
	assertErrorCode(t, resp, http.StatusConflict, "network_pending")

	// GET /sys/network returns pending without leaking nonce
	resp = doNetReq(t, http.MethodGet, ts.URL+"/sys/network", testValidToken, "")
	var rawMap map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&rawMap); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	rawBytes, _ := json.Marshal(rawMap)
	if strings.Contains(string(rawBytes), applyRes.ConfirmNonce) || rawMap["pending"] == nil {
		t.Fatalf("GET /sys/network must include pending and never leak nonce: %s", string(rawBytes))
	}

	// Confirm with wrong nonce -> 401
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", "", `{"nonce":"wrong-nonce"}`)
	assertErrorCode(t, resp, http.StatusUnauthorized, "unauthorized")

	// Confirm with valid nonce (no Bearer token) -> 200
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", "", `{"nonce":"`+applyRes.ConfirmNonce+`"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm with valid nonce = %d, want 200", resp.StatusCode)
	}

	// Apply again and confirm via Bearer token without body -> 200
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.52/24","gateway":"192.168.8.2"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer-confirm apply = %d, want 200", resp.StatusCode)
	}
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", testValidToken, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirm with Bearer = %d, want 200", resp.StatusCode)
	}

	// MethodNotAllowed (405) checks
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/sys/network"},
		{http.MethodGet, "/sys/network/apply"},
		{http.MethodGet, "/sys/network/confirm"},
		{http.MethodGet, "/sys/network/rollback"},
	} {
		resp = doNetReq(t, tc.method, ts.URL+tc.path, testValidToken, "")
		assertErrorCode(t, resp, http.StatusMethodNotAllowed, "method_not_allowed")
	}

	// Invalid JSON body -> 400 invalid_json
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{bad`)
	assertErrorCode(t, resp, http.StatusBadRequest, "invalid_json")
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/confirm", testValidToken, `{bad`)
	assertErrorCode(t, resp, http.StatusBadRequest, "invalid_json")

	// Apply again and test POST /sys/network/rollback -> 200
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.55/24","gateway":"192.168.8.2"}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second apply = %d, want 200", resp.StatusCode)
	}
	resp = doNetReq(t, http.MethodPost, ts.URL+"/sys/network/rollback", testValidToken, "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rollback = %d, want 200", resp.StatusCode)
	}
}

func TestSysNetworkBackendUnsupported(t *testing.T) {
	ts, _, _ := setupNetworkTestServer(t, "networkmanager")

	resp := doNetReq(t, http.MethodPost, ts.URL+"/sys/network/apply", testValidToken, `{"address":"192.168.8.50/24","gateway":"192.168.8.2"}`)
	assertErrorCode(t, resp, http.StatusNotImplemented, "backend_unsupported")
}

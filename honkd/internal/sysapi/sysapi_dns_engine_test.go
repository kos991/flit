package sysapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"honkd/internal/auth"
	"honkd/internal/mosdns"
	"honkd/internal/service"
	"honkd/internal/sysapi"
	"honkd/internal/tune"
)

type stubHonkSvc struct {
	mu      sync.Mutex
	actions []string
}

func (s *stubHonkSvc) Do(_ context.Context, action string) (service.ActionResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.actions = append(s.actions, action)
	return service.ActionResult{Action: action, OK: true}, nil
}

func TestDNSEngineEndpoints(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" {
			if r.Header.Get("Authorization") != "Bearer test-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0"}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer upstream.Close()

	// Mock mosdns HTTP API for /plugins/*/flush
	flushAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("flushed"))
	}))
	defer flushAPI.Close()
	apiAddr := strings.TrimPrefix(flushAPI.URL, "http://")

	// Mock local UDP DNS server for warmup
	udpSrv, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udpSrv.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, rerr := udpSrv.ReadFrom(buf)
			if rerr != nil {
				return
			}
			if n < 12 {
				continue
			}
			resp := make([]byte, n+16)
			copy(resp, buf[:n])
			binary.BigEndian.PutUint16(resp[2:4], 0x8180)
			binary.BigEndian.PutUint16(resp[6:8], 1)
			copy(resp[n:], []byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 1, 1, 1})
			_, _ = udpSrv.WriteTo(resp, addr)
		}
	}()

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")
	binPath := filepath.Join(base, "usr", "local", "bin", "mosdns")
	systemdDir := filepath.Join(base, "etc", "systemd", "system")

	if err := os.MkdirAll(filepath.Dir(binPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho v5.3.4\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(cfgDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	origDAE := "dns {\n    upstream {\n        alidns: 'udp://223.5.5.5:53'\n        googledns: 'tcp+udp://8.8.8.8:53'\n    }\n    routing {\n        request {\n            qname(geosite:cn) -> alidns\n            fallback: googledns\n        }\n    }\n}\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.d", "40-dns.dae"), []byte(origDAE), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	active := false
	mgr := mosdns.NewManager(mosdns.ManagerOptions{
		ConfigDir:      cfgDir,
		DataDir:        dataDir,
		BinaryPath:     binPath,
		SystemdDir:     systemdDir,
		WarmupTarget:   udpSrv.LocalAddr().String(),
		WarmupTimeout:  2 * time.Second,
		HonkServiceMgr: &stubHonkSvc{},
		LookPath:       func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			if name == binPath {
				return []byte("v5.3.4\n"), nil
			}
			if name == "systemctl" && len(args) > 0 {
				switch args[0] {
				case "show":
					if active {
						return []byte("ActiveState=active\n"), nil
					}
					return []byte("ActiveState=inactive\n"), nil
				case "enable":
					if len(args) > 1 && args[1] == "--now" {
						active = true
					}
				case "restart":
					active = true
				case "disable":
					active = false
				}
			}
			return nil, nil
		},
	})

	mux := http.NewServeMux()
	h := sysapi.New(sysapi.Config{
		Upstream:  upstream.URL,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
		Verifier:  auth.NewVerifier(upstream.URL, 10*time.Second),
		MosdnsMgr: mgr,
	})
	h.Register(mux)

	ts := httptest.NewServer(mux)
	defer ts.Close()

	doReq := func(method, path, token, body string) *http.Response {
		t.Helper()
		var bodyReader *bytes.Buffer
		if body != "" {
			bodyReader = bytes.NewBufferString(body)
		} else {
			bodyReader = &bytes.Buffer{}
		}
		req, err := http.NewRequest(method, ts.URL+path, bodyReader)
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

	// 1. Unauthorized requests must return 401
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/sys/dns-engine"},
		{http.MethodPost, "/sys/dns-engine/enable"},
		{http.MethodPost, "/sys/dns-engine/disable"},
		{http.MethodPost, "/sys/dns-engine/config"},
		{http.MethodPost, "/sys/dns-engine/flush"},
		{http.MethodPost, "/sys/dns-engine/warmup"},
		{http.MethodPost, "/sys/dns-engine/update-cn-ip"},
		{http.MethodGet, "/sys/dns-engine/audit"},
		{http.MethodGet, "/sys/dns-engine/rules"},
		{http.MethodPost, "/sys/dns-engine/rules"},
		{http.MethodPost, "/sys/dns-engine/learned/clear"},
		{http.MethodPost, "/sys/tune/extras"},
	} {
		resp := doReq(tc.method, tc.path, "", "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s %s without token = %d, want 401", tc.method, tc.path, resp.StatusCode)
		}
	}

	// 2. GET /sys/dns-engine
	resp := doReq(http.MethodGet, "/sys/dns-engine", "test-token", "")
	var st mosdns.Status
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Enabled || !st.Installed {
		t.Fatalf("unexpected initial status: code=%d st=%+v", resp.StatusCode, st)
	}

	// 3. POST /sys/dns-engine/enable
	resp = doReq(http.MethodPost, "/sys/dns-engine/enable", "test-token", `{"api_addr":"`+apiAddr+`"}`)
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !st.Enabled || !st.HonkLinked || !st.ServiceActive {
		t.Fatalf("unexpected status after enable: code=%d st=%+v", resp.StatusCode, st)
	}

	// 4. POST /sys/dns-engine/config (invalid -> 400, valid -> 200)
	resp = doReq(http.MethodPost, "/sys/dns-engine/config", "test-token", `{"cn_port":5353,"remote_port":5353}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid config, got %d", resp.StatusCode)
	}

	resp = doReq(http.MethodPost, "/sys/dns-engine/config", "test-token", `{"cn_port":5363,"remote_port":5364}`)
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Config.CNPort != 5363 || st.Config.RemotePort != 5364 {
		t.Fatalf("unexpected status after config update: code=%d st=%+v", resp.StatusCode, st)
	}

	// 5. POST /sys/dns-engine/flush
	resp = doReq(http.MethodPost, "/sys/dns-engine/flush", "test-token", "")
	var flushResp struct {
		OK      bool     `json:"ok"`
		Flushed []string `json:"flushed"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&flushResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !flushResp.OK || len(flushResp.Flushed) != 2 {
		t.Fatalf("unexpected flush response: code=%d body=%+v", resp.StatusCode, flushResp)
	}

	// 6. POST /sys/dns-engine/warmup
	resp = doReq(http.MethodPost, "/sys/dns-engine/warmup", "test-token", `{"packs":["github"],"custom_domains":["example.com"]}`)
	var warmupResp mosdns.WarmupResult
	if err := json.NewDecoder(resp.Body).Decode(&warmupResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || warmupResp.Total != 7 || warmupResp.Succeeded != 7 {
		t.Fatalf("unexpected warmup response: code=%d body=%+v", resp.StatusCode, warmupResp)
	}

	// 7. GET /sys/dns-engine/audit, GET|POST /sys/dns-engine/rules, POST /sys/dns-engine/learned/clear
	resp = doReq(http.MethodGet, "/sys/dns-engine/audit?limit=20&hours=24", "test-token", "")
	var auditResp mosdns.QueryAuditResult
	if err := json.NewDecoder(resp.Body).Decode(&auditResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || auditResp.Available {
		t.Fatalf("unexpected audit response without query.db: code=%d body=%+v", resp.StatusCode, auditResp)
	}

	resp = doReq(http.MethodPost, "/sys/dns-engine/rules", "test-token", `{}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty rules POST, got %d", resp.StatusCode)
	}

	resp = doReq(http.MethodPost, "/sys/dns-engine/rules", "test-token", `{"adguard_custom":"||ads.example.com^\n","custom_allow":"domain:ok.example.com\n"}`)
	var rulesResp mosdns.RulesPayload
	if err := json.NewDecoder(resp.Body).Decode(&rulesResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rulesResp.AdguardCustomCount != 1 || rulesResp.CustomAllowCount != 1 {
		t.Fatalf("unexpected rules save response: code=%d body=%+v", resp.StatusCode, rulesResp)
	}

	resp = doReq(http.MethodGet, "/sys/dns-engine/rules", "test-token", "")
	if err := json.NewDecoder(resp.Body).Decode(&rulesResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rulesResp.AdguardCustomCount != 1 || rulesResp.CustomAllowCount != 1 {
		t.Fatalf("unexpected rules get response: code=%d body=%+v", resp.StatusCode, rulesResp)
	}

	resp = doReq(http.MethodPost, "/sys/dns-engine/learned/clear", "test-token", "")
	if err := json.NewDecoder(resp.Body).Decode(&rulesResp); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || rulesResp.LearnedCNCount != 0 {
		t.Fatalf("unexpected learned clear response: code=%d body=%+v", resp.StatusCode, rulesResp)
	}

	// 8. POST /sys/dns-engine/disable
	resp = doReq(http.MethodPost, "/sys/dns-engine/disable", "test-token", "")
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Enabled || st.HonkLinked || st.ServiceActive {
		t.Fatalf("unexpected status after disable: code=%d st=%+v", resp.StatusCode, st)
	}
}

func TestDNSEngineUpdateCNIPAndTuneExtrasEndpoints(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/version" && r.Header.Get("Authorization") == "Bearer test-token" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"1.0.0"}}`))
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	var listBuf strings.Builder
	for i := 0; i < 110; i++ {
		fmt.Fprintf(&listBuf, "2.%d.%d.0/24\n", (i/250)+1, (i%250)+1)
	}
	listBytes := []byte(listBuf.String())
	sum := sha256.Sum256(listBytes)
	listSHA := hex.EncodeToString(sum[:])

	cnIPSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/IPchnroute.sha256sum":
			_, _ = w.Write([]byte(listSHA + "  IPchnroute\n"))
		case "/IPchnroute":
			_, _ = w.Write(listBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer cnIPSrv.Close()

	base := t.TempDir()
	cfgDir := filepath.Join(base, "etc", "honk")
	dataDir := filepath.Join(base, "var", "lib", "honk")

	mgr := mosdns.NewManager(mosdns.ManagerOptions{
		ConfigDir:  cfgDir,
		DataDir:    dataDir,
		HTTPClient: cnIPSrv.Client(),
		LookPath:   func(string) (string, error) { return "/usr/bin/systemctl", nil },
		Runner: func(_ context.Context, name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) > 0 && args[0] == "show" {
				return []byte("ActiveState=inactive\n"), nil
			}
			return nil, nil
		},
	})
	if _, err := mgr.UpdateConfig(context.Background(), mosdns.Config{
		CNIPURL:         cnIPSrv.URL + "/IPchnroute",
		CNIPChecksumURL: cnIPSrv.URL + "/IPchnroute.sha256sum",
	}); err != nil {
		t.Fatal(err)
	}

	var gotExtrasOpts tune.StackExtrasApplyOptions
	mux := http.NewServeMux()
	h := sysapi.New(sysapi.Config{
		Upstream:  upstream.URL,
		ConfigDir: cfgDir,
		DataDir:   dataDir,
		Verifier:  auth.NewVerifier(upstream.URL, 10*time.Second),
		MosdnsMgr: mgr,
		TuneExtrasApplier: func(_ context.Context, opts tune.StackExtrasApplyOptions) (tune.StackExtrasApplyResult, error) {
			gotExtrasOpts = opts
			if opts.RouteTune == nil && opts.PktQoS == nil && opts.QuicReject == nil {
				return tune.StackExtrasApplyResult{}, tune.ErrInvalidOption
			}
			return tune.StackExtrasApplyResult{
				Applied: true,
				Changes: []string{"route_tune: enabled", "pkt_qos: enabled"},
				Status: &tune.StackExtrasStatus{
					RouteTune:  tune.RouteTuneStatus{Active: true, ServiceState: "active", InitCWND: 32, InitRWND: 32, QuickACK: true, FastopenNoCookie: true},
					PktQoS:     tune.SimpleExtraStatus{Active: true, ServiceState: "active"},
					QuicReject: tune.SimpleExtraStatus{Active: false, ServiceState: "inactive"},
				},
				Message: "ok",
			}, nil
		},
	})
	h.Register(mux)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	doReq := func(method, path, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequest(method, ts.URL+path, bytes.NewBufferString(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer test-token")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return resp
	}

	// POST /sys/dns-engine/update-cn-ip (initial download)
	resp := doReq(http.MethodPost, "/sys/dns-engine/update-cn-ip", "")
	var cnRes mosdns.CNIPUpdateResult
	if err := json.NewDecoder(resp.Body).Decode(&cnRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !cnRes.Updated || cnRes.EntryCount != 110 || cnRes.SHA256 != listSHA {
		t.Fatalf("unexpected update-cn-ip response: code=%d res=%+v", resp.StatusCode, cnRes)
	}

	// Second call reports unchanged
	resp = doReq(http.MethodPost, "/sys/dns-engine/update-cn-ip", "")
	var cnRes2 mosdns.CNIPUpdateResult
	if err := json.NewDecoder(resp.Body).Decode(&cnRes2); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || cnRes2.Updated || !cnRes2.Unchanged {
		t.Fatalf("unexpected second update-cn-ip response: code=%d res=%+v", resp.StatusCode, cnRes2)
	}

	// GET /sys/tune/extras -> 405
	resp = doReq(http.MethodGet, "/sys/tune/extras", "")
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /sys/tune/extras, got %d", resp.StatusCode)
	}

	// POST /sys/tune/extras with empty object -> 400
	resp = doReq(http.MethodPost, "/sys/tune/extras", `{}`)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for empty /sys/tune/extras, got %d", resp.StatusCode)
	}

	// POST /sys/tune/extras with valid booleans -> 200
	resp = doReq(http.MethodPost, "/sys/tune/extras", `{"route_tune":true,"pkt_qos":true,"quic_reject":false}`)
	var extrasRes tune.StackExtrasApplyResult
	if err := json.NewDecoder(resp.Body).Decode(&extrasRes); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !extrasRes.Applied || extrasRes.Status == nil || !extrasRes.Status.RouteTune.Active {
		t.Fatalf("unexpected /sys/tune/extras response: code=%d res=%+v", resp.StatusCode, extrasRes)
	}
	if gotExtrasOpts.RouteTune == nil || !*gotExtrasOpts.RouteTune || gotExtrasOpts.PktQoS == nil || !*gotExtrasOpts.PktQoS || gotExtrasOpts.QuicReject == nil || *gotExtrasOpts.QuicReject {
		t.Fatalf("unexpected decoded opts: %+v", gotExtrasOpts)
	}
}

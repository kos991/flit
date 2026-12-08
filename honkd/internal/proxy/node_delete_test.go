package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestRewriteRoutingOutboundDeviceRules(t *testing.T) {
	input := `# Traffic routing rules
routing {
    pname(nexttrace, NetworkManager, systemd-resolved, dnsmasq) -> direct(must)
    dip(224.0.0.0/3, 'ff00::/8') -> direct
    dip(geoip:private) -> direct(must)
    # --- honk:devices:begin ---
    mac('aa:bb:cc:dd:ee:ff') -> nodeA
    mac('11:22:33:44:55:66') -> nodeA(must) # phone
    mac('22:33:44:55:66:77') && domain(geosite:youtube) -> nodeA # tv
    sip(192.168.1.10) -> nodeA
    sip(192.168.1.20) -> 'nodeA'(must)
    sip(192.168.1.30) -> nodeB
    sip(192.168.1.40) -> nodeA_backup
    # --- honk:devices:end ---
    dport(853) -> block
    domain(geosite:telegram) -> Proxy
    domain(geosite:cn) -> direct
    fallback: nodeA
}
`

	got, changed := RewriteRoutingOutbound(input, "nodeA", "Proxy")
	if !changed {
		t.Fatalf("expected changed == true")
	}

	want := `# Traffic routing rules
routing {
    pname(nexttrace, NetworkManager, systemd-resolved, dnsmasq) -> direct(must)
    dip(224.0.0.0/3, 'ff00::/8') -> direct
    dip(geoip:private) -> direct(must)
    # --- honk:devices:begin ---
    mac('aa:bb:cc:dd:ee:ff') -> Proxy
    mac('11:22:33:44:55:66') -> Proxy(must) # phone
    mac('22:33:44:55:66:77') && domain(geosite:youtube) -> Proxy # tv
    sip(192.168.1.10) -> Proxy
    sip(192.168.1.20) -> Proxy(must)
    sip(192.168.1.30) -> nodeB
    sip(192.168.1.40) -> nodeA_backup
    # --- honk:devices:end ---
    dport(853) -> block
    domain(geosite:telegram) -> Proxy
    domain(geosite:cn) -> direct
    fallback: Proxy
}
`

	if got != want {
		t.Fatalf("rewritten routing mismatch:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}

	// Re-running on already rewritten content is a no-op.
	got2, changed2 := RewriteRoutingOutbound(got, "nodeA", "Proxy")
	if changed2 || got2 != got {
		t.Fatalf("expected idempotent no-op on second rewrite, changed=%v", changed2)
	}
}

func TestRewriteRoutingOutboundIgnoresDNSRoutingAndBuiltins(t *testing.T) {
	dnsConfig := `dns {
    upstream {
        nodeA: 'udp://1.1.1.1:53'
    }
    routing {
        request {
            qname(geosite:cn) -> nodeA
            fallback: nodeA
        }
    }
}
`
	got, changed := RewriteRoutingOutbound(dnsConfig, "nodeA", "Proxy")
	if changed || got != dnsConfig {
		t.Fatalf("expected dns { routing { ... } } to be untouched, got:\n%s", got)
	}

	routingWithBuiltins := "routing {\r\n    sip(10.0.0.2) -> direct\r\n    sip(10.0.0.3) -> block\r\n    sip(10.0.0.4) -> nodeA\r\n}\r\n"
	if out, ch := RewriteRoutingOutbound(routingWithBuiltins, "direct", "Proxy"); ch || out != routingWithBuiltins {
		t.Fatalf("expected built-in outbound 'direct' never to be rewritten")
	}
	if out, ch := RewriteRoutingOutbound(routingWithBuiltins, "block", "Proxy"); ch || out != routingWithBuiltins {
		t.Fatalf("expected built-in outbound 'block' never to be rewritten")
	}

	// Verify CRLF preservation when rewriting inside top-level routing.
	out, ch := RewriteRoutingOutbound(routingWithBuiltins, "nodeA", "")
	if !ch {
		t.Fatalf("expected CRLF routing rule to be rewritten")
	}
	wantCRLF := "routing {\r\n    sip(10.0.0.2) -> direct\r\n    sip(10.0.0.3) -> block\r\n    sip(10.0.0.4) -> Proxy\r\n}\r\n"
	if out != wantCRLF {
		t.Fatalf("CRLF output mismatch:\ngot:  %q\nwant: %q", out, wantCRLF)
	}
}

func TestProxyDeleteNodeRewritesRoutingRulesBeforeDelete(t *testing.T) {
	const testToken = "tok-delete-test"

	var (
		mu              sync.Mutex
		events          []string
		updatedRouting  string
		gotPutIfMatch   string
		gotPutAuth      string
		deleteCalled    bool
	)

	initialRouting := `routing {
    pname(nexttrace) -> direct(must)
    # --- honk:devices:begin ---
    mac('aa:bb:cc:dd:ee:ff') -> nodeA
    sip(192.168.1.50) -> nodeA(must) # desktop
    sip(192.168.1.51) -> G_nodeA
    mac('99:88:77:66:55:44') -> nodeB
    sip(192.168.1.52) -> nodeA_backup
    # --- honk:devices:end ---
    domain(geosite:cn) -> direct
    fallback: Proxy
}
`

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		events = append(events, r.Method+" "+r.URL.Path)
		mu.Unlock()

		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"nodes":[{"id":"node_1","name":"nodeA","protocol":"vless"},{"id":"node_2","name":"nodeB","protocol":"vless"}]}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/config":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sources": []map[string]string{
					{"id": "src_dns", "path": "config.d/40-dns.dae", "content": "dns {\n    routing {\n        request {\n            qname(example.com) -> nodeA\n        }\n    }\n}\n"},
					{"id": "src_routing", "path": "config.d/30-routing.dae", "content": initialRouting},
				},
			})

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/config/sources/src_routing":
			var body struct {
				Content string `json:"content"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			mu.Lock()
			updatedRouting = body.Content
			gotPutIfMatch = r.Header.Get("If-Match")
			gotPutAuth = r.Header.Get("Authorization")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))

		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/node_1":
			mu.Lock()
			deleteCalled = true
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"deleted":"node_1"}`))

		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(upstream.URL)
	if err != nil {
		t.Fatalf("New(%q) error: %v", upstream.URL, err)
	}

	req := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:9528/api/v1/nodes/node_1", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE status = %d, want 200 (body=%q)", rec.Code, rec.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()

	if !deleteCalled {
		t.Fatalf("expected upstream DELETE /api/v1/nodes/node_1 to be called")
	}
	if gotPutIfMatch != "*" {
		t.Fatalf("PUT If-Match = %q, want %q", gotPutIfMatch, "*")
	}
	if gotPutAuth != "Bearer "+testToken {
		t.Fatalf("PUT Authorization = %q, want Bearer %s", gotPutAuth, testToken)
	}

	// Verify ordering: config rewrite PUT occurred BEFORE node DELETE.
	putIdx, delIdx := -1, -1
	for i, ev := range events {
		if ev == "PUT /api/v1/config/sources/src_routing" {
			putIdx = i
		}
		if ev == "DELETE /api/v1/nodes/node_1" {
			delIdx = i
		}
		if strings.Contains(ev, "src_dns") {
			t.Fatalf("unexpected PUT to dns config source: %v", events)
		}
	}
	if putIdx < 0 || delIdx < 0 || putIdx >= delIdx {
		t.Fatalf("expected PUT before DELETE, got event sequence: %v", events)
	}

	for _, wantLine := range []string{
		"mac('aa:bb:cc:dd:ee:ff') -> Proxy",
		"sip(192.168.1.50) -> Proxy(must) # desktop",
		"sip(192.168.1.51) -> Proxy",
		"mac('99:88:77:66:55:44') -> nodeB",
		"sip(192.168.1.52) -> nodeA_backup",
		"domain(geosite:cn) -> direct",
	} {
		if !strings.Contains(updatedRouting, wantLine) {
			t.Fatalf("updated routing missing %q:\n%s", wantLine, updatedRouting)
		}
	}
}

func TestProxyDeleteNodeSkipsPutWhenNoRulesReferenceNode(t *testing.T) {
	putCount := 0
	deleteCalled := false

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"nodes":[{"id":"node_1","name":"nodeA"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/config":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sources": []map[string]string{
					{"id": "src_routing", "path": "config.d/30-routing.dae", "content": "routing {\n    sip(192.168.1.50) -> nodeB\n    fallback: Proxy\n}\n"},
				},
			})
		case r.Method == http.MethodPut:
			putCount++
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/node_1":
			deleteCalled = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node_1", nil))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", rec.Code)
	}
	if !deleteCalled {
		t.Fatalf("expected DELETE to be forwarded")
	}
	if putCount != 0 {
		t.Fatalf("expected 0 PUT calls when routing has no references, got %d", putCount)
	}
}

func TestProxyDeleteNodeBestEffortOnConfigError(t *testing.T) {
	deleteCalled := false

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/config":
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/nodeA":
			deleteCalled = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/nodeA", nil))

	if rec.Code != http.StatusOK || !deleteCalled {
		t.Fatalf("expected DELETE to succeed despite config lookup errors: status=%d deleteCalled=%v", rec.Code, deleteCalled)
	}
}

func TestProxyOnAuthTokenCallback(t *testing.T) {
	var observed []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "Bearer valid-tok" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer upstream.Close()

	h, err := NewWithOptions(upstream.URL, Options{
		OnAuthToken: func(tok string) {
			observed = append(observed, tok)
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqBad.Header.Set("Authorization", "Bearer bad-tok")
	h.ServeHTTP(httptest.NewRecorder(), reqBad)
	if len(observed) != 0 {
		t.Fatalf("expected invalid token not to be observed, got %v", observed)
	}

	reqGood := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	reqGood.Header.Set("Authorization", "Bearer valid-tok")
	h.ServeHTTP(httptest.NewRecorder(), reqGood)
	if len(observed) != 1 || observed[0] != "valid-tok" {
		t.Fatalf("expected valid token to be observed once, got %v", observed)
	}
}

func TestParseDeleteNodeIDRejectsEncodedSlash(t *testing.T) {
	if id, ok := parseDeleteNodeID(http.MethodDelete, "/api/v1/nodes/node_1"); !ok || id != "node_1" {
		t.Fatalf("expected node_1, got (%q, %v)", id, ok)
	}
	if id, ok := parseDeleteNodeID(http.MethodDelete, "/api/v1/nodes/foo%2Fbar"); ok {
		t.Fatalf("expected encoded slash to be rejected, got %q", id)
	}
	if id, ok := parseDeleteNodeID(http.MethodDelete, "/api/v1/nodes/foo%2fbar"); ok {
		t.Fatalf("expected lowercase encoded slash to be rejected, got %q", id)
	}
}

func TestRewriteRoutingQuotedMustAndRollbackOnFailedDelete(t *testing.T) {
	// Verify quoted "nodeA(must)" is matched and rewritten cleanly.
	quotedInput := "routing {\n    sip(192.168.1.9) -> \"nodeA(must)\"\n}\n"
	got, changed := RewriteRoutingOutbound(quotedInput, "nodeA", "Proxy")
	if !changed || !strings.Contains(got, "sip(192.168.1.9) -> Proxy(must)") {
		t.Fatalf("expected quoted must rule to rewrite, got changed=%v:\n%s", changed, got)
	}

	// Verify routing config is rolled back if upstream DELETE returns 500.
	initialRouting := "routing {\n    sip(192.168.1.10) -> nodeA\n    fallback: Proxy\n}\n"
	var (
		mu             sync.Mutex
		currentRouting = initialRouting
		putHistory     []string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			_, _ = w.Write([]byte(`{"nodes":[{"id":"node_1","name":"nodeA"},{"id":"node_2","name":"node_1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/config":
			mu.Lock()
			c := currentRouting
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sources": []map[string]string{
					{"id": "src_routing", "path": "config.d/30-routing.dae", "content": c},
				},
			})
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/config/sources/src_routing":
			var body struct{ Content string `json:"content"` }
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			currentRouting = body.Content
			putHistory = append(putHistory, body.Content)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/nodes/node_1":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	h, err := New(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/v1/nodes/node_1", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from upstream DELETE, got %d", rec.Code)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(putHistory) != 2 {
		t.Fatalf("expected 2 PUTs (rewrite + rollback), got %d", len(putHistory))
	}
	if currentRouting != initialRouting {
		t.Fatalf("expected routing to be rolled back to initial:\ngot:\n%s\nwant:\n%s", currentRouting, initialRouting)
	}
}

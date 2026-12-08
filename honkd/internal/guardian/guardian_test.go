package guardian

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"honkd/internal/logging"
)

type mockHonkServer struct {
	mu sync.Mutex

	nodes              []map[string]any
	groups             []map[string]any
	runtimeMode        string
	runtimeModeSupport bool
	requireToken       string

	clearSelectionCalls  []string
	selectMemberCalls    []map[string]string
	setRuntimeModeCalls  []string
}

func newMockHonkServer(t *testing.T) (*mockHonkServer, *httptest.Server) {
	t.Helper()
	m := &mockHonkServer{
		runtimeMode:        "rule",
		runtimeModeSupport: true,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		defer m.mu.Unlock()

		if m.requireToken != "" && r.Header.Get("Authorization") != "Bearer "+m.requireToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "application/json")

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{"nodes": m.nodes})

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/groups":
			_ = json.NewEncoder(w).Encode(map[string]any{"groups": m.groups})

		case r.Method == http.MethodDelete && (r.URL.Path == "/api/v1/groups/group:Proxy/selection" || r.URL.Path == "/api/v1/groups/Proxy/selection"):
			m.clearSelectionCalls = append(m.clearSelectionCalls, r.URL.RequestURI())
			// Clear manual selection on Proxy group in mock state.
			for _, g := range m.groups {
				if g["name"] == "Proxy" {
					g["selection"] = map[string]any{
						"mode":          "auto",
						"tcp_member_id": "node:b",
						"manual":        false,
					}
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))

		case r.Method == http.MethodPut && (r.URL.Path == "/api/v1/groups/group:Proxy/selection" || r.URL.Path == "/api/v1/groups/Proxy/selection"):
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.selectMemberCalls = append(m.selectMemberCalls, body)
			for _, g := range m.groups {
				if g["name"] == "Proxy" {
					g["selection"] = map[string]any{
						"mode":          "manual",
						"tcp_member_id": body["member_id"],
						"manual":        true,
					}
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/x-honk/runtime/mode":
			if !m.runtimeModeSupport {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"mode":            m.runtimeMode,
				"supported_modes": []string{"rule", "global", "direct"},
			})

		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/x-honk/runtime/mode":
			if !m.runtimeModeSupport {
				http.NotFound(w, r)
				return
			}
			var body struct {
				Mode string `json:"mode"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			m.runtimeMode = body.Mode
			m.setRuntimeModeCalls = append(m.setRuntimeModeCalls, body.Mode)
			_ = json.NewEncoder(w).Encode(map[string]any{"mode": m.runtimeMode})

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return m, srv
}

func healthyNode(id, name string, latencyMs float64) map[string]any {
	return map[string]any{
		"id":       id,
		"name":     name,
		"protocol": "vless",
		"health": []map[string]any{
			{
				"purpose":     "data",
				"warmth":      "warm",
				"state":       "healthy",
				"latency_ms":  latencyMs,
				"observed_at": "2026-11-25T10:00:00Z",
			},
		},
	}
}

func unhealthyNode(id, name string) map[string]any {
	return map[string]any{
		"id":       id,
		"name":     name,
		"protocol": "vless",
		"health": []map[string]any{
			{
				"purpose":     "data",
				"warmth":      "warm",
				"state":       "unhealthy",
				"error":       "dial timeout",
				"observed_at": "2026-11-25T10:00:05Z",
			},
		},
	}
}

func newTestLogger() *logging.Logger {
	var buf bytes.Buffer
	return logging.New(logging.Config{
		Level:  logging.LevelDebug,
		Stderr: &buf,
	})
}

func TestGuardianHealthySteadyState(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.nodes = []map[string]any{
		{"id": "direct", "name": "direct", "protocol": "direct"},
		healthyNode("node:a", "nodeA", 35),
		healthyNode("node:b", "nodeB", 55),
	}
	mock.groups = []map[string]any{
		{
			"id":      "group:auto",
			"name":    "auto",
			"policy":  "min_moving_avg",
			"members": []string{"node:a", "node:b"},
		},
		{
			"id":      "group:Proxy",
			"name":    "Proxy",
			"policy":  "min_moving_avg",
			"members": []string{"node:a", "node:b"},
			"selection": map[string]any{
				"mode":          "manual",
				"tcp_member_id": "node:a",
				"manual":        true,
			},
		},
	}

	g := New(Config{
		Upstream:         srv.URL,
		FailureThreshold: 3,
		Logger:           newTestLogger(),
	})

	ctx := context.Background()
	for i := 0; i < 5; i++ {
		g.CheckOnce(ctx)
	}

	st := g.Status()
	if st.DegradedToDirect || st.AllDownStreak != 0 || st.ManualFailStreak != 0 {
		t.Fatalf("unexpected non-steady guardian status: %+v", st)
	}
	if st.TotalNodes != 2 || st.HealthyNodes != 2 || st.UnhealthyNodes != 0 {
		t.Fatalf("unexpected node counts: %+v", st)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.clearSelectionCalls) != 0 || len(mock.selectMemberCalls) != 0 || len(mock.setRuntimeModeCalls) != 0 {
		t.Fatalf("expected zero mutating calls in healthy steady state, got clear=%v select=%v mode=%v",
			mock.clearSelectionCalls, mock.selectMemberCalls, mock.setRuntimeModeCalls)
	}
}

func TestGuardianManualNodeFailureFallsBackToAuto(t *testing.T) {
	t.Run("clears manual selection on Proxy group", func(t *testing.T) {
		mock, srv := newMockHonkServer(t)
		mock.nodes = []map[string]any{
			unhealthyNode("node:a", "nodeA"),
			healthyNode("node:b", "nodeB", 42),
		}
		mock.groups = []map[string]any{
			{
				"id":      "group:auto",
				"name":    "auto",
				"policy":  "min_moving_avg",
				"members": []string{"node:a", "node:b"},
			},
			{
				"id":      "group:Proxy",
				"name":    "Proxy",
				"policy":  "min_moving_avg",
				"members": []string{"node:a", "node:b"},
				"selection": map[string]any{
					"mode":          "manual",
					"tcp_member_id": "node:a",
					"manual":        true,
				},
			},
		}

		g := New(Config{
			Upstream:         srv.URL,
			FailureThreshold: 3,
			Logger:           newTestLogger(),
		})
		ctx := context.Background()

		// 1st and 2nd checks: below threshold -> no fallback yet.
		g.CheckOnce(ctx)
		g.CheckOnce(ctx)
		if st := g.Status(); st.ManualFailStreak != 2 {
			t.Fatalf("expected ManualFailStreak == 2, got %+v", st)
		}
		mock.mu.Lock()
		if len(mock.clearSelectionCalls) != 0 {
			mock.mu.Unlock()
			t.Fatalf("expected no fallback before threshold, got %v", mock.clearSelectionCalls)
		}
		mock.mu.Unlock()

		// 3rd consecutive failure -> triggers fallback to auto (clear manual pin).
		g.CheckOnce(ctx)

		mock.mu.Lock()
		if len(mock.clearSelectionCalls) != 1 {
			mock.mu.Unlock()
			t.Fatalf("expected 1 clear-selection call, got %v", mock.clearSelectionCalls)
		}
		if len(mock.setRuntimeModeCalls) != 0 {
			mock.mu.Unlock()
			t.Fatalf("expected no runtime mode change when healthy node exists, got %v", mock.setRuntimeModeCalls)
		}
		mock.mu.Unlock()

		if st := g.Status(); st.ManualFailStreak != 0 || st.DegradedToDirect {
			t.Fatalf("expected streak reset and no direct degradation, got %+v", st)
		}
	})

	t.Run("selects explicit auto member when Proxy lists auto", func(t *testing.T) {
		mock, srv := newMockHonkServer(t)
		mock.nodes = []map[string]any{
			unhealthyNode("node:a", "nodeA"),
			healthyNode("node:b", "nodeB", 38),
		}
		mock.groups = []map[string]any{
			{
				"id":      "group:auto",
				"name":    "auto",
				"policy":  "min_moving_avg",
				"members": []string{"node:a", "node:b"},
			},
			{
				"id":      "group:Proxy",
				"name":    "Proxy",
				"policy":  "select",
				"members": []string{"auto", "node:a", "node:b"},
				"selection": map[string]any{
					"mode":          "manual",
					"tcp_member_id": "node:a",
				},
			},
		}

		g := New(Config{
			Upstream:         srv.URL,
			FailureThreshold: 2,
			Logger:           newTestLogger(),
		})
		ctx := context.Background()

		g.CheckOnce(ctx)
		g.CheckOnce(ctx)

		mock.mu.Lock()
		defer mock.mu.Unlock()
		if len(mock.selectMemberCalls) != 1 || mock.selectMemberCalls[0]["member_id"] != "auto" {
			t.Fatalf("expected Proxy to select 'auto' member, got %v", mock.selectMemberCalls)
		}
	})
}

func TestGuardianAllNodesDownDegradesToDirectAndRecoversToRule(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.requireToken = "guardian-secret"
	mock.nodes = []map[string]any{
		{"id": "direct", "name": "direct", "protocol": "direct"},
		unhealthyNode("node:a", "nodeA"),
		unhealthyNode("node:b", "nodeB"),
	}
	mock.groups = []map[string]any{
		{
			"id":      "group:Proxy",
			"name":    "Proxy",
			"policy":  "min_moving_avg",
			"members": []string{"node:a", "node:b"},
		},
	}

	g := New(Config{
		Upstream:         srv.URL,
		FailureThreshold: 3,
		TokenProvider:    func() string { return "guardian-secret" },
		Logger:           newTestLogger(),
	})
	ctx := context.Background()

	// Checks 1 & 2: below threshold -> still in rule mode.
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)
	if st := g.Status(); st.DegradedToDirect || st.AllDownStreak != 2 {
		t.Fatalf("expected AllDownStreak=2 and DegradedToDirect=false, got %+v", st)
	}

	// Check 3: threshold hit -> degrades to direct.
	g.CheckOnce(ctx)
	if st := g.Status(); !st.DegradedToDirect {
		t.Fatalf("expected DegradedToDirect=true after 3 consecutive all-down checks, got %+v", st)
	}

	// Check 4: still all down -> should NOT spam additional PUT direct calls.
	g.CheckOnce(ctx)
	mock.mu.Lock()
	if len(mock.setRuntimeModeCalls) != 1 || mock.setRuntimeModeCalls[0] != "direct" {
		mock.mu.Unlock()
		t.Fatalf("expected exactly one PUT direct call, got %v", mock.setRuntimeModeCalls)
	}
	mock.mu.Unlock()

	// Now one node recovers -> automatically restores runtime mode to rule.
	mock.mu.Lock()
	mock.nodes = []map[string]any{
		{"id": "direct", "name": "direct", "protocol": "direct"},
		unhealthyNode("node:a", "nodeA"),
		healthyNode("node:b", "nodeB", 50),
	}
	mock.mu.Unlock()

	g.CheckOnce(ctx)
	if st := g.Status(); st.DegradedToDirect || st.AllDownStreak != 0 {
		t.Fatalf("expected DegradedToDirect=false and AllDownStreak=0 after recovery, got %+v", st)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.setRuntimeModeCalls) != 2 || mock.setRuntimeModeCalls[1] != "rule" {
		t.Fatalf("expected runtime mode sequence [direct rule], got %v", mock.setRuntimeModeCalls)
	}
}

func TestGuardianAntiFlapThreshold(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.groups = []map[string]any{
		{
			"id":      "group:auto",
			"name":    "auto",
			"policy":  "min_moving_avg",
			"members": []string{"node:a", "node:b"},
		},
		{
			"id":      "group:Proxy",
			"name":    "Proxy",
			"policy":  "min_moving_avg",
			"members": []string{"node:a", "node:b"},
			"selection": map[string]any{
				"mode":          "manual",
				"tcp_member_id": "node:a",
				"manual":        true,
			},
		},
	}

	g := New(Config{
		Upstream:         srv.URL,
		FailureThreshold: 3,
		Logger:           newTestLogger(),
	})
	ctx := context.Background()

	// Flap 1: 2 all-down checks, then 1 healthy check -> streak resets, no direct degradation.
	mock.mu.Lock()
	mock.nodes = []map[string]any{unhealthyNode("node:a", "nodeA"), unhealthyNode("node:b", "nodeB")}
	mock.mu.Unlock()
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)

	mock.mu.Lock()
	mock.nodes = []map[string]any{healthyNode("node:a", "nodeA", 30), healthyNode("node:b", "nodeB", 40)}
	mock.mu.Unlock()
	g.CheckOnce(ctx)

	// Repeat 2 all-down checks again -> still below threshold 3!
	mock.mu.Lock()
	mock.nodes = []map[string]any{unhealthyNode("node:a", "nodeA"), unhealthyNode("node:b", "nodeB")}
	mock.mu.Unlock()
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)

	mock.mu.Lock()
	if len(mock.setRuntimeModeCalls) != 0 {
		mock.mu.Unlock()
		t.Fatalf("anti-flap failed: degraded prematurely with calls %v", mock.setRuntimeModeCalls)
	}
	mock.mu.Unlock()

	// Flap 2: manual node fails twice, recovers once, fails twice -> no manual fallback!
	mock.mu.Lock()
	mock.nodes = []map[string]any{unhealthyNode("node:a", "nodeA"), healthyNode("node:b", "nodeB", 40)}
	mock.mu.Unlock()
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)

	mock.mu.Lock()
	mock.nodes = []map[string]any{healthyNode("node:a", "nodeA", 30), healthyNode("node:b", "nodeB", 40)}
	mock.mu.Unlock()
	g.CheckOnce(ctx)

	mock.mu.Lock()
	mock.nodes = []map[string]any{unhealthyNode("node:a", "nodeA"), healthyNode("node:b", "nodeB", 40)}
	mock.mu.Unlock()
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)

	mock.mu.Lock()
	if len(mock.clearSelectionCalls) != 0 {
		mock.mu.Unlock()
		t.Fatalf("anti-flap failed: cleared manual selection prematurely: %v", mock.clearSelectionCalls)
	}
	mock.mu.Unlock()

	// 3rd consecutive failure of manual node -> NOW triggers fallback.
	g.CheckOnce(ctx)
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.clearSelectionCalls) != 1 {
		t.Fatalf("expected fallback on 3rd consecutive failure, got %v", mock.clearSelectionCalls)
	}
}

func TestGuardianSafeNoOpAndGracefulShutdown(t *testing.T) {
	ctx := context.Background()

	// 1. Unreachable upstream -> safe no-op.
	gUnreachable := New(Config{
		Upstream:         "http://127.0.0.1:1",
		FailureThreshold: 1,
		HTTPClient:       &http.Client{Timeout: 100 * time.Millisecond},
		Logger:           newTestLogger(),
	})
	gUnreachable.CheckOnce(ctx)
	if st := gUnreachable.Status(); st.DegradedToDirect || st.AllDownStreak != 0 {
		t.Fatalf("unreachable upstream should be a safe no-op, got %+v", st)
	}

	// 2. Unauthorized (401) -> safe no-op.
	mockAuth, srvAuth := newMockHonkServer(t)
	mockAuth.requireToken = "required-token"
	mockAuth.nodes = []map[string]any{unhealthyNode("node:a", "nodeA")}
	gNoAuth := New(Config{
		Upstream:         srvAuth.URL,
		FailureThreshold: 1,
		Logger:           newTestLogger(),
	})
	gNoAuth.CheckOnce(ctx)
	if st := gNoAuth.Status(); st.DegradedToDirect || st.AllDownStreak != 0 {
		t.Fatalf("401 response should be a safe no-op, got %+v", st)
	}

	// 3. Unsupported runtime/mode endpoint (404) -> safe no-op.
	mockNoMode, srvNoMode := newMockHonkServer(t)
	mockNoMode.runtimeModeSupport = false
	mockNoMode.nodes = []map[string]any{unhealthyNode("node:a", "nodeA")}
	gNoMode := New(Config{
		Upstream:         srvNoMode.URL,
		FailureThreshold: 1,
		Logger:           newTestLogger(),
	})
	gNoMode.CheckOnce(ctx)
	if st := gNoMode.Status(); st.DegradedToDirect {
		t.Fatalf("404 runtime/mode should keep DegradedToDirect=false, got %+v", st)
	}

	// 4. User manually already in direct mode -> guardian does not take ownership or flip to rule.
	mockManualDirect, srvManualDirect := newMockHonkServer(t)
	mockManualDirect.runtimeMode = "direct"
	mockManualDirect.nodes = []map[string]any{unhealthyNode("node:a", "nodeA")}
	gManualDirect := New(Config{
		Upstream:         srvManualDirect.URL,
		FailureThreshold: 1,
		Logger:           newTestLogger(),
	})
	gManualDirect.CheckOnce(ctx)
	if st := gManualDirect.Status(); st.DegradedToDirect {
		t.Fatalf("guardian should not claim DegradedToDirect when user is already in direct mode")
	}
	mockManualDirect.mu.Lock()
	mockManualDirect.nodes = []map[string]any{healthyNode("node:a", "nodeA", 20)}
	mockManualDirect.mu.Unlock()
	gManualDirect.CheckOnce(ctx)
	mockManualDirect.mu.Lock()
	if len(mockManualDirect.setRuntimeModeCalls) != 0 {
		mockManualDirect.mu.Unlock()
		t.Fatalf("guardian should not override user's manual direct mode, got calls %v", mockManualDirect.setRuntimeModeCalls)
	}
	mockManualDirect.mu.Unlock()

	// 5. Run exits cleanly on context cancellation.
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	gTicker := New(Config{
		Upstream: srvManualDirect.URL,
		Interval: 20 * time.Millisecond,
		Logger:   newTestLogger(),
	})
	go func() {
		gTicker.Run(runCtx)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("guardian.Run did not exit promptly after context cancellation")
	}
}

func TestGuardianSelectorFailoverLowestRTTAndAutoFailback(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.nodes = []map[string]any{
		unhealthyNode("node:hk", "hk-primary"),
		healthyNode("node:us", "us-backup", 145),
		healthyNode("node:jp", "jp-backup", 48),
	}
	mock.groups = []map[string]any{
		{
			"id":      "group:Proxy",
			"name":    "Proxy",
			"policy":  "selector",
			"members": []string{"node:hk", "node:us", "node:jp"},
			"selection": map[string]any{
				"tcp_member_id": "node:hk",
			},
		},
	}

	var logBuf bytes.Buffer
	logger := logging.New(logging.Config{Level: logging.LevelDebug, Stderr: &logBuf})

	g := New(Config{
		Upstream:                 srv.URL,
		FailureThreshold:         2,
		PrimaryRecoveryThreshold: 3,
		Logger:                   logger,
	})
	ctx := context.Background()

	// 2 consecutive failures on node:hk -> fails over to lowest-RTT healthy real node (node:jp, 48ms < 145ms).
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)

	mock.mu.Lock()
	if len(mock.selectMemberCalls) != 1 || mock.selectMemberCalls[0]["member_id"] != "node:jp" {
		mock.mu.Unlock()
		t.Fatalf("expected selector failover to lowest-RTT healthy node:jp, got %v", mock.selectMemberCalls)
	}
	mock.mu.Unlock()

	st := g.Status()
	if st.FailedOverNodeID != "node:hk" || st.BackupNodeID != "node:jp" {
		t.Fatalf("expected FailedOverNodeID=node:hk BackupNodeID=node:jp, got %+v", st)
	}

	// Primary node:hk recovers: after 2 healthy checks it must still stay on backup; on 3rd check it auto-restores!
	mock.mu.Lock()
	mock.nodes = []map[string]any{
		healthyNode("node:hk", "hk-primary", 32),
		healthyNode("node:us", "us-backup", 145),
		healthyNode("node:jp", "jp-backup", 48),
	}
	mock.mu.Unlock()

	g.CheckOnce(ctx)
	g.CheckOnce(ctx)
	if st := g.Status(); st.PrimaryRecoveryStreak != 2 || st.FailedOverNodeID != "node:hk" {
		t.Fatalf("expected PrimaryRecoveryStreak=2 before threshold, got %+v", st)
	}

	// 3rd consecutive healthy check -> auto-failback to node:hk!
	g.CheckOnce(ctx)

	mock.mu.Lock()
	if len(mock.selectMemberCalls) != 2 || mock.selectMemberCalls[1]["member_id"] != "node:hk" {
		mock.mu.Unlock()
		t.Fatalf("expected auto-failback to node:hk on 3rd healthy check, got %v", mock.selectMemberCalls)
	}
	mock.mu.Unlock()

	if st := g.Status(); st.FailedOverNodeID != "" || st.PrimaryRecoveryStreak != 0 {
		t.Fatalf("expected FailedOverNodeID and PrimaryRecoveryStreak cleared after restore, got %+v", st)
	}
	if !bytes.Contains(logBuf.Bytes(), []byte("guardian_restored_manual_node")) {
		t.Fatalf("expected guardian_restored_manual_node log entry, got:\n%s", logBuf.String())
	}
}

func TestGuardianAutoFailbackRespectsUserManualOverride(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.nodes = []map[string]any{
		unhealthyNode("node:a", "nodeA"),
		healthyNode("node:b", "nodeB", 50),
		healthyNode("node:c", "nodeC", 60),
	}
	mock.groups = []map[string]any{
		{
			"id":      "group:Proxy",
			"name":    "Proxy",
			"policy":  "selector",
			"members": []string{"auto", "node:a", "node:b", "node:c"},
			"selection": map[string]any{
				"mode":          "manual",
				"tcp_member_id": "node:a",
			},
		},
	}

	g := New(Config{
		Upstream:                 srv.URL,
		FailureThreshold:         2,
		PrimaryRecoveryThreshold: 2,
		Logger:                   newTestLogger(),
	})
	ctx := context.Background()

	// Fail over node:a -> auto.
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)
	if st := g.Status(); st.FailedOverNodeID != "node:a" {
		t.Fatalf("expected FailedOverNodeID=node:a, got %+v", st)
	}

	// User manually selects node:c while node:a also recovers.
	mock.mu.Lock()
	mock.nodes = []map[string]any{
		healthyNode("node:a", "nodeA", 25),
		healthyNode("node:b", "nodeB", 50),
		healthyNode("node:c", "nodeC", 60),
	}
	mock.groups[0]["selection"] = map[string]any{
		"mode":          "manual",
		"tcp_member_id": "node:c",
		"manual":        true,
	}
	mock.mu.Unlock()

	for i := 0; i < 4; i++ {
		g.CheckOnce(ctx)
	}

	if st := g.Status(); st.FailedOverNodeID != "" {
		t.Fatalf("expected FailedOverNodeID cleared after user manual override, got %+v", st)
	}
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if len(mock.selectMemberCalls) != 1 {
		t.Fatalf("expected no auto-failback overwriting user's manual node:c choice, got %v", mock.selectMemberCalls)
	}
}

func TestGuardianOnDegradedChangeCallback(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.nodes = []map[string]any{
		unhealthyNode("node:a", "nodeA"),
	}

	var events []bool
	g := New(Config{
		Upstream:          srv.URL,
		FailureThreshold:  2,
		RecoveryThreshold: 1,
		OnDegradedChange: func(degraded bool) {
			events = append(events, degraded)
		},
		Logger: newTestLogger(),
	})
	ctx := context.Background()

	g.CheckOnce(ctx)
	g.CheckOnce(ctx)
	if len(events) != 1 || !events[0] {
		t.Fatalf("expected OnDegradedChange(true), got %v", events)
	}

	mock.mu.Lock()
	mock.nodes = []map[string]any{
		healthyNode("node:a", "nodeA", 30),
	}
	mock.mu.Unlock()

	g.CheckOnce(ctx)
	if len(events) != 2 || events[1] {
		t.Fatalf("expected OnDegradedChange(false) on recovery, got %v", events)
	}
}

func TestGuardianPartialRecoveryFailsOverDeadPrimaryBeforeRestoringRuleAndHandlesTokenFallback(t *testing.T) {
	mock, srv := newMockHonkServer(t)
	mock.requireToken = "session-fallback-token"
	mock.nodes = []map[string]any{
		unhealthyNode("node:hk", "hk"),
		unhealthyNode("node:jp", "jp"),
	}
	// Note: Proxy.Members uses bare names ("hk", "jp") while nodes use "node:hk", "node:jp"
	// to verify symmetric sameMemberRef matching inside findMemberRef!
	mock.groups = []map[string]any{
		{
			"id":      "group:Proxy",
			"name":    "Proxy",
			"policy":  "selector",
			"members": []string{"hk", "jp"},
			"selection": map[string]any{
				"tcp_member_id": "hk",
			},
		},
	}

	var staleRejected bool
	g := New(Config{
		Upstream:                 srv.URL,
		FailureThreshold:         2,
		RecoveryThreshold:        1,
		PrimaryRecoveryThreshold: 2,
		TokenProvider: func() string {
			if !staleRejected {
				return "hnk1_svc_stale"
			}
			return "session-fallback-token"
		},
		OnTokenRejected: func(tok string) {
			if tok == "hnk1_svc_stale" {
				staleRejected = true
			}
		},
		Logger: newTestLogger(),
	})
	ctx := context.Background()

	// Both nodes down for 2 ticks -> stale service token rejected on 401, automatically retries with session token, degrades to direct!
	g.CheckOnce(ctx)
	g.CheckOnce(ctx)
	if !staleRejected || !g.Status().DegradedToDirect {
		t.Fatalf("expected stale token invalidated and degraded to direct, got staleRejected=%v st=%+v", staleRejected, g.Status())
	}

	// Only standby node:jp recovers while manual primary node:hk remains dead!
	mock.mu.Lock()
	mock.nodes = []map[string]any{
		unhealthyNode("node:hk", "hk"),
		healthyNode("node:jp", "jp", 39),
	}
	mock.mu.Unlock()

	// On the VERY FIRST recovery tick, Proxy must fail over to "jp" IMMEDIATELY (zero blackhole!) as mode restores to "rule"!
	g.CheckOnce(ctx)

	mock.mu.Lock()
	selCalls := append([]map[string]string(nil), mock.selectMemberCalls...)
	modeCalls := append([]string(nil), mock.setRuntimeModeCalls...)
	mock.mu.Unlock()

	if len(selCalls) != 1 || selCalls[0]["member_id"] != "jp" {
		t.Fatalf("expected immediate zero-blackhole failover to 'jp' on partial recovery, got %v", selCalls)
	}
	if len(modeCalls) != 2 || modeCalls[1] != "rule" {
		t.Fatalf("expected runtime mode restored to 'rule', got %v", modeCalls)
	}
	if st := g.Status(); st.FailedOverNodeID != "hk" || st.BackupNodeID != "jp" {
		t.Fatalf("expected FailedOverNodeID=hk BackupNodeID=jp, got %+v", st)
	}
}

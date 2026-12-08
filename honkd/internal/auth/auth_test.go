package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifyAcceptsVersionAndCaches(t *testing.T) {
	const validToken = "valid-version-token"

	var versionHits atomic.Int32
	var statusHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			versionHits.Add(1)
			if r.Header.Get("Accept") != "application/json" {
				t.Errorf("expected Accept: application/json, got %q", r.Header.Get("Accept"))
			}
			if r.Header.Get("Authorization") != "Bearer "+validToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"engine":{"version":"v0.1.0-test"}}`))
		case "/api/v1/status":
			statusHits.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	v := NewVerifier(upstream.URL, 10*time.Second)

	if !v.Verify(context.Background(), validToken) {
		t.Fatalf("expected Verify to accept valid token via /api/v1/version")
	}
	if !v.Verify(context.Background(), validToken) {
		t.Fatalf("expected second Verify call to succeed from cache")
	}

	if got := versionHits.Load(); got != 1 {
		t.Fatalf("expected upstream /api/v1/version hit count == 1, got %d", got)
	}
	if got := statusHits.Load(); got != 0 {
		t.Fatalf("expected upstream /api/v1/status hit count == 0, got %d", got)
	}
}

func TestVerifyRejectsInvalidTokenWithoutStatusFallback(t *testing.T) {
	var versionHits atomic.Int32
	var statusHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			versionHits.Add(1)
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"code":"unauthorized"}}`))
		case "/api/v1/status":
			statusHits.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"running"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	v := NewVerifier(upstream.URL, 10*time.Second)

	if v.Verify(context.Background(), "invalid-token") {
		t.Fatalf("expected Verify to reject invalid token")
	}
	if got := versionHits.Load(); got != 1 {
		t.Fatalf("expected /api/v1/version hit count == 1, got %d", got)
	}
	if got := statusHits.Load(); got != 0 {
		t.Fatalf("expected /api/v1/status not to be called on 401, got %d", got)
	}
}

func TestVerifyFallbackToStatusOn404(t *testing.T) {
	const validToken = "legacy-status-token"

	var versionHits atomic.Int32
	var statusHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/version":
			versionHits.Add(1)
			http.NotFound(w, r)
		case "/api/v1/status":
			statusHits.Add(1)
			if r.Header.Get("Authorization") != "Bearer "+validToken {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"status":"running"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()

	v := NewVerifier(upstream.URL, 10*time.Second)

	if !v.Verify(context.Background(), validToken) {
		t.Fatalf("expected Verify to fall back to /api/v1/status on 404 and succeed")
	}
	if !v.Verify(context.Background(), validToken) {
		t.Fatalf("expected cached token to succeed without re-probing")
	}

	if got := versionHits.Load(); got != 1 {
		t.Fatalf("expected /api/v1/version hit count == 1, got %d", got)
	}
	if got := statusHits.Load(); got != 1 {
		t.Fatalf("expected /api/v1/status hit count == 1, got %d", got)
	}
}

func TestMiddlewareMissingToken(t *testing.T) {
	v := NewVerifier("http://127.0.0.1:1", 10*time.Second)

	nextCalled := false
	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextCalled = true
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sys/test", nil))

	if nextCalled {
		t.Fatalf("expected next handler not to be called when token is missing")
	}
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}

	var payload struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&payload); err != nil {
		t.Fatalf("failed to decode error body: %v", err)
	}
	if payload.Error.Code != "unauthorized" || payload.Error.Message != "missing bearer token" {
		t.Fatalf("unexpected error payload: %+v", payload)
	}
}

func TestVerifySingleflightAndBoundedEviction(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(25 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	v := NewVerifier(upstream.URL, 10*time.Second)

	// 16 concurrent Verify calls for the same uncached token should share 1 upstream probe.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !v.Verify(context.Background(), "shared-concurrent-tok") {
				t.Errorf("expected Verify to succeed")
			}
		}()
	}
	wg.Wait()
	if got := hits.Load(); got != 1 {
		t.Fatalf("expected singleflight to collapse 16 concurrent probes into 1, got %d", got)
	}

	// Fill cache beyond maxCacheEntries and verify it evicts only 1 entry instead of wiping all.
	for i := 0; i < maxCacheEntries+5; i++ {
		tok := fmt.Sprintf("tok-%d", i)
		v.mu.Lock()
		v.putCacheLocked([32]byte{byte(i), byte(i >> 8)}, time.Now().Add(time.Duration(i)*time.Millisecond))
		v.mu.Unlock()
		_ = tok
	}
	v.mu.RLock()
	cacheLen := len(v.cache)
	v.mu.RUnlock()
	if cacheLen != maxCacheEntries {
		t.Fatalf("expected cache size to remain bounded at %d without full wipe, got %d", maxCacheEntries, cacheLen)
	}
}

func TestVerifyRejectsServiceTokenPrefix(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	v := NewVerifier(upstream.URL, 10*time.Second)

	for _, svcTok := range []string{
		"hnk1_svc_secret123456",
		"  hnk1_svc_trimmed  ",
		"HNK1_SVC_UPPERCASE",
	} {
		if v.Verify(context.Background(), svcTok) {
			t.Fatalf("expected Verify to reject internal service token %q", svcTok)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected upstream not to be probed for rejected service tokens, got %d hits", got)
	}

	h := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/sys/components", nil)
	req.Header.Set("Authorization", "Bearer hnk1_svc_local_guardian")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when presenting guardian service token to :9528, got %d", rec.Code)
	}
}

func TestTokenStoreLayeredResolutionAndPersistence(t *testing.T) {
	dataDir := t.TempDir()
	store := NewTokenStore(dataDir)
	if got := store.Token(); got != "" {
		t.Fatalf("expected empty initial token, got %q", got)
	}

	// Persist user session token and reload from disk in a fresh instance (simulating honkd restart).
	store.SaveSessionToken("hnk1_svc_should_not_persist_as_session")
	if got := store.Token(); got != "" {
		t.Fatalf("expected service token passed to SaveSessionToken to be ignored, got %q", got)
	}

	store.SaveSessionToken("user-session-tok-1")
	if got := store.Token(); got != "user-session-tok-1" {
		t.Fatalf("expected user-session-tok-1, got %q", got)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(store.SessionTokenPath())
		if err != nil {
			t.Fatalf("stat session.token: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected 0600 on session.token, got %o", perm)
		}
	}

	reloaded := NewTokenStore(dataDir)
	if got := reloaded.Token(); got != "user-session-tok-1" {
		t.Fatalf("expected reloaded TokenStore to recover session.token, got %q", got)
	}

	// Write guardian.token -> takes priority over session.token and re-reads on rotation.
	guardianPath := filepath.Join(dataDir, "state", "guardian.token")
	if err := os.WriteFile(guardianPath, []byte("hnk1_svc_boot_v1\n"), 0o600); err != nil {
		t.Fatalf("write guardian.token: %v", err)
	}
	if got := reloaded.Token(); got != "hnk1_svc_boot_v1" {
		t.Fatalf("expected guardian.token v1 priority, got %q", got)
	}

	if err := os.WriteFile(guardianPath, []byte("hnk1_svc_boot_v2\n"), 0o600); err != nil {
		t.Fatalf("rotate guardian.token: %v", err)
	}
	if got := reloaded.Token(); got != "hnk1_svc_boot_v2" {
		t.Fatalf("expected rotated guardian.token v2, got %q", got)
	}

	// Malformed guardian.token without hnk1_svc_ falls back to session.token.
	if err := os.WriteFile(guardianPath, []byte("not-a-service-token\n"), 0o600); err != nil {
		t.Fatalf("corrupt guardian.token: %v", err)
	}
	if got := reloaded.Token(); got != "user-session-tok-1" {
		t.Fatalf("expected fallback to session.token when guardian.token lacks prefix, got %q", got)
	}
	if !reloaded.HasSessionToken("user-session-tok-1") || reloaded.HasSessionToken("other-token") {
		t.Fatalf("unexpected HasSessionToken behavior")
	}

	// Stale guardian.token rejected with 401 -> InvalidateToken falls back to session.token,
	// and recovers automatically once guardian.token rotates on disk!
	if err := os.WriteFile(guardianPath, []byte("hnk1_svc_stale_boot\n"), 0o600); err != nil {
		t.Fatalf("write stale guardian.token: %v", err)
	}
	if got := reloaded.Token(); got != "hnk1_svc_stale_boot" {
		t.Fatalf("expected hnk1_svc_stale_boot before invalidation, got %q", got)
	}
	reloaded.InvalidateToken("hnk1_svc_stale_boot")
	if got := reloaded.Token(); got != "user-session-tok-1" {
		t.Fatalf("expected fallback to session.token after invalidating stale guardian.token, got %q", got)
	}
	if err := os.WriteFile(guardianPath, []byte("hnk1_svc_fresh_boot\n"), 0o600); err != nil {
		t.Fatalf("rotate fresh guardian.token: %v", err)
	}
	if got := reloaded.Token(); got != "hnk1_svc_fresh_boot" {
		t.Fatalf("expected rotated hnk1_svc_fresh_boot to reactivate, got %q", got)
	}
}

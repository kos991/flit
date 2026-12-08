package ghproxy

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCandidateURLs_NonGitHubPassthrough(t *testing.T) {
	t.Setenv(EnvGitHubProxy, "https://custom.proxy.test")
	u := "http://127.0.0.1:18080/IPchnroute.sha256sum"
	got := CandidateURLs(u, "", "")
	if len(got) != 1 || got[0] != u {
		t.Fatalf("expected non-GitHub URL passthrough [%s], got %v", u, got)
	}
}

func TestCandidateURLs_RawGitHubOrderingAndJSDelivr(t *testing.T) {
	t.Setenv(EnvGitHubProxy, "")
	raw := "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute.sha256sum"
	got := CandidateURLs(raw, "https://my-gh.example.com/", "")

	wantOrder := []string{
		"https://my-gh.example.com/" + raw,
		raw,
		"https://gh-proxy.org/" + raw,
		"https://hk.gh-proxy.org/" + raw,
		"https://ghfast.top/" + raw,
		"https://fastly.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute.sha256sum",
		"https://cdn.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute.sha256sum",
	}
	if len(got) != len(wantOrder) {
		t.Fatalf("expected %d candidates, got %d: %v", len(wantOrder), len(got), got)
	}
	for i := range wantOrder {
		if got[i] != wantOrder[i] {
			t.Errorf("candidate[%d] = %q, want %q", i, got[i], wantOrder[i])
		}
	}
}

func TestCandidateURLs_PreferredPrefixFirstAndDeduplicated(t *testing.T) {
	t.Setenv(EnvGitHubProxy, "")
	raw := "https://github.com/daeuniverse/honk/releases/download/v0.1.0/honk-core.tar.gz"
	got := CandidateURLs(raw, "", "https://hk.gh-proxy.org")

	if len(got) == 0 || got[0] != "https://hk.gh-proxy.org/"+raw {
		t.Fatalf("expected preferred prefix first, got %v", got)
	}
	// Ensure no duplicates and no jsDelivr for github.com release downloads.
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c] {
			t.Fatalf("duplicate candidate %q in %v", c, got)
		}
		seen[c] = true
		if strings.Contains(c, "jsdelivr") {
			t.Fatalf("unexpected jsDelivr mirror for release download: %q", c)
		}
	}
}

func TestWinningPrefix(t *testing.T) {
	raw := "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute.sha256sum"
	if p := WinningPrefix(raw, raw); p != "" {
		t.Fatalf("expected empty prefix for direct hit, got %q", p)
	}
	if p := WinningPrefix("https://gh-proxy.org/"+raw, raw); p != "https://gh-proxy.org" {
		t.Fatalf("expected https://gh-proxy.org, got %q", p)
	}
	jURL := "https://fastly.jsdelivr.net/gh/jacyl4/chnroute@main/IPchnroute.sha256sum"
	if p := WinningPrefix(jURL, raw); p != "jsdelivr:fastly.jsdelivr.net" {
		t.Fatalf("expected jsdelivr:fastly.jsdelivr.net, got %q", p)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestFetchBytes_FallbackToFrontProxyOnDirectFailure(t *testing.T) {
	t.Setenv(EnvGitHubProxy, "")
	raw := "https://raw.githubusercontent.com/jacyl4/chnroute/main/IPchnroute.sha256sum"
	var tried []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("4d0f2616f18b1cda41d0f8ce06e96c0d4d0f2616f18b1cda41d0f8ce06e96c0d"))
	}))
	defer srv.Close()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			tried = append(tried, r.URL.String())
			if r.URL.Host == "raw.githubusercontent.com" {
				return nil, context.DeadlineExceeded
			}
			if r.URL.Host == "gh-proxy.org" {
				// Forward to local test server to simulate a successful front-proxy response.
				req2, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, srv.URL, nil)
				return http.DefaultTransport.RoundTrip(req2)
			}
			return &http.Response{
				StatusCode: http.StatusBadGateway,
				Body:       http.NoBody,
			}, nil
		}),
	}

	data, used, err := FetchBytes(context.Background(), client, raw, FetchOptions{
		MaxBytes:       1024,
		AttemptTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("FetchBytes failed: %v", err)
	}
	if string(data) != "4d0f2616f18b1cda41d0f8ce06e96c0d4d0f2616f18b1cda41d0f8ce06e96c0d" {
		t.Fatalf("unexpected body: %q", string(data))
	}
	if used != "https://gh-proxy.org/"+raw {
		t.Fatalf("expected used URL via gh-proxy.org, got %q", used)
	}
	if len(tried) != 2 || tried[0] != raw || tried[1] != "https://gh-proxy.org/"+raw {
		t.Fatalf("unexpected attempt order: %v", tried)
	}
}

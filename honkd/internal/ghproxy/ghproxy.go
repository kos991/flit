package ghproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	// EnvGitHubProxy allows operators to configure a preferred GitHub front-proxy
	// prefix (e.g. "https://gh-proxy.org" or "https://mirror.example.com/").
	EnvGitHubProxy = "HONK_GITHUB_PROXY"

	defaultAttemptTimeout = 10 * time.Second
	dnsFallbackTimeout    = 2500 * time.Millisecond
)

var (
	// DefaultPrefixes lists built-in GitHub front-proxy prefixes tried as fallback
	// when direct access to github.com / raw.githubusercontent.com fails.
	DefaultPrefixes = []string{
		"https://gh-proxy.org",
		"https://hk.gh-proxy.org",
		"https://ghfast.top",
	}

	// DefaultJSDelivrHosts lists jsDelivr CDN hosts used as additional fallback
	// for raw.githubusercontent.com file URLs.
	DefaultJSDelivrHosts = []string{
		"fastly.jsdelivr.net",
		"cdn.jsdelivr.net",
	}

	fallbackDNSServers = []string{
		"223.5.5.5:53",
		"119.29.29.29:53",
	}
)

// FetchOptions configures multi-mirror byte fetching.
type FetchOptions struct {
	CustomPrefix    string
	PreferredPrefix string
	UserAgent       string
	MaxBytes        int64
	AttemptTimeout  time.Duration
}

// EffectiveCustomPrefix resolves the explicit custom prefix or HONK_GITHUB_PROXY env var.
func EffectiveCustomPrefix(customPrefix string) string {
	p := normalizePrefix(customPrefix)
	if p != "" {
		return p
	}
	return normalizePrefix(os.Getenv(EnvGitHubProxy))
}

func normalizePrefix(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

// IsGitHubFileURL reports whether rawURL targets github.com or raw.githubusercontent.com over HTTPS.
func IsGitHubFileURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "raw.githubusercontent.com" || host == "github.com"
}

// ToJSDelivrURL converts a raw.githubusercontent.com URL into a jsDelivr CDN URL
// on the given host (e.g. "fastly.jsdelivr.net"). Returns ("", false) if not convertible.
func ToJSDelivrURL(rawURL, host string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme != "https" || strings.ToLower(u.Hostname()) != "raw.githubusercontent.com" {
		return "", false
	}
	trimmed := strings.TrimPrefix(u.Path, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 4 {
		return "", false
	}
	owner, repo := parts[0], parts[1]
	var ref, filePath string
	if parts[2] == "refs" && len(parts) >= 6 && (parts[3] == "heads" || parts[3] == "tags") {
		ref = parts[4]
		filePath = strings.Join(parts[5:], "/")
	} else {
		ref = parts[2]
		filePath = strings.Join(parts[3:], "/")
	}
	if owner == "" || repo == "" || ref == "" || filePath == "" {
		return "", false
	}
	return fmt.Sprintf("https://%s/gh/%s/%s@%s/%s", strings.TrimSpace(host), owner, repo, ref, filePath), true
}

func applyPrefix(prefix, rawURL string) string {
	if prefix == "" {
		return rawURL
	}
	if strings.HasPrefix(prefix, "jsdelivr:") {
		host := strings.TrimPrefix(prefix, "jsdelivr:")
		if u, ok := ToJSDelivrURL(rawURL, host); ok {
			return u
		}
		return ""
	}
	return normalizePrefix(prefix) + "/" + rawURL
}

// WinningPrefix extracts the reusable front-proxy prefix from a candidate URL that
// succeeded for rawURL, or "" if direct rawURL succeeded.
func WinningPrefix(usedURL, rawURL string) string {
	usedURL = strings.TrimSpace(usedURL)
	rawURL = strings.TrimSpace(rawURL)
	if usedURL == "" || usedURL == rawURL {
		return ""
	}
	if strings.HasSuffix(usedURL, "/"+rawURL) {
		return strings.TrimSuffix(usedURL, "/"+rawURL)
	}
	for _, host := range DefaultJSDelivrHosts {
		if j, ok := ToJSDelivrURL(rawURL, host); ok && j == usedURL {
			return "jsdelivr:" + host
		}
	}
	return ""
}

// CandidateURLs builds a deduplicated ordered list of URLs to try for rawURL.
// Non-GitHub URLs (such as local test servers or custom intranet mirrors) are returned as-is.
func CandidateURLs(rawURL, customPrefix, preferredPrefix string) []string {
	clean := strings.TrimSpace(rawURL)
	if clean == "" {
		return nil
	}
	if !IsGitHubFileURL(clean) {
		return []string{clean}
	}

	out := make([]string, 0, 2+len(DefaultPrefixes)+len(DefaultJSDelivrHosts))
	seen := make(map[string]struct{}, 8)
	add := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		if _, dup := seen[candidate]; dup {
			return
		}
		seen[candidate] = struct{}{}
		out = append(out, candidate)
	}

	// 1. Stick with the prefix that just worked for a companion file (e.g. checksum -> list).
	if pref := strings.TrimSpace(preferredPrefix); pref != "" {
		add(applyPrefix(pref, clean))
	}

	// 2. Explicit operator front-proxy prefix (config or HONK_GITHUB_PROXY).
	if custom := EffectiveCustomPrefix(customPrefix); custom != "" {
		add(applyPrefix(custom, clean))
	}

	// 3. Direct GitHub URL (fast path when gateway proxy is healthy).
	add(clean)

	// 4. Built-in public GitHub front proxies.
	for _, p := range DefaultPrefixes {
		add(applyPrefix(p, clean))
	}

	// 5. jsDelivr CDN fallback for raw.githubusercontent.com files.
	for _, host := range DefaultJSDelivrHosts {
		if j, ok := ToJSDelivrURL(clean, host); ok {
			add(j)
		}
	}

	return out
}

// FetchBytes downloads rawURL, automatically falling back through GitHub front proxies
// when rawURL targets GitHub and direct access fails.
func FetchBytes(ctx context.Context, client *http.Client, rawURL string, opts FetchOptions) ([]byte, string, error) {
	if client == nil {
		client = NewFallbackHTTPClient(30 * time.Second)
	}
	candidates := CandidateURLs(rawURL, opts.CustomPrefix, opts.PreferredPrefix)
	if len(candidates) == 0 {
		return nil, "", errors.New("empty URL")
	}

	attemptTimeout := opts.AttemptTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = defaultAttemptTimeout
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = "honkd/1.0"
	}

	var lastErr error
	var failures []string

	for _, candidate := range candidates {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, "", lastErr
			}
			return nil, "", ctx.Err()
		}

		reqCtx := ctx
		var cancel context.CancelFunc
		if len(candidates) > 1 {
			reqCtx, cancel = context.WithTimeout(ctx, attemptTimeout)
		}
		data, err := fetchSingleBytes(reqCtx, client, candidate, ua, opts.MaxBytes)
		if cancel != nil {
			cancel()
		}
		if err == nil {
			return data, candidate, nil
		}
		lastErr = err
		failures = append(failures, fmt.Sprintf("%s: %v", shortEndpointLabel(candidate), err))
	}

	if len(candidates) == 1 {
		return nil, "", lastErr
	}
	return nil, "", fmt.Errorf("all %d GitHub sources failed (%s)", len(candidates), strings.Join(failures, "; "))
}

func fetchSingleBytes(ctx context.Context, client *http.Client, targetURL, userAgent string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		msg := strings.TrimSpace(string(snippet))
		if msg != "" {
			return nil, fmt.Errorf("HTTP %d (%s)", resp.StatusCode, msg)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var data []byte
	if maxBytes > 0 {
		data, err = io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("response body exceeds maximum limit of %d bytes", maxBytes)
		}
	} else {
		data, err = io.ReadAll(resp.Body)
		if err != nil {
			return nil, err
		}
	}
	return data, nil
}

func shortEndpointLabel(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return rawURL
	}
	return u.Host
}

// NewFallbackHTTPClient returns an http.Client that respects HTTP(S)_PROXY env vars
// and falls back to domestic bootstrap DNS (223.5.5.5 / 119.29.29.29) ONLY when
// system DNS fails to resolve a remote mirror hostname.
func NewFallbackHTTPClient(timeout time.Duration) *http.Client {
	baseDialer := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := baseDialer.DialContext(ctx, network, addr)
			if err == nil {
				return conn, nil
			}
			var dnsErr *net.DNSError
			if !errors.As(err, &dnsErr) {
				return nil, err
			}
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil || host == "" || host == "localhost" || net.ParseIP(host) != nil {
				return nil, err
			}
			ips := lookupFallbackIPv4(ctx, host)
			if len(ips) == 0 {
				return nil, err
			}
			var dialErr error
			for _, ip := range ips {
				c, derr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip, port))
				if derr == nil {
					return c, nil
				}
				dialErr = derr
			}
			if dialErr != nil {
				return nil, dialErr
			}
			return nil, err
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

func lookupFallbackIPv4(ctx context.Context, host string) []string {
	for _, server := range fallbackDNSServers {
		rctx, cancel := context.WithTimeout(ctx, dnsFallbackTimeout)
		r := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(dctx, "udp", server)
			},
		}
		addrs, err := r.LookupIP(rctx, "ip4", host)
		cancel()
		if err == nil && len(addrs) > 0 {
			ips := make([]string, 0, len(addrs))
			for _, ip := range addrs {
				if v4 := ip.To4(); v4 != nil {
					ips = append(ips, v4.String())
				}
			}
			if len(ips) > 0 {
				return ips
			}
		}
	}
	return nil
}

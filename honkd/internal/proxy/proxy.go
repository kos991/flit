package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"honkd/internal/auth"
	"honkd/internal/logging"
)

type incomingOriginKey struct{}

// Options configures reverse proxy behavior.
type Options struct {
	Logger            *logging.Logger
	OnAuthToken       func(token string)
	OnMutation        func(method, path string)
	OnLifecycleAction func(suspended bool)
}

// New returns a reverse proxy handler forwarding /api and /api/* requests to
// the upstream honk-core HTTP server. FlushInterval is set to -1 so SSE streams
// (e.g. /api/v1/logs, /api/v1/events) are flushed immediately without buffering.
func New(upstream string) (http.Handler, error) {
	return NewWithOptions(upstream, Options{})
}

// NewWithLogger is like New but records upstream reverse proxy errors to logger.
func NewWithLogger(upstream string, logger *logging.Logger) (http.Handler, error) {
	return NewWithOptions(upstream, Options{Logger: logger})
}

// NewWithOptions creates a reverse proxy with full options including safe
// pre-delete routing cleanup and optional bearer token observation.
func NewWithOptions(upstream string, opts Options) (http.Handler, error) {
	target, err := ParseUpstream(upstream)
	if err != nil {
		return nil, err
	}
	logger := opts.Logger
	if logger == nil {
		logger = logging.Default()
	}

	targetOrigin := target.Scheme + "://" + target.Host

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// ResponseHeaderTimeout intentionally left 0 so SSE streams don't time out.
	}

	helperClient := &http.Client{
		Transport: transport,
		Timeout:   nodeDeleteCleanupTimeout,
	}

	rp := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
			// Preserve incoming request headers verbatim (Authorization, If-Match,
			// Idempotency-Key, Last-Event-ID, etc. are copied by ReverseProxy).

			if inOrigin := pr.In.Header.Get("Origin"); inOrigin != "" && originMatchesHost(inOrigin, pr.In.Host) {
				pr.Out.Header.Set("Origin", targetOrigin)
				pr.Out = pr.Out.WithContext(context.WithValue(pr.Out.Context(), incomingOriginKey{}, inOrigin))
			}

			if inReferer := pr.In.Header.Get("Referer"); inReferer != "" {
				if rewritten, ok := rewriteSameOriginReferer(inReferer, pr.In.Host, target); ok {
					pr.Out.Header.Set("Referer", rewritten)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.Request != nil {
				if inOrigin, ok := resp.Request.Context().Value(incomingOriginKey{}).(string); ok && inOrigin != "" {
					if resp.Header.Get("Access-Control-Allow-Origin") == targetOrigin {
						resp.Header.Set("Access-Control-Allow-Origin", inOrigin)
					}
				}
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					reqPath := strings.TrimRight(resp.Request.URL.Path, "/")
					if opts.OnLifecycleAction != nil && resp.Request.Method == http.MethodPost {
						switch strings.ToLower(reqPath) {
						case "/api/v1/operations/suspend":
							opts.OnLifecycleAction(true)
						case "/api/v1/operations/resume":
							opts.OnLifecycleAction(false)
						}
					}
					if opts.OnAuthToken != nil {
						if resp.Request.Method == http.MethodPost && isAuthMintEndpoint(reqPath) {
							if minted := peekAuthResponseToken(resp); minted != "" && !auth.IsServiceToken(minted) {
								opts.OnAuthToken(minted)
							}
						} else if !strings.EqualFold(reqPath, "/api/v1/auth/logout") {
							if tok := extractBearerToken(resp.Request); tok != "" && !auth.IsServiceToken(tok) {
								opts.OnAuthToken(tok)
							}
						}
					}
				}
			}

			ct := strings.ToLower(resp.Header.Get("Content-Type"))
			if strings.Contains(ct, "text/event-stream") {
				if resp.Header.Get("X-Accel-Buffering") == "" {
					resp.Header.Set("X-Accel-Buffering", "no")
				}
				if resp.Header.Get("Cache-Control") == "" {
					resp.Header.Set("Cache-Control", "no-cache")
				}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			if logger != nil {
				logger.Error("proxy_upstream_error",
					"method", r.Method,
					"path", r.URL.Path,
					"upstream", target.String(),
					"remote_addr", r.RemoteAddr,
					"status", http.StatusBadGateway,
					"error", err.Error(),
				)
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"code":    "upstream_unavailable",
					"message": fmt.Sprintf("failed to reach upstream %s: %v", target.String(), err),
				},
			})
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if auth.RequestContainsServiceToken(r) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("WWW-Authenticate", `Bearer realm="honkd"`)
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"code":    "unauthorized",
					"message": "invalid or expired token",
				},
			})
			return
		}
		isMut := opts.OnMutation != nil && isConfigMutatingRequest(r.Method, r.URL.Path)
		if isMut {
			opts.OnMutation(r.Method, r.URL.Path)
			defer opts.OnMutation(r.Method, r.URL.Path)
		}
		var rollback func()
		if nodeID, ok := parseDeleteNodeID(r.Method, r.URL.EscapedPath()); ok {
			rollback = cleanupRoutingBeforeNodeDelete(r.Context(), target, helperClient, r, nodeID, logger)
		}
		if rollback == nil {
			rp.ServeHTTP(w, r)
			return
		}
		cw := &statusCaptureWriter{ResponseWriter: w, status: http.StatusOK}
		rp.ServeHTTP(cw, r)
		if cw.status < 200 || cw.status >= 300 {
			rollback()
		}
	}), nil
}

func isConfigMutatingRequest(method, rawPath string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	lp := strings.ToLower(strings.TrimRight(rawPath, "/"))
	if strings.HasPrefix(lp, "/api/v1/auth/") {
		return false
	}
	return strings.HasPrefix(lp, "/api/v1/config") ||
		strings.HasPrefix(lp, "/api/v1/nodes") ||
		strings.HasPrefix(lp, "/api/v1/groups") ||
		strings.HasPrefix(lp, "/api/v1/subscriptions") ||
		strings.HasPrefix(lp, "/api/v1/providers")
}

type statusCaptureWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusCaptureWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCaptureWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(p)
}

func (w *statusCaptureWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *statusCaptureWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func extractBearerToken(r *http.Request) string {
	if r == nil {
		return ""
	}
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(authz) > 7 && strings.EqualFold(authz[:7], "Bearer ") {
		if tok := strings.TrimSpace(authz[7:]); tok != "" {
			return tok
		}
	}
	if tok := strings.TrimSpace(r.URL.Query().Get("token")); tok != "" {
		return tok
	}
	return ""
}

const maxAuthResponsePeekBytes = 64 * 1024

func isAuthMintEndpoint(cleanPath string) bool {
	switch strings.ToLower(cleanPath) {
	case "/api/v1/auth/login", "/api/v1/auth/setup", "/api/v1/auth/refresh":
		return true
	default:
		return false
	}
}

func peekAuthResponseToken(resp *http.Response) string {
	if resp == nil || resp.Body == nil {
		return ""
	}
	origBody := resp.Body
	buf, err := io.ReadAll(io.LimitReader(origBody, maxAuthResponsePeekBytes+1))
	if err != nil {
		resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), origBody))
		return ""
	}
	if len(buf) <= maxAuthResponsePeekBytes {
		_ = origBody.Close()
		resp.Body = io.NopCloser(bytes.NewReader(buf))
		if resp.ContentLength >= 0 {
			resp.ContentLength = int64(len(buf))
			resp.Header.Set("Content-Length", strconv.Itoa(len(buf)))
		}
	} else {
		resp.Body = &readCloserChain{
			Reader: io.MultiReader(bytes.NewReader(buf), origBody),
			Closer: origBody,
		}
		return ""
	}

	jsonBytes := buf
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		zr, zerr := gzip.NewReader(bytes.NewReader(buf))
		if zerr != nil {
			return ""
		}
		decoded, rerr := io.ReadAll(io.LimitReader(zr, maxAuthResponsePeekBytes))
		_ = zr.Close()
		if rerr != nil {
			return ""
		}
		jsonBytes = decoded
	}

	var payload struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		Data        *struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		} `json:"data"`
	}
	if err := json.Unmarshal(jsonBytes, &payload); err != nil {
		return ""
	}
	for _, c := range []string{payload.Token, payload.AccessToken} {
		if t := strings.TrimSpace(c); t != "" {
			return t
		}
	}
	if payload.Data != nil {
		for _, c := range []string{payload.Data.Token, payload.Data.AccessToken} {
			if t := strings.TrimSpace(c); t != "" {
				return t
			}
		}
	}
	return ""
}

type readCloserChain struct {
	io.Reader
	io.Closer
}

// ParseUpstream validates and normalizes an upstream honk-core base URL.
func ParseUpstream(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("upstream URL is empty")
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid upstream URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported upstream scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream URL %q missing host", raw)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	return u, nil
}

// originMatchesHost reports whether the Origin header value rawOrigin has a host
// (and effective port) matching reqHost case-insensitively, handling standard
// HTTP/HTTPS ports and IPv6 brackets cleanly.
func originMatchesHost(rawOrigin, reqHost string) bool {
	u, err := parseHTTPURL(rawOrigin)
	if err != nil {
		return false
	}
	return hostMatches(u.Host, u.Scheme, reqHost)
}

func rewriteSameOriginReferer(rawReferer, reqHost string, target *url.URL) (string, bool) {
	u, err := parseHTTPURL(rawReferer)
	if err != nil {
		return "", false
	}
	if !hostMatches(u.Host, u.Scheme, reqHost) {
		return "", false
	}
	u.Scheme = target.Scheme
	u.Host = target.Host
	return u.String(), true
}

func parseHTTPURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("empty URL")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, err
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("not a valid http(s) URL")
	}
	return u, nil
}

func hostMatches(urlHost, urlScheme, reqHost string) bool {
	h1, p1, ok1 := normalizeHostPort(urlHost, urlScheme)
	h2, p2, ok2 := normalizeHostPort(reqHost, urlScheme)
	if !ok1 || !ok2 {
		return false
	}
	return h1 == h2 && p1 == p2
}

func normalizeHostPort(hostport, scheme string) (host, port string, ok bool) {
	hostport = strings.TrimSpace(hostport)
	if hostport == "" {
		return "", "", false
	}

	defaultPort := ""
	switch strings.ToLower(scheme) {
	case "http":
		defaultPort = "80"
	case "https":
		defaultPort = "443"
	}

	// Bracketed IPv6 literal, with or without port (e.g. "[::1]" or "[::1]:9528").
	if strings.HasPrefix(hostport, "[") {
		if strings.HasSuffix(hostport, "]") {
			inner := hostport[1 : len(hostport)-1]
			if inner == "" || strings.ContainsAny(inner, "[]") {
				return "", "", false
			}
			return strings.ToLower(inner), defaultPort, true
		}
		h, p, err := net.SplitHostPort(hostport)
		if err != nil || h == "" || strings.ContainsAny(h, "[]") {
			return "", "", false
		}
		if p == "" {
			p = defaultPort
		}
		return strings.ToLower(h), p, true
	}

	// Standard host:port (IPv4 or hostname).
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		if h == "" || strings.ContainsAny(h, "[]") {
			return "", "", false
		}
		if p == "" {
			p = defaultPort
		}
		return strings.ToLower(h), p, true
	}

	// No port present. Allow a bare IPv6 literal if valid; reject other malformed colon strings.
	if strings.Contains(hostport, ":") {
		if ip := net.ParseIP(hostport); ip != nil {
			return strings.ToLower(hostport), defaultPort, true
		}
		return "", "", false
	}

	if strings.ContainsAny(hostport, "[]") {
		return "", "", false
	}

	return strings.ToLower(hostport), defaultPort, true
}

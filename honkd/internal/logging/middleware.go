package logging

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (sr *statusRecorder) WriteHeader(code int) {
	if sr.wroteHeader {
		return
	}
	sr.status = code
	sr.wroteHeader = true
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(b []byte) (int, error) {
	if !sr.wroteHeader {
		sr.WriteHeader(http.StatusOK)
	}
	return sr.ResponseWriter.Write(b)
}

// Flush forwards flushing to the underlying ResponseWriter for SSE streaming.
func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Hijack forwards connection hijacking when supported by the underlying writer.
func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacker not supported")
	}
	return h.Hijack()
}

// Unwrap exposes the underlying ResponseWriter for http.ResponseController.
func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	default:
		return false
	}
}

func isAuditMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

// HTTPMiddleware wraps next and emits structured HTTP access/audit logs:
//   - Always logs /sys/* requests (adding audit=true on POST/PUT/DELETE)
//   - Always logs /api/* non-2xx or mutating requests
//   - Always logs any 4xx or 5xx responses
//   - Skips noisy /ui/assets/* 200 responses unless logger level is debug
func HTTPMiddleware(logger *Logger, next http.Handler) http.Handler {
	if logger == nil {
		logger = Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{
			ResponseWriter: w,
			status:         http.StatusOK,
		}

		next.ServeHTTP(rec, r)

		durationMs := time.Since(start).Milliseconds()
		status := rec.status
		path := r.URL.Path
		method := r.Method

		isSys := strings.HasPrefix(path, "/sys/") || path == "/sys"
		isAPI := strings.HasPrefix(path, "/api/") || path == "/api"
		isStaticAsset := strings.HasPrefix(path, "/ui/assets/")
		isErrStatus := status >= 400
		isNon2xx := status < 200 || status >= 300

		// Skip noisy static /ui/assets/* 200s unless debug level is active.
		if isStaticAsset && status == http.StatusOK && !logger.Enabled(LevelDebug) {
			return
		}

		shouldLog := isSys || isErrStatus ||
			(isAPI && (isNon2xx || isMutatingMethod(method))) ||
			logger.Enabled(LevelDebug)
		if !shouldLog {
			return
		}

		attrs := []any{
			"method", method,
			"path", path,
			"status", status,
			"duration_ms", durationMs,
			"remote_addr", r.RemoteAddr,
		}
		if isSys && isAuditMethod(method) {
			attrs = append(attrs, "audit", true)
		}

		switch {
		case status >= 500:
			logger.Error("http_request", attrs...)
		case status >= 400:
			logger.Warn("http_request", attrs...)
		case isSys || (isAPI && (isNon2xx || isMutatingMethod(method))):
			logger.Info("http_request", attrs...)
		default:
			logger.Debug("http_request", attrs...)
		}
	})
}

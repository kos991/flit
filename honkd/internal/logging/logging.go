package logging

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	DefaultLogFile    = "/var/log/honkd/honkd.log"
	DefaultMaxSize    = 10 * 1024 * 1024 // 10 MiB
	DefaultMaxBackups = 5
	DefaultRingSize   = 1000
	MinTailLines      = 1
	MaxTailLines      = 2000
	DefaultTailLines  = 200
)

// Level represents structured logging severity.
type Level int

const (
	LevelDebug Level = iota
	LevelInfo
	LevelWarn
	LevelError
)

// ParseLevel parses a log level string ("debug", "info", "warn", "error").
func ParseLevel(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "info":
		return LevelInfo, nil
	case "debug":
		return LevelDebug, nil
	case "warn", "warning":
		return LevelWarn, nil
	case "error":
		return LevelError, nil
	default:
		return LevelInfo, fmt.Errorf("invalid log level %q (expected debug|info|warn|error)", s)
	}
}

// String returns the lowercase name of the log level.
func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "debug"
	case LevelInfo:
		return "info"
	case LevelWarn:
		return "warn"
	case LevelError:
		return "error"
	default:
		return "info"
	}
}

func (l Level) toSlog() slog.Level {
	switch l {
	case LevelDebug:
		return slog.LevelDebug
	case LevelInfo:
		return slog.LevelInfo
	case LevelWarn:
		return slog.LevelWarn
	case LevelError:
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// RingBuffer is a thread-safe fixed-capacity circular buffer of log lines.
type RingBuffer struct {
	mu    sync.RWMutex
	lines []string
	cap   int
	start int
	count int
}

// NewRingBuffer creates a ring buffer retaining up to capacity lines.
func NewRingBuffer(capacity int) *RingBuffer {
	if capacity <= 0 {
		capacity = DefaultRingSize
	}
	return &RingBuffer{
		lines: make([]string, capacity),
		cap:   capacity,
	}
}

// Push appends a line to the ring buffer, overwriting the oldest line if full.
func (r *RingBuffer) Push(line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.count < r.cap {
		r.lines[(r.start+r.count)%r.cap] = line
		r.count++
		return
	}
	r.lines[r.start] = line
	r.start = (r.start + 1) % r.cap
}

// Tail returns up to the last n lines in chronological order.
func (r *RingBuffer) Tail(n int) []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.count == 0 || n <= 0 {
		return []string{}
	}
	if n > r.count {
		n = r.count
	}
	out := make([]string, n)
	offset := r.count - n
	for i := 0; i < n; i++ {
		out[i] = r.lines[(r.start+offset+i)%r.cap]
	}
	return out
}

// Len returns the current number of stored lines.
func (r *RingBuffer) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.count
}

// RotatingFile is a size-based rotating log file writer.
type RotatingFile struct {
	mu         sync.Mutex
	path       string
	maxSize    int64
	maxBackups int
	file       *os.File
	curSize    int64
}

// OpenRotatingFile opens (or creates) a rotating log file at path.
func OpenRotatingFile(path string, maxSize int64, maxBackups int) (*RotatingFile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("log file path is empty")
	}
	if maxSize <= 0 {
		maxSize = DefaultMaxSize
	}
	if maxBackups <= 0 {
		maxBackups = DefaultMaxBackups
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open log file %q: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat log file %q: %w", path, err)
	}
	return &RotatingFile{
		path:       path,
		maxSize:    maxSize,
		maxBackups: maxBackups,
		file:       f,
		curSize:    info.Size(),
	}, nil
}

// Path returns the configured log file path.
func (rf *RotatingFile) Path() string {
	return rf.path
}

// Write appends p to the active log file, rotating beforehand if adding p
// would exceed maxSize.
func (rf *RotatingFile) Write(p []byte) (int, error) {
	rf.mu.Lock()
	defer rf.mu.Unlock()

	if rf.file == nil {
		return 0, errors.New("rotating file is closed")
	}
	if rf.curSize > 0 && rf.curSize+int64(len(p)) > rf.maxSize {
		if err := rf.rotateLocked(); err != nil {
			// Fall back to writing to current file if rotation fails.
			n, werr := rf.file.Write(p)
			rf.curSize += int64(n)
			return n, werr
		}
	}
	n, err := rf.file.Write(p)
	rf.curSize += int64(n)
	return n, err
}

func (rf *RotatingFile) rotateLocked() error {
	if rf.file != nil {
		_ = rf.file.Close()
		rf.file = nil
	}

	oldest := fmt.Sprintf("%s.%d", rf.path, rf.maxBackups)
	_ = os.Remove(oldest)

	for i := rf.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", rf.path, i)
		dst := fmt.Sprintf("%s.%d", rf.path, i+1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Rename(src, dst)
		}
	}

	if _, err := os.Stat(rf.path); err == nil {
		if err := os.Rename(rf.path, rf.path+".1"); err != nil {
			// Attempt to reopen existing file so logging continues.
			f, reopenErr := os.OpenFile(rf.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if reopenErr == nil {
				rf.file = f
				if info, serr := f.Stat(); serr == nil {
					rf.curSize = info.Size()
				}
			}
			return err
		}
	}

	f, err := os.OpenFile(rf.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	rf.file = f
	rf.curSize = 0
	return nil
}

// Close closes the underlying log file.
func (rf *RotatingFile) Close() error {
	rf.mu.Lock()
	defer rf.mu.Unlock()
	if rf.file == nil {
		return nil
	}
	err := rf.file.Close()
	rf.file = nil
	return err
}

// Config configures a structured Logger.
type Config struct {
	FilePath   string    // empty disables file logging
	Level      Level     // minimum severity level
	MaxSize    int64     // bytes per file before rotation (default 10MB)
	MaxBackups int       // rotated files to retain (default 5)
	RingSize   int       // in-memory ring buffer line capacity (default 1000)
	Stderr     io.Writer // defaults to os.Stderr
}

// Logger provides structured logging to stderr, an optional rotating file,
// and an in-memory ring buffer.
type Logger struct {
	level    Level
	stderr   io.Writer
	file     *RotatingFile
	filePath string
	ring     *RingBuffer
	slog     *slog.Logger
	warnErr  error
}

type fanoutWriter struct {
	mu      sync.Mutex
	stderr  io.Writer
	file    *RotatingFile
	ring    *RingBuffer
	partial bytes.Buffer
}

func (fw *fanoutWriter) Write(p []byte) (int, error) {
	fw.mu.Lock()
	defer fw.mu.Unlock()

	if fw.stderr != nil {
		_, _ = fw.stderr.Write(p)
	}
	if fw.file != nil {
		_, _ = fw.file.Write(p)
	}
	if fw.ring != nil {
		fw.partial.Write(p)
		for {
			b := fw.partial.Bytes()
			idx := bytes.IndexByte(b, '\n')
			if idx < 0 {
				break
			}
			line := string(b[:idx])
			fw.partial.Next(idx + 1)
			fw.ring.Push(line)
		}
	}
	return len(p), nil
}

// New constructs a Logger. If FilePath is non-empty and cannot be opened,
// a warning is emitted to stderr and the logger continues using stderr + ring buffer.
func New(cfg Config) *Logger {
	stderr := cfg.Stderr
	if stderr == nil {
		stderr = os.Stderr
	}
	ring := NewRingBuffer(cfg.RingSize)

	var rf *RotatingFile
	var warnErr error
	activePath := ""
	trimmedPath := strings.TrimSpace(cfg.FilePath)
	if trimmedPath != "" {
		f, err := OpenRotatingFile(trimmedPath, cfg.MaxSize, cfg.MaxBackups)
		if err != nil {
			warnErr = err
			fmt.Fprintf(stderr, "warn: failed to open log file %q (%v); continuing with stderr + ring buffer\n", trimmedPath, err)
		} else {
			rf = f
			activePath = trimmedPath
		}
	}

	fw := &fanoutWriter{
		stderr: stderr,
		file:   rf,
		ring:   ring,
	}

	handler := slog.NewTextHandler(fw, &slog.HandlerOptions{
		Level: cfg.Level.toSlog(),
	})

	return &Logger{
		level:    cfg.Level,
		stderr:   stderr,
		file:     rf,
		filePath: activePath,
		ring:     ring,
		slog:     slog.New(handler),
		warnErr:  warnErr,
	}
}

// Close closes any open rotating log file.
func (l *Logger) Close() error {
	if l == nil || l.file == nil {
		return nil
	}
	return l.file.Close()
}

// Level returns the configured minimum log level.
func (l *Logger) Level() Level {
	if l == nil {
		return LevelInfo
	}
	return l.level
}

// Enabled reports whether level would be emitted.
func (l *Logger) Enabled(level Level) bool {
	if l == nil {
		return false
	}
	return level >= l.level
}

// FilePath returns the active log file path, or "" if file logging is disabled/unavailable.
func (l *Logger) FilePath() string {
	if l == nil {
		return ""
	}
	return l.filePath
}

// FileOpenError returns any non-fatal error encountered while opening the log file.
func (l *Logger) FileOpenError() error {
	if l == nil {
		return nil
	}
	return l.warnErr
}

// Slog returns the underlying *slog.Logger.
func (l *Logger) Slog() *slog.Logger {
	if l == nil {
		return slog.Default()
	}
	return l.slog
}

// Debug emits a debug-level structured log entry.
func (l *Logger) Debug(msg string, args ...any) {
	if l != nil && l.slog != nil {
		l.slog.Debug(msg, args...)
	}
}

// Info emits an info-level structured log entry.
func (l *Logger) Info(msg string, args ...any) {
	if l != nil && l.slog != nil {
		l.slog.Info(msg, args...)
	}
}

// Warn emits a warn-level structured log entry.
func (l *Logger) Warn(msg string, args ...any) {
	if l != nil && l.slog != nil {
		l.slog.Warn(msg, args...)
	}
}

// Error emits an error-level structured log entry.
func (l *Logger) Error(msg string, args ...any) {
	if l != nil && l.slog != nil {
		l.slog.Error(msg, args...)
	}
}

// TailRing returns up to the last n lines from the in-memory ring buffer.
func (l *Logger) TailRing(n int) []string {
	if l == nil || l.ring == nil {
		return []string{}
	}
	return l.ring.Tail(ClampLines(n))
}

// ClampLines bounds a requested line count into [1, 2000], defaulting to 200 if <= 0.
func ClampLines(n int) int {
	if n <= 0 {
		return DefaultTailLines
	}
	if n < MinTailLines {
		return MinTailLines
	}
	if n > MaxTailLines {
		return MaxTailLines
	}
	return n
}

// ReadTailFile reads the last n lines from a log file (and its .1 rotated backup
// if the active file contains fewer than n lines).
func ReadTailFile(path string, n int) ([]string, error) {
	n = ClampLines(n)
	lines, err := readLastLines(path, n)
	if err != nil {
		return nil, err
	}
	if len(lines) < n {
		if prev, perr := readLastLines(path+".1", n-len(lines)); perr == nil && len(prev) > 0 {
			combined := make([]string, 0, len(prev)+len(lines))
			combined = append(combined, prev...)
			combined = append(combined, lines...)
			lines = combined
		}
	}
	if lines == nil {
		return []string{}, nil
	}
	return lines, nil
}

func readLastLines(path string, n int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ring := NewRingBuffer(n)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		ring.Push(scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ring.Tail(n), nil
}

// ReadJournald runs `journalctl -u <unit> -n <n> --no-pager` and returns the output lines.
func ReadJournald(ctx context.Context, unit string, n int) ([]string, error) {
	n = ClampLines(n)
	if strings.TrimSpace(unit) == "" {
		return nil, errors.New("systemd unit name is empty")
	}
	cmd := exec.CommandContext(ctx, "journalctl", "-u", unit, "-n", fmt.Sprintf("%d", n), "--no-pager")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			return nil, fmt.Errorf("journalctl -u %s: %w", unit, err)
		}
		return nil, fmt.Errorf("journalctl -u %s: %w: %s", unit, err, msg)
	}
	raw := strings.TrimRight(string(out), "\r\n")
	if raw == "" {
		return []string{}, nil
	}
	rawLines := strings.Split(raw, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		lines = append(lines, strings.TrimRight(line, "\r"))
	}
	return lines, nil
}

var defaultLogger atomic.Pointer[Logger]

// SetDefault installs l as the process-wide default logger.
func SetDefault(l *Logger) {
	defaultLogger.Store(l)
}

// Default returns the process-wide default logger, lazily initializing a
// stderr + ring buffer info logger if SetDefault has not been called.
func Default() *Logger {
	if l := defaultLogger.Load(); l != nil {
		return l
	}
	l := New(Config{Level: LevelInfo})
	if defaultLogger.CompareAndSwap(nil, l) {
		return l
	}
	return defaultLogger.Load()
}

package auth

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const maxTokenFileBytes = 4096

// TokenStore provides layered, reboot-proof and expiry-proof token resolution
// for internal supervisors (such as Guardian):
//  1. Primary: <dataDir>/state/guardian.token (0600 local supervisor token
//     starting with "hnk1_svc_", automatically re-read when updated on disk).
//  2. Fallback: verified user bearer token in memory / persisted at
//     <dataDir>/state/session.token (0600).
type TokenStore struct {
	dataDir           string
	guardianTokenPath string
	sessionTokenPath  string

	mu                    sync.Mutex
	guardianToken         string
	guardianTokenMtime    time.Time
	rejectedGuardianToken string
	sessionToken          string
}

// NewTokenStore creates a layered TokenStore rooted at dataDir and loads any
// previously persisted session.token from disk.
func NewTokenStore(dataDir string) *TokenStore {
	trimmed := strings.TrimSpace(dataDir)
	s := &TokenStore{
		dataDir: trimmed,
	}
	if trimmed != "" {
		stateDir := filepath.Join(trimmed, "state")
		s.guardianTokenPath = filepath.Join(stateDir, "guardian.token")
		s.sessionTokenPath = filepath.Join(stateDir, "session.token")
		if tok := readTokenFile(s.sessionTokenPath); tok != "" && !IsServiceToken(tok) {
			s.sessionToken = tok
		}
	}
	return s
}

// GuardianTokenPath returns the expected path to guardian.token (or "" if unset).
func (s *TokenStore) GuardianTokenPath() string {
	if s == nil {
		return ""
	}
	return s.guardianTokenPath
}

// SessionTokenPath returns the expected path to session.token (or "" if unset).
func (s *TokenStore) SessionTokenPath() string {
	if s == nil {
		return ""
	}
	return s.sessionTokenPath
}

// HasSessionToken reports whether token is already persisted as the active
// verified user session token (both in memory and on disk when configured).
func (s *TokenStore) HasSessionToken(token string) bool {
	if s == nil {
		return false
	}
	tok := strings.TrimSpace(token)
	if tok == "" || IsServiceToken(tok) {
		return false
	}
	s.mu.Lock()
	matched := s.sessionToken == tok
	path := s.sessionTokenPath
	s.mu.Unlock()
	if !matched {
		return false
	}
	if path == "" {
		return true
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir() && info.Size() > 0
}

// InvalidateToken marks a rejected token invalid so callers immediately fall
// back to the next layer instead of retrying a stale guardian.token or expired
// session.token forever. If guardian.token is later rotated to a new value on
// disk, it will automatically become active again.
func (s *TokenStore) InvalidateToken(token string) {
	if s == nil {
		return
	}
	tok := strings.TrimSpace(token)
	if tok == "" {
		return
	}
	s.mu.Lock()
	if IsServiceToken(tok) {
		s.rejectedGuardianToken = tok
		if s.guardianToken == tok {
			s.guardianToken = ""
		}
		s.mu.Unlock()
		return
	}
	removeSessionFile := false
	targetPath := s.sessionTokenPath
	if s.sessionToken == tok {
		s.sessionToken = ""
		removeSessionFile = targetPath != ""
	}
	s.mu.Unlock()
	if removeSessionFile {
		_ = os.Remove(targetPath)
	}
}

// SaveSessionToken records a verified user bearer token in memory and persists
// it to <dataDir>/state/session.token with 0600 permissions.
// Service tokens ("hnk1_svc_*") and empty strings are ignored.
func (s *TokenStore) SaveSessionToken(token string) {
	if s == nil {
		return
	}
	tok := strings.TrimSpace(token)
	if tok == "" || IsServiceToken(tok) {
		return
	}

	s.mu.Lock()
	if s.sessionToken == tok {
		// Still ensure the file exists on disk if dataDir is configured.
		if s.sessionTokenPath == "" {
			s.mu.Unlock()
			return
		}
		if info, err := os.Stat(s.sessionTokenPath); err == nil && !info.IsDir() && info.Size() > 0 {
			s.mu.Unlock()
			return
		}
	}
	s.sessionToken = tok
	targetPath := s.sessionTokenPath
	s.mu.Unlock()

	if targetPath != "" {
		_ = writeSecretFileAtomic(targetPath, tok+"\n")
	}
}

// Token resolves the highest-priority valid internal auth token:
//  1. <dataDir>/state/guardian.token (must start with "hnk1_svc_"; re-read when
//     file mtime or content changes).
//  2. Latest verified user session token in memory (or <dataDir>/state/session.token).
func (s *TokenStore) Token() string {
	if s == nil {
		return ""
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.guardianTokenPath != "" {
		if info, err := os.Stat(s.guardianTokenPath); err == nil && !info.IsDir() {
			mtime := info.ModTime()
			// Always re-read when mtime changes (or when uncached); reading the
			// <=4 KiB file directly also guards against coarse filesystem mtime ticks.
			tok := readTokenFile(s.guardianTokenPath)
			if IsServiceToken(tok) {
				if s.rejectedGuardianToken != "" && tok != s.rejectedGuardianToken {
					s.rejectedGuardianToken = ""
				}
				if tok != s.rejectedGuardianToken {
					s.guardianToken = tok
					s.guardianTokenMtime = mtime
					return tok
				}
			}
			s.guardianToken = ""
			s.guardianTokenMtime = time.Time{}
		} else {
			s.guardianToken = ""
			s.guardianTokenMtime = time.Time{}
			s.rejectedGuardianToken = ""
		}
	}

	if s.sessionToken != "" {
		return s.sessionToken
	}
	if s.sessionTokenPath != "" {
		if tok := readTokenFile(s.sessionTokenPath); tok != "" && !IsServiceToken(tok) {
			s.sessionToken = tok
			return tok
		}
	}
	return ""
}

func readTokenFile(path string) string {
	if strings.TrimSpace(path) == "" {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxTokenFileBytes))
	if err != nil {
		return ""
	}
	// Take first non-empty trimmed line.
	for _, line := range strings.Split(string(raw), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			return t
		}
	}
	return ""
}

func writeSecretFileAtomic(path string, content string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tok-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := io.WriteString(tmp, content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		// Windows fallback if destination exists and Rename cannot overwrite.
		_ = os.Remove(path)
		if err2 := os.Rename(tmpName, path); err2 != nil {
			return fmt.Errorf("rename %s: %w", path, err)
		}
	}
	_ = os.Chmod(path, 0o600)
	cleanup = false
	return nil
}

package backup

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

const (
	// MaxRestoreFileSize caps individual file size during restore (64 MiB).
	MaxRestoreFileSize = 64 * 1024 * 1024
	// MaxRestoreTotalSize caps total extracted bytes during restore (256 MiB).
	MaxRestoreTotalSize = 256 * 1024 * 1024
)

// BackupResult summarizes a created backup archive.
type BackupResult struct {
	SourceDir string `json:"source_dir"`
	Output    string `json:"output,omitempty"`
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
}

// RestoreResult summarizes a completed restore operation.
type RestoreResult struct {
	Archive      string `json:"archive"`
	TargetDir    string `json:"target_dir"`
	SnapshotPath string `json:"snapshot_path,omitempty"`
	Files        int    `json:"files"`
	Bytes        int64  `json:"bytes"`
}

// Create writes a tar.gz backup of srcDir to dstPath atomically.
func Create(srcDir, dstPath string) (*BackupResult, error) {
	if strings.TrimSpace(srcDir) == "" {
		return nil, errors.New("source directory is empty")
	}
	if strings.TrimSpace(dstPath) == "" {
		return nil, errors.New("destination archive path is empty")
	}

	parent := filepath.Dir(dstPath)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return nil, fmt.Errorf("create output directory: %w", err)
	}

	tmp, err := os.CreateTemp(parent, ".honk-backup-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp backup file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	res, err := WriteArchive(srcDir, tmp)
	if closeErr := tmp.Close(); err == nil && closeErr != nil {
		err = closeErr
	}
	if err != nil {
		return nil, err
	}

	if err := os.Rename(tmpPath, dstPath); err != nil {
		return nil, fmt.Errorf("finalize backup file: %w", err)
	}
	cleanup = false

	res.Output = dstPath
	return res, nil
}

// WriteArchive streams a tar.gz archive of srcDir to w.
func WriteArchive(srcDir string, w io.Writer) (*BackupResult, error) {
	info, err := os.Stat(srcDir)
	if err != nil {
		return nil, fmt.Errorf("stat source directory %q: %w", srcDir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("source path %q is not a directory", srcDir)
	}

	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)

	res := &BackupResult{SourceDir: srcDir}

	walkErr := filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}

		fi, err := d.Info()
		if err != nil {
			return err
		}

		// Only archive directories and regular files for safe, portable config backups.
		mode := fi.Mode()
		if !mode.IsDir() && !mode.IsRegular() {
			return nil
		}

		hdr, err := tar.FileInfoHeader(fi, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if mode.IsDir() && !strings.HasSuffix(hdr.Name, "/") {
			hdr.Name += "/"
		}

		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}

		if mode.IsRegular() {
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(tw, f)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			res.Files++
			res.Bytes += n
		}
		return nil
	})

	twErr := tw.Close()
	gzErr := gz.Close()

	if walkErr != nil {
		return nil, walkErr
	}
	if twErr != nil {
		return nil, twErr
	}
	if gzErr != nil {
		return nil, gzErr
	}
	return res, nil
}

// Restore safely extracts a tar.gz backup into dstDir.
// Before modifying dstDir, it validates the entire archive against path traversal
// and creates a pre-restore snapshot if dstDir already contains files.
func Restore(archivePath, dstDir string) (*RestoreResult, error) {
	if strings.TrimSpace(archivePath) == "" {
		return nil, errors.New("archive path is empty")
	}
	if strings.TrimSpace(dstDir) == "" {
		return nil, errors.New("target directory is empty")
	}

	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return nil, fmt.Errorf("resolve target directory: %w", err)
	}

	// Reject restoring into a symlink target directory.
	if info, lerr := os.Lstat(absDst); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("target directory %q must not be a symlink", absDst)
	}

	// Pass 1: validate the entire archive before touching disk.
	if err := validateArchive(archivePath); err != nil {
		return nil, fmt.Errorf("invalid backup archive: %w", err)
	}

	res := &RestoreResult{
		Archive:   archivePath,
		TargetDir: absDst,
	}

	// Take a pre-restore snapshot if dstDir already exists and is non-empty.
	dstExists := false
	if _, serr := os.Lstat(absDst); serr == nil {
		dstExists = true
		if entries, err := os.ReadDir(absDst); err == nil && len(entries) > 0 {
			stamp := time.Now().UTC().Format("20060102-150405")
			snapshotPath := filepath.Join(
				filepath.Dir(absDst),
				fmt.Sprintf("%s.pre-restore-%s.tar.gz", filepath.Base(absDst), stamp),
			)
			if _, err := Create(absDst, snapshotPath); err != nil {
				return nil, fmt.Errorf("create pre-restore snapshot: %w", err)
			}
			res.SnapshotPath = snapshotPath
		}
	}

	parentDir := filepath.Dir(absDst)
	if err := os.MkdirAll(parentDir, 0o755); err != nil {
		return res, fmt.Errorf("create parent directory: %w", err)
	}

	// Pass 2: extract validated entries into a clean staging directory so
	// mid-stream errors never corrupt absDst and pre-existing symlinks or stale
	// files in absDst cannot be followed or left behind.
	stageDir, err := os.MkdirTemp(parentDir, ".honk-restore-stage-*")
	if err != nil {
		return res, fmt.Errorf("create restore staging directory: %w", err)
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	f, err := os.Open(archivePath)
	if err != nil {
		return res, err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return res, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return res, err
		}

		rel, err := sanitizeArchivePath(hdr.Name)
		if err != nil {
			return res, err
		}
		if rel == "." {
			continue
		}

		targetPath := filepath.Join(stageDir, filepath.FromSlash(rel))
		if !isWithinDir(stageDir, targetPath) {
			return res, fmt.Errorf("archive entry %q escapes target directory", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			mode := fs.FileMode(hdr.Mode).Perm()
			if mode == 0 {
				mode = 0o755
			}
			if err := os.MkdirAll(targetPath, mode); err != nil {
				return res, err
			}
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > MaxRestoreFileSize {
				return res, fmt.Errorf("archive entry %q exceeds size limit", hdr.Name)
			}
			totalBytes += hdr.Size
			if totalBytes > MaxRestoreTotalSize {
				return res, errors.New("archive exceeds total restore size limit")
			}

			parent := filepath.Dir(targetPath)
			if err := os.MkdirAll(parent, 0o755); err != nil {
				return res, err
			}

			mode := fs.FileMode(hdr.Mode).Perm()
			if mode == 0 {
				mode = 0o644
			}

			n, err := writeFileAtomic(targetPath, io.LimitReader(tr, MaxRestoreFileSize+1), mode)
			if err != nil {
				return res, err
			}
			if n > MaxRestoreFileSize {
				return res, fmt.Errorf("archive entry %q exceeded max file size", hdr.Name)
			}
			res.Files++
			res.Bytes += n
		default:
			// Disallow symlinks, hardlinks, device nodes, etc.
			return res, fmt.Errorf("unsupported tar entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
	}

	// Atomically swap staging directory into absDst.
	if err := swapDir(stageDir, absDst, dstExists); err != nil {
		return res, fmt.Errorf("replace target directory: %w", err)
	}
	cleanupStage = false

	return res, nil
}

func swapDir(stageDir, absDst string, dstExists bool) error {
	if !dstExists {
		return os.Rename(stageDir, absDst)
	}
	backupDir := filepath.Join(
		filepath.Dir(absDst),
		fmt.Sprintf(".%s.restore-old-%d", filepath.Base(absDst), time.Now().UnixNano()),
	)
	if err := os.Rename(absDst, backupDir); err != nil {
		return err
	}
	if err := os.Rename(stageDir, absDst); err != nil {
		// Best-effort rollback to keep original directory intact.
		_ = os.Rename(backupDir, absDst)
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}

func validateArchive(archivePath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var totalBytes int64
	entries := 0

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		entries++

		if _, err := sanitizeArchivePath(hdr.Name); err != nil {
			return err
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			// ok
		case tar.TypeReg, tar.TypeRegA:
			if hdr.Size < 0 || hdr.Size > MaxRestoreFileSize {
				return fmt.Errorf("entry %q size %d out of bounds", hdr.Name, hdr.Size)
			}
			totalBytes += hdr.Size
			if totalBytes > MaxRestoreTotalSize {
				return errors.New("archive total size exceeds limit")
			}
		default:
			return fmt.Errorf("unsupported entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}

	if entries == 0 {
		return errors.New("archive is empty")
	}
	return nil
}

func sanitizeArchivePath(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("empty archive entry path")
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("null byte in archive entry %q", raw)
	}
	// Reject backslashes (Windows-style traversal inside tar) and drive letters.
	if strings.Contains(raw, "\\") {
		return "", fmt.Errorf("backslash not allowed in archive entry %q", raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("absolute path not allowed in archive entry %q", raw)
	}

	cleaned := path.Clean(raw)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("path traversal detected in archive entry %q", raw)
	}
	return cleaned, nil
}

func isWithinDir(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func writeFileAtomic(targetPath string, r io.Reader, mode fs.FileMode) (int64, error) {
	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".honk-restore-*.tmp")
	if err != nil {
		return 0, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	n, copyErr := io.Copy(tmp, r)
	chmodErr := tmp.Chmod(mode)
	closeErr := tmp.Close()

	if copyErr != nil {
		return n, copyErr
	}
	if chmodErr != nil {
		return n, chmodErr
	}
	if closeErr != nil {
		return n, closeErr
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		return n, err
	}
	cleanup = false
	return n, nil
}

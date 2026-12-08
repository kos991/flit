package backup

import (
	"archive/tar"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestBackupAndRestoreRoundTrip(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "config.d"), 0o755); err != nil {
		t.Fatal(err)
	}

	wantFiles := map[string]string{
		"config.dae":            "global { log_level: info }\n",
		"api.dae":               "api { listen: '127.0.0.1:9527' }\n",
		"config.d/10-nodes.dae": "node { }\n",
	}
	for rel, content := range wantFiles {
		p := filepath.Join(srcDir, filepath.FromSlash(rel))
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	archivePath := filepath.Join(t.TempDir(), "honk-backup.tar.gz")
	bres, err := Create(srcDir, archivePath)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if bres.Files != len(wantFiles) {
		t.Fatalf("expected %d archived files, got %d", len(wantFiles), bres.Files)
	}

	// Restore into an existing non-empty directory to verify pre-restore snapshot
	// and stale file cleanup.
	dstParent := t.TempDir()
	dstDir := filepath.Join(dstParent, "honk")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "config.dae"), []byte("old-config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dstDir, "stale.dae"), []byte("should-be-removed"), 0o600); err != nil {
		t.Fatal(err)
	}

	rres, err := Restore(archivePath, dstDir)
	if err != nil {
		t.Fatalf("Restore failed: %v", err)
	}
	if rres.Files != len(wantFiles) {
		t.Fatalf("expected %d restored files, got %d", len(wantFiles), rres.Files)
	}
	if rres.SnapshotPath == "" {
		t.Fatalf("expected pre-restore snapshot to be created")
	}
	if _, err := os.Stat(rres.SnapshotPath); err != nil {
		t.Fatalf("pre-restore snapshot file missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dstDir, "stale.dae")); !os.IsNotExist(err) {
		t.Fatalf("expected stale.dae to be removed during atomic directory swap, got err=%v", err)
	}

	for rel, want := range wantFiles {
		got, err := os.ReadFile(filepath.Join(dstDir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("missing restored file %s: %v", rel, err)
		}
		if string(got) != want {
			t.Fatalf("file %s content mismatch: got %q, want %q", rel, string(got), want)
		}
	}
}

func TestRestoreRejectsPathTraversal(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "evil.tar.gz")
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	payload := []byte("pwned")
	if err := tw.WriteHeader(&tar.Header{
		Name:     "../escaped.txt",
		Mode:     0o644,
		Size:     int64(len(payload)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	f.Close()

	dstDir := filepath.Join(t.TempDir(), "target")
	if _, err := Restore(archivePath, dstDir); err == nil {
		t.Fatalf("expected path traversal archive to be rejected")
	}
}

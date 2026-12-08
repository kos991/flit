package bundle

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Asset describes a single compressed runtime artifact embedded inside honkd.
type Asset struct {
	Name           string      `json:"name"`
	DestPath       string      `json:"dest_path"`
	Mode           fs.FileMode `json:"mode"`
	Symlink        string      `json:"symlink,omitempty"`
	CompressedSize int64       `json:"compressed_size"`
	SHA256         string      `json:"sha256"`
}

// Entry pairs an Asset descriptor with its raw gzip-compressed payload.
type Entry struct {
	Asset      Asset
	Compressed []byte
}

// ExtractOptions controls how embedded runtime assets are extracted to disk.
type ExtractOptions struct {
	DryRun    bool
	ForceBin  bool
	ConfigDir string // defaults to /etc/honk
	DataDir   string // defaults to /var/lib/honk
	HonkBin   string // defaults to /usr/local/bin/honk-core
	BinDir    string // defaults to /usr/local/bin
}

// ExtractStep records one file or symlink extraction action.
type ExtractStep struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Action string `json:"action"` // extracted, overwritten, skipped, would_extract, would_overwrite, linked, would_link
	Kind   string `json:"kind"`   // file, symlink
	Bytes  int64  `json:"bytes,omitempty"`
	Reason string `json:"reason,omitempty"`
}

type assetSpec struct {
	name     string
	relPath  string // relative to embed root; "{arch}" replaced with amd64/arm64
	destPath string
	mode     fs.FileMode
	symlink  string
}

var defaultAssetSpecs = []assetSpec{
	{
		name:     "honk-core",
		relPath:  "assets/{arch}/honk-core.gz",
		destPath: "/usr/local/bin/honk-core",
		mode:     0o755,
	},
	{
		name:     "oxidns",
		relPath:  "assets/{arch}/oxidns.gz",
		destPath: "/usr/local/bin/oxidns",
		mode:     0o755,
	},
	{
		name:     "nexttrace",
		relPath:  "assets/{arch}/nexttrace.gz",
		destPath: "/var/lib/honk/tools/nexttrace",
		mode:     0o755,
		symlink:  "/usr/local/bin/nexttrace",
	},
	{
		name:     "netbird",
		relPath:  "assets/{arch}/netbird.gz",
		destPath: "/usr/local/bin/netbird",
		mode:     0o755,
	},
	{
		name:     "tcpfit",
		relPath:  "assets/common/tcpfit.gz",
		destPath: "/usr/local/bin/tcpfit",
		mode:     0o755,
	},
	{
		name:     "geoip.dat",
		relPath:  "assets/common/geoip.dat.gz",
		destPath: "/var/lib/honk/geoip.dat",
		mode:     0o644,
	},
	{
		name:     "geosite.dat",
		relPath:  "assets/common/geosite.dat.gz",
		destPath: "/var/lib/honk/geosite.dat",
		mode:     0o644,
	},
	{
		name:     "cn_ip.txt",
		relPath:  "assets/common/cn_ip.txt.gz",
		destPath: "/var/lib/honk/oxidns/cn_ip.txt",
		mode:     0o644,
	},
	{
		name:     "pkt-qos.nft",
		relPath:  "assets/common/pkt-qos.nft.gz",
		destPath: "/etc/honk/pkt-qos.nft",
		mode:     0o644,
	},
	{
		name:     "quic-reject.nft",
		relPath:  "assets/common/quic-reject.nft.gz",
		destPath: "/etc/honk/quic-reject.nft",
		mode:     0o644,
	},
}

func loadFromEmbedFS(fsys fs.FS, arch string) []Entry {
	var out []Entry
	for _, spec := range defaultAssetSpecs {
		embedPath := strings.ReplaceAll(spec.relPath, "{arch}", arch)
		raw, err := fs.ReadFile(fsys, embedPath)
		if err != nil || len(raw) == 0 {
			continue
		}
		sum := sha256.Sum256(raw)
		out = append(out, Entry{
			Asset: Asset{
				Name:           spec.name,
				DestPath:       spec.destPath,
				Mode:           spec.mode,
				Symlink:        spec.symlink,
				CompressedSize: int64(len(raw)),
				SHA256:         hex.EncodeToString(sum[:]),
			},
			Compressed: raw,
		})
	}
	return out
}

func assetsFromEntries(entries []Entry) []Asset {
	if len(entries) == 0 {
		return nil
	}
	out := make([]Asset, len(entries))
	for i, e := range entries {
		out[i] = e.Asset
	}
	return out
}

// HasAsset reports whether a named runtime asset is embedded in this binary.
func HasAsset(name string) bool {
	for _, e := range embeddedEntries() {
		if e.Asset.Name == name {
			return true
		}
	}
	return false
}

// Extract decompresses all embedded runtime assets to their destination paths.
func Extract(opts ExtractOptions) ([]ExtractStep, error) {
	return ExtractEntries(embeddedEntries(), opts)
}

// ExtractAsset decompresses a single named embedded runtime asset to its destination path.
func ExtractAsset(name string, opts ExtractOptions) ([]ExtractStep, error) {
	var matched []Entry
	for _, e := range embeddedEntries() {
		if e.Asset.Name == name {
			matched = append(matched, e)
		}
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("embedded asset %q not found", name)
	}
	return ExtractEntries(matched, opts)
}

func remapPath(defaultPath, assetName string, opts ExtractOptions) string {
	cfgDir := strings.TrimSpace(opts.ConfigDir)
	dataDir := strings.TrimSpace(opts.DataDir)
	honkBin := strings.TrimSpace(opts.HonkBin)
	binDir := strings.TrimSpace(opts.BinDir)

	if assetName == "honk-core" && honkBin != "" {
		return honkBin
	}
	if strings.HasPrefix(defaultPath, "/etc/honk/") && cfgDir != "" {
		rel := strings.TrimPrefix(defaultPath, "/etc/honk/")
		return filepath.Join(cfgDir, filepath.FromSlash(rel))
	}
	if strings.HasPrefix(defaultPath, "/var/lib/honk/") && dataDir != "" {
		rel := strings.TrimPrefix(defaultPath, "/var/lib/honk/")
		return filepath.Join(dataDir, filepath.FromSlash(rel))
	}
	if strings.HasPrefix(defaultPath, "/usr/local/bin/") && binDir != "" {
		rel := strings.TrimPrefix(defaultPath, "/usr/local/bin/")
		return filepath.Join(binDir, filepath.FromSlash(rel))
	}
	return filepath.FromSlash(defaultPath)
}

// ExtractEntries decompresses the given entries according to opts.
func ExtractEntries(entries []Entry, opts ExtractOptions) ([]ExtractStep, error) {
	steps := make([]ExtractStep, 0, len(entries)+1)

	for _, entry := range entries {
		destPath := remapPath(entry.Asset.DestPath, entry.Asset.Name, opts)
		step, err := extractOne(entry, destPath, opts)
		if err != nil {
			return steps, err
		}
		steps = append(steps, step)

		if entry.Asset.Symlink != "" {
			linkPath := remapPath(entry.Asset.Symlink, "", opts)
			lstep, err := ensureSymlink(entry.Asset.Name, destPath, linkPath, opts)
			if err != nil {
				return steps, err
			}
			steps = append(steps, lstep)
		}
	}

	return steps, nil
}

func extractOne(entry Entry, destPath string, opts ExtractOptions) (ExtractStep, error) {
	_, err := os.Stat(destPath)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return ExtractStep{}, err
	}

	if exists && !opts.ForceBin {
		return ExtractStep{
			Name:   entry.Asset.Name,
			Path:   destPath,
			Action: "skipped",
			Kind:   "file",
			Reason: "exists (use --force-bin to overwrite)",
		}, nil
	}

	if opts.DryRun {
		action := "would_extract"
		if exists {
			action = "would_overwrite"
		}
		return ExtractStep{
			Name:   entry.Asset.Name,
			Path:   destPath,
			Action: action,
			Kind:   "file",
		}, nil
	}

	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return ExtractStep{}, fmt.Errorf("mkdir %q: %w", filepath.Dir(destPath), err)
	}

	gzr, err := gzip.NewReader(bytes.NewReader(entry.Compressed))
	if err != nil {
		return ExtractStep{}, fmt.Errorf("gunzip %s: %w", entry.Asset.Name, err)
	}
	defer gzr.Close()

	mode := entry.Asset.Mode
	if mode == 0 {
		mode = 0o644
	}

	tmpPath := destPath + ".honkd-tmp"
	out, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return ExtractStep{}, fmt.Errorf("create temp file %q: %w", tmpPath, err)
	}
	written, copyErr := io.Copy(out, gzr)
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(tmpPath)
		return ExtractStep{}, fmt.Errorf("extract %s: %w", entry.Asset.Name, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return ExtractStep{}, fmt.Errorf("close %s: %w", tmpPath, closeErr)
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		_ = os.Remove(tmpPath)
		return ExtractStep{}, fmt.Errorf("chmod %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return ExtractStep{}, fmt.Errorf("install %s -> %s: %w", entry.Asset.Name, destPath, err)
	}

	action := "extracted"
	if exists {
		action = "overwritten"
	}
	return ExtractStep{
		Name:   entry.Asset.Name,
		Path:   destPath,
		Action: action,
		Kind:   "file",
		Bytes:  written,
	}, nil
}

func ensureSymlink(assetName, targetPath, linkPath string, opts ExtractOptions) (ExtractStep, error) {
	info, err := os.Lstat(linkPath)
	exists := err == nil
	if err != nil && !os.IsNotExist(err) {
		return ExtractStep{}, err
	}

	if exists {
		if info.Mode()&os.ModeSymlink != 0 {
			if cur, rerr := os.Readlink(linkPath); rerr == nil && cur == targetPath {
				return ExtractStep{
					Name:   assetName,
					Path:   linkPath,
					Action: "skipped",
					Kind:   "symlink",
					Reason: "already linked -> " + targetPath,
				}, nil
			}
		}
		if !opts.ForceBin {
			return ExtractStep{
				Name:   assetName,
				Path:   linkPath,
				Action: "skipped",
				Kind:   "symlink",
				Reason: "exists (use --force-bin to overwrite)",
			}, nil
		}
	}

	if opts.DryRun {
		return ExtractStep{
			Name:   assetName,
			Path:   linkPath,
			Action: "would_link",
			Kind:   "symlink",
			Reason: "-> " + targetPath,
		}, nil
	}

	if err := os.MkdirAll(filepath.Dir(linkPath), 0o755); err != nil {
		return ExtractStep{}, fmt.Errorf("mkdir %q: %w", filepath.Dir(linkPath), err)
	}
	if exists {
		if err := os.Remove(linkPath); err != nil {
			return ExtractStep{}, fmt.Errorf("remove existing %q: %w", linkPath, err)
		}
	}
	if err := os.Symlink(targetPath, linkPath); err != nil {
		return ExtractStep{}, fmt.Errorf("symlink %q -> %q: %w", linkPath, targetPath, err)
	}
	return ExtractStep{
		Name:   assetName,
		Path:   linkPath,
		Action: "linked",
		Kind:   "symlink",
		Reason: "-> " + targetPath,
	}, nil
}

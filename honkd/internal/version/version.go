package version

import (
	"fmt"
	"runtime"
	"strings"

	"honkd/internal/bundle"
)

// Build-time metadata, injectable via -ldflags.
var (
	Version   = "dev"
	Commit    = "none"
	BuildTime = "unknown"
)

// Info describes the running honkd build.
type Info struct {
	Version        string         `json:"version"`
	Commit         string         `json:"commit"`
	BuildTime      string         `json:"build_time"`
	GoVersion      string         `json:"go_version"`
	OS             string         `json:"os"`
	Arch           string         `json:"arch"`
	BundleEmbedded bool           `json:"bundle_embedded"`
	BundleAssets   []bundle.Asset `json:"bundle_assets,omitempty"`
}

// Get returns structured build metadata.
func Get() Info {
	embedded := bundle.Embedded()
	var assets []bundle.Asset
	if embedded {
		assets = bundle.Assets()
	}
	return Info{
		Version:        Version,
		Commit:         Commit,
		BuildTime:      BuildTime,
		GoVersion:      runtime.Version(),
		OS:             runtime.GOOS,
		Arch:           runtime.GOARCH,
		BundleEmbedded: embedded,
		BundleAssets:   assets,
	}
}

// String returns a human-readable version summary, listing embedded bundle assets when present.
func String() string {
	info := Get()
	var sb strings.Builder
	fmt.Fprintf(&sb, "honkd %s (commit=%s, built=%s, %s %s/%s, bundle_embedded=%v)",
		info.Version, info.Commit, info.BuildTime, info.GoVersion, info.OS, info.Arch, info.BundleEmbedded)
	if info.BundleEmbedded && len(info.BundleAssets) > 0 {
		sb.WriteString("\nEmbedded runtime bundle assets:")
		for _, a := range info.BundleAssets {
			extra := ""
			if a.Symlink != "" {
				extra = fmt.Sprintf(" (symlink %s)", a.Symlink)
			}
			shortSHA := a.SHA256
			if len(shortSHA) > 12 {
				shortSHA = shortSHA[:12]
			}
			fmt.Fprintf(&sb, "\n  - %-16s -> %s%s (%d bytes gz, sha256=%s)",
				a.Name, a.DestPath, extra, a.CompressedSize, shortSHA)
		}
	}
	return sb.String()
}

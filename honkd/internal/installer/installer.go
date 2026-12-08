package installer

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"honkd/internal/bundle"
	"honkd/internal/doctor"
)

// Options controls honkd install/init behavior.
type Options struct {
	DryRun          bool
	LanInterface    string
	Listen          string
	HonkListen      string
	ForceConfig     bool
	ForceBin        bool
	ConfigDir       string
	DataDir         string
	LogDir          string
	LogFile         string
	SystemdDir      string
	HonkBin         string
	HonkdBin        string
	BinDir          string
	SkipSystemd     bool
	BundleExtractor func(bundle.ExtractOptions) ([]bundle.ExtractStep, error)
}

// Step records a single directory or file action taken (or planned in dry-run).
type Step struct {
	Path   string `json:"path"`
	Action string `json:"action"` // "created", "overwritten", "skipped", "would_create", "would_overwrite", "extracted", "would_extract", "linked", "would_link"
	Kind   string `json:"kind"`   // "dir", "file", or "symlink"
	Reason string `json:"reason,omitempty"`
}

// Result summarizes an installer run.
type Result struct {
	DryRun         bool   `json:"dry_run"`
	LanInterface   string `json:"lan_interface"`
	ConfigDir      string `json:"config_dir"`
	DataDir        string `json:"data_dir"`
	LogDir         string `json:"log_dir,omitempty"`
	SystemdDir     string `json:"systemd_dir,omitempty"`
	BundleEmbedded bool   `json:"bundle_embedded"`
	Steps          []Step `json:"steps"`
}

// DefaultOptions returns production Linux defaults for honkd install.
func DefaultOptions() Options {
	return Options{
		Listen:     ":9528",
		HonkListen: "127.0.0.1:9527",
		ConfigDir:  "/etc/honk",
		DataDir:    "/var/lib/honk",
		LogDir:     "/var/log/honkd",
		LogFile:    "/var/log/honkd/honkd.log",
		SystemdDir: "/etc/systemd/system",
		HonkBin:    "/usr/local/bin/honk-core",
		HonkdBin:   "/usr/local/bin/honkd",
		BinDir:     "/usr/local/bin",
	}
}

type plannedFile struct {
	path     string
	tmplName string
	tmpl     string
	mode     fs.FileMode
}

// Run initializes honk-core and honkd config skeletons, log directory, embedded
// runtime bundle assets (if present), and systemd unit files idempotently.
// Existing config files are never overwritten unless opts.ForceConfig is true;
// existing bundled binaries/assets are never overwritten unless opts.ForceBin is true.
// When opts.DryRun is true, no filesystem modifications are made.
func Run(opts Options) (*Result, error) {
	defaults := DefaultOptions()
	customConfigDir := strings.TrimSpace(opts.ConfigDir) != "" && strings.TrimSpace(opts.ConfigDir) != defaults.ConfigDir

	if strings.TrimSpace(opts.Listen) == "" {
		opts.Listen = defaults.Listen
	}
	if strings.TrimSpace(opts.HonkListen) == "" {
		opts.HonkListen = defaults.HonkListen
	}
	if strings.TrimSpace(opts.ConfigDir) == "" {
		opts.ConfigDir = defaults.ConfigDir
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		opts.DataDir = defaults.DataDir
	}
	if strings.TrimSpace(opts.LogDir) == "" && !customConfigDir {
		opts.LogDir = defaults.LogDir
	}
	if strings.TrimSpace(opts.LogFile) == "" {
		if strings.TrimSpace(opts.LogDir) != "" {
			opts.LogFile = filepath.Join(opts.LogDir, "honkd.log")
		} else {
			opts.LogFile = defaults.LogFile
		}
	}
	if strings.TrimSpace(opts.SystemdDir) == "" && !opts.SkipSystemd {
		opts.SystemdDir = defaults.SystemdDir
	}
	if strings.TrimSpace(opts.HonkBin) == "" {
		opts.HonkBin = defaults.HonkBin
	}
	if strings.TrimSpace(opts.HonkdBin) == "" {
		opts.HonkdBin = defaults.HonkdBin
	}
	if strings.TrimSpace(opts.BinDir) == "" {
		opts.BinDir = filepath.Dir(opts.HonkBin)
	}
	if strings.TrimSpace(opts.LanInterface) == "" {
		opts.LanInterface = doctor.DetectPrimaryLANInterface()
	}

	data := TemplateData{
		LanInterface: opts.LanInterface,
		Listen:       opts.Listen,
		HonkListen:   opts.HonkListen,
		UpstreamURL:  UpstreamURLFromListen(opts.HonkListen),
		ConfigDir:    filepath.ToSlash(opts.ConfigDir),
		DataDir:      filepath.ToSlash(opts.DataDir),
		LogFile:      filepath.ToSlash(opts.LogFile),
		HonkBin:      filepath.ToSlash(opts.HonkBin),
		HonkdBin:     filepath.ToSlash(opts.HonkdBin),
	}

	hasBundle := opts.BundleExtractor != nil || bundle.Embedded()
	res := &Result{
		DryRun:         opts.DryRun,
		LanInterface:   opts.LanInterface,
		ConfigDir:      opts.ConfigDir,
		DataDir:        opts.DataDir,
		LogDir:         opts.LogDir,
		BundleEmbedded: hasBundle,
	}

	dirs := []struct {
		path string
		mode fs.FileMode
	}{
		{opts.ConfigDir, 0o755},
		{filepath.Join(opts.ConfigDir, "config.d"), 0o755},
		{opts.DataDir, 0o755},
	}
	if strings.TrimSpace(opts.LogDir) != "" {
		dirs = append(dirs, struct {
			path string
			mode fs.FileMode
		}{opts.LogDir, 0o755})
	}
	if !opts.SkipSystemd && opts.SystemdDir != "" {
		res.SystemdDir = opts.SystemdDir
		dirs = append(dirs, struct {
			path string
			mode fs.FileMode
		}{opts.SystemdDir, 0o755})
	}

	for _, d := range dirs {
		step, err := ensureDir(d.path, d.mode, opts.DryRun)
		if err != nil {
			return res, err
		}
		res.Steps = append(res.Steps, step)
	}

	if hasBundle {
		extractFn := opts.BundleExtractor
		if extractFn == nil {
			extractFn = bundle.Extract
		}
		bSteps, err := extractFn(bundle.ExtractOptions{
			DryRun:    opts.DryRun,
			ForceBin:  opts.ForceBin,
			ConfigDir: opts.ConfigDir,
			DataDir:   opts.DataDir,
			HonkBin:   opts.HonkBin,
			BinDir:    opts.BinDir,
		})
		for _, bs := range bSteps {
			res.Steps = append(res.Steps, Step{
				Path:   bs.Path,
				Action: bs.Action,
				Kind:   bs.Kind,
				Reason: bs.Reason,
			})
		}
		if err != nil {
			return res, err
		}
	}

	files := []plannedFile{
		{filepath.Join(opts.ConfigDir, "config.dae"), "config.dae", configDAETemplate, 0o600},
		{filepath.Join(opts.ConfigDir, "api.dae"), "api.dae", apiDAETemplate, 0o600},
		{filepath.Join(opts.ConfigDir, "config.d", "10-nodes.dae"), "10-nodes.dae", nodesDAETemplate, 0o600},
		{filepath.Join(opts.ConfigDir, "config.d", "20-groups.dae"), "20-groups.dae", groupsDAETemplate, 0o600},
		{filepath.Join(opts.ConfigDir, "config.d", "30-routing.dae"), "30-routing.dae", routingDAETemplate, 0o600},
		{filepath.Join(opts.ConfigDir, "config.d", "40-dns.dae"), "40-dns.dae", dnsDAETemplate, 0o600},
	}

	if !opts.SkipSystemd && opts.SystemdDir != "" {
		files = append(files,
			plannedFile{filepath.Join(opts.SystemdDir, "honk-core.service"), "honk-core.service", honkCoreServiceTemplate, 0o644},
			plannedFile{filepath.Join(opts.SystemdDir, "honkd.service"), "honkd.service", honkdServiceTemplate, 0o644},
		)
	}

	for _, f := range files {
		content, err := RenderTemplate(f.tmplName, f.tmpl, data)
		if err != nil {
			return res, err
		}
		step, err := ensureFile(f.path, content, f.mode, opts.ForceConfig, opts.DryRun)
		if err != nil {
			return res, err
		}
		res.Steps = append(res.Steps, step)
	}

	return res, nil
}

// FormatText returns a concise human-readable summary of install actions.
func (r *Result) FormatText() string {
	var sb strings.Builder
	mode := "APPLY"
	if r.DryRun {
		mode = "DRY-RUN"
	}
	fmt.Fprintf(&sb, "honkd install [%s] (lan_interface=%s, bundle_embedded=%v)\n", mode, r.LanInterface, r.BundleEmbedded)
	sb.WriteString(strings.Repeat("-", 60) + "\n")
	for _, s := range r.Steps {
		if s.Reason != "" {
			fmt.Fprintf(&sb, "%-16s %-7s %s (%s)\n", s.Action, s.Kind, s.Path, s.Reason)
		} else {
			fmt.Fprintf(&sb, "%-16s %-7s %s\n", s.Action, s.Kind, s.Path)
		}
	}
	return sb.String()
}

func ensureDir(dir string, mode fs.FileMode, dryRun bool) (Step, error) {
	info, err := os.Stat(dir)
	if err == nil {
		if !info.IsDir() {
			return Step{}, fmt.Errorf("path %q exists and is not a directory", dir)
		}
		return Step{Path: dir, Action: "skipped", Kind: "dir", Reason: "already exists"}, nil
	}
	if !os.IsNotExist(err) {
		return Step{}, err
	}
	if dryRun {
		return Step{Path: dir, Action: "would_create", Kind: "dir"}, nil
	}
	if err := os.MkdirAll(dir, mode); err != nil {
		return Step{}, fmt.Errorf("mkdir %q: %w", dir, err)
	}
	return Step{Path: dir, Action: "created", Kind: "dir"}, nil
}

func ensureFile(filePath, content string, mode fs.FileMode, force, dryRun bool) (Step, error) {
	_, err := os.Stat(filePath)
	exists := (err == nil)
	if err != nil && !os.IsNotExist(err) {
		return Step{}, err
	}

	if exists && !force {
		return Step{Path: filePath, Action: "skipped", Kind: "file", Reason: "exists (use --force-config to overwrite)"}, nil
	}

	if dryRun {
		action := "would_create"
		if exists {
			action = "would_overwrite"
		}
		return Step{Path: filePath, Action: action, Kind: "file"}, nil
	}

	if err := os.MkdirAll(filepath.Dir(filePath), 0o755); err != nil {
		return Step{}, err
	}
	if err := os.WriteFile(filePath, []byte(content), mode); err != nil {
		return Step{}, fmt.Errorf("write %q: %w", filePath, err)
	}

	action := "created"
	if exists {
		action = "overwritten"
	}
	return Step{Path: filePath, Action: action, Kind: "file"}, nil
}

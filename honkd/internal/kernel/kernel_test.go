package kernel

import (
	"context"
	"runtime"
	"strings"
	"testing"
)

func TestDetectPSABILevel(t *testing.T) {
	v1CPUInfo := `processor	: 0
vendor_id	: AuthenticAMD
model name	: AMD Opteron 240
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 lm
`
	v2CPUInfo := `processor	: 0
vendor_id	: GenuineIntel
model name	: Intel Core i7-920
flags		: fpu vme de pse tsc msr pae mce cx8 apic sse sse2 ssse3 cx16 lahf_lm popcnt sse4_1 sse4_2
`
	v3CPUInfo := `processor	: 0
vendor_id	: GenuineIntel
model name	: Intel Core i7-8700
flags		: fpu vme de pse tsc msr pae mce cx8 apic sse sse2 ssse3 cx16 lahf_lm popcnt sse4_1 sse4_2 avx avx2 bmi1 bmi2 f16c fma movbe xsave
`
	v4CPUInfo := `processor	: 0
vendor_id	: GenuineIntel
model name	: Intel Xeon Gold 6338
flags		: fpu vme de pse tsc msr pae mce cx8 apic sse sse2 ssse3 cx16 lahf_lm popcnt sse4_1 sse4_2 avx avx2 bmi1 bmi2 f16c fma movbe xsave avx512f avx512bw avx512cd avx512dq avx512vl
`
	// Missing one v3 flag (fma) -> should stay v2
	partialV3 := `flags		: cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c movbe xsave`
	// Missing one v4 flag (avx512vl) -> should stay v3
	partialV4 := `flags		: cx16 lahf_lm popcnt sse4_1 sse4_2 ssse3 avx avx2 bmi1 bmi2 f16c fma movbe xsave avx512f avx512bw avx512cd avx512dq`

	tests := []struct {
		name    string
		cpuinfo string
		want    string
	}{
		{name: "v1 baseline", cpuinfo: v1CPUInfo, want: "v1"},
		{name: "v2 nehalem", cpuinfo: v2CPUInfo, want: "v2"},
		{name: "v3 haswell+", cpuinfo: v3CPUInfo, want: "v3"},
		{name: "v4 avx512", cpuinfo: v4CPUInfo, want: "v4"},
		{name: "partial v3 falls back to v2", cpuinfo: partialV3, want: "v2"},
		{name: "partial v4 falls back to v3", cpuinfo: partialV4, want: "v3"},
		{name: "empty cpuinfo", cpuinfo: "", want: "v1"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectPSABILevel(tc.cpuinfo); got != tc.want {
				t.Fatalf("DetectPSABILevel() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParseOSRelease(t *testing.T) {
	debian := `# Debian OS release
PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
VERSION="12 (bookworm)"
VERSION_CODENAME=bookworm
ID=debian
HOME_URL="https://www.debian.org/"
`
	got := ParseOSRelease(debian)
	if got.ID != "debian" {
		t.Fatalf("ID = %q, want debian", got.ID)
	}
	if got.VersionCodename != "bookworm" {
		t.Fatalf("VersionCodename = %q, want bookworm", got.VersionCodename)
	}
	if got.PrettyName != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("PrettyName = %q, want Debian GNU/Linux 12 (bookworm)", got.PrettyName)
	}

	ubuntu := `ID='ubuntu'
VERSION_CODENAME="noble"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
`
	gotU := ParseOSRelease(ubuntu)
	if gotU.ID != "ubuntu" || gotU.VersionCodename != "noble" || gotU.PrettyName != "Ubuntu 24.04.1 LTS" {
		t.Fatalf("unexpected ubuntu parse: %+v", gotU)
	}
}

func TestPlanUpgradeXanMod(t *testing.T) {
	branches := []struct {
		branch string
		prefix string
	}{
		{"main", "linux-xanmod-x64"},
		{"lts", "linux-xanmod-lts-x64"},
		{"edge", "linux-xanmod-edge-x64"},
	}
	levels := []string{"v1", "v2", "v3", "v4"}

	for _, b := range branches {
		for _, lvl := range levels {
			t.Run(b.branch+"_"+lvl, func(t *testing.T) {
				plan, err := PlanUpgrade(UpgradeOptions{
					Flavor:   "xanmod",
					Branch:   b.branch,
					Level:    lvl,
					Arch:     "amd64",
					Codename: "trixie",
				})
				if err != nil {
					t.Fatalf("PlanUpgrade failed: %v", err)
				}
				wantPkg := b.prefix + lvl
				if plan.Package != wantPkg {
					t.Fatalf("Package = %q, want %q", plan.Package, wantPkg)
				}
				if plan.Flavor != "xanmod" || plan.Branch != b.branch || plan.Level != lvl || plan.Codename != "trixie" {
					t.Fatalf("unexpected plan metadata: %+v", plan)
				}
				if !plan.RebootRequired {
					t.Fatalf("expected RebootRequired=true")
				}
				// Expect 4 steps (no reboot step when Reboot=false)
				if len(plan.Steps) != 4 {
					t.Fatalf("expected 4 steps, got %d", len(plan.Steps))
				}
				if plan.Steps[0].Action != "fetch_gpg_key" || plan.Steps[0].WriteFile != xanModKeyringPath {
					t.Fatalf("unexpected step 0: %+v", plan.Steps[0])
				}
				if plan.Steps[1].Action != "write_file" || plan.Steps[1].WriteFile != xanModListPath {
					t.Fatalf("unexpected step 1: %+v", plan.Steps[1])
				}
				wantRepo := "deb [signed-by=/etc/apt/keyrings/xanmod-archive-keyring.gpg] https://deb.xanmod.org trixie main\n"
				if plan.Steps[1].Content != wantRepo {
					t.Fatalf("repo content = %q, want %q", plan.Steps[1].Content, wantRepo)
				}
				if plan.Steps[2].Command != "apt-get" || strings.Join(plan.Steps[2].Args, " ") != "update" {
					t.Fatalf("unexpected step 2: %+v", plan.Steps[2])
				}
				if plan.Steps[3].Command != "apt-get" || strings.Join(plan.Steps[3].Args, " ") != "install -y "+wantPkg {
					t.Fatalf("unexpected step 3: %+v", plan.Steps[3])
				}
			})
		}
	}

	t.Run("default codename uses os-release or bookworm fallback", func(t *testing.T) {
		plan, err := PlanUpgrade(UpgradeOptions{
			Flavor: "xanmod",
			Branch: "main",
			Level:  "v3",
			Arch:   "amd64",
		})
		if err != nil {
			t.Fatalf("PlanUpgrade failed: %v", err)
		}
		wantCodename := resolveCodename("")
		if plan.Codename != wantCodename {
			t.Fatalf("Codename = %q, want %q", plan.Codename, wantCodename)
		}
		wantSub := "https://deb.xanmod.org " + wantCodename + " main"
		if !strings.Contains(plan.Steps[1].Content, wantSub) {
			t.Fatalf("repo content = %q, want substring %q", plan.Steps[1].Content, wantSub)
		}
	})

	t.Run("auto level uses detected psABI", func(t *testing.T) {
		plan, err := PlanUpgrade(UpgradeOptions{
			Flavor: "xanmod",
			Level:  "auto",
			Arch:   "amd64",
			PSABI:  "v2",
		})
		if err != nil {
			t.Fatalf("PlanUpgrade failed: %v", err)
		}
		if plan.Package != "linux-xanmod-x64v2" {
			t.Fatalf("Package = %q, want linux-xanmod-x64v2", plan.Package)
		}
	})

	t.Run("reboot flag appends reboot step", func(t *testing.T) {
		plan, err := PlanUpgrade(UpgradeOptions{
			Flavor: "xanmod",
			Level:  "v3",
			Arch:   "amd64",
			Reboot: true,
		})
		if err != nil {
			t.Fatalf("PlanUpgrade failed: %v", err)
		}
		if len(plan.Steps) != 5 || plan.Steps[4].Action != "reboot" {
			t.Fatalf("expected reboot step as step 5, got %+v", plan.Steps)
		}
	})

	t.Run("xanmod rejected on arm64", func(t *testing.T) {
		if _, err := PlanUpgrade(UpgradeOptions{Flavor: "xanmod", Arch: "arm64"}); err == nil {
			t.Fatalf("expected error for xanmod on arm64")
		}
	})
}

func TestPlanUpgradeDebianBackports(t *testing.T) {
	t.Run("arm64 default flavor selects debian-backports", func(t *testing.T) {
		plan, err := PlanUpgrade(UpgradeOptions{
			Arch:     "arm64",
			Codename: "bookworm",
		})
		if err != nil {
			t.Fatalf("PlanUpgrade failed: %v", err)
		}
		if plan.Flavor != "debian-backports" {
			t.Fatalf("Flavor = %q, want debian-backports", plan.Flavor)
		}
		if plan.Package != "linux-image-arm64" {
			t.Fatalf("Package = %q, want linux-image-arm64", plan.Package)
		}
		if len(plan.Steps) != 3 {
			t.Fatalf("expected 3 steps, got %d", len(plan.Steps))
		}
		if plan.Steps[0].WriteFile != backportsListPath || !strings.Contains(plan.Steps[0].Content, "bookworm-backports main") {
			t.Fatalf("unexpected backports repo step: %+v", plan.Steps[0])
		}
		wantArgs := "install -y -t bookworm-backports linux-image-arm64"
		if got := strings.Join(plan.Steps[2].Args, " "); got != wantArgs {
			t.Fatalf("install args = %q, want %q", got, wantArgs)
		}
	})

	t.Run("amd64 explicit debian-backports", func(t *testing.T) {
		plan, err := PlanUpgrade(UpgradeOptions{
			Flavor:   "debian-backports",
			Arch:     "amd64",
			Codename: "trixie",
		})
		if err != nil {
			t.Fatalf("PlanUpgrade failed: %v", err)
		}
		if plan.Package != "linux-image-amd64" {
			t.Fatalf("Package = %q, want linux-image-amd64", plan.Package)
		}
		if !strings.Contains(plan.Steps[0].Content, "trixie-backports main") {
			t.Fatalf("unexpected backports line: %q", plan.Steps[0].Content)
		}
	})
}

func TestUpgradeDryRunAndStatus(t *testing.T) {
	res, err := Upgrade(UpgradeOptions{
		Flavor: "xanmod",
		Branch: "lts",
		Level:  "v3",
		Arch:   "amd64",
		DryRun: true,
	})
	if err != nil {
		t.Fatalf("Upgrade dry-run failed: %v", err)
	}
	if !res.DryRun || res.Executed || !res.RebootRequired || res.Rebooted {
		t.Fatalf("unexpected dry-run result flags: %+v", res)
	}
	if res.Plan == nil || res.Plan.Package != "linux-xanmod-lts-x64v3" {
		t.Fatalf("unexpected dry-run plan: %+v", res.Plan)
	}
	if txt := res.FormatText(); !strings.Contains(txt, "DRY-RUN") || !strings.Contains(txt, "linux-xanmod-lts-x64v3") {
		t.Fatalf("unexpected FormatText output:\n%s", txt)
	}

	st := Status()
	if st.OS != runtime.GOOS || st.Arch != runtime.GOARCH {
		t.Fatalf("unexpected status OS/Arch: %+v", st)
	}
	if st.RecommendedPackage == "" {
		t.Fatalf("expected non-empty RecommendedPackage")
	}
	if txt := st.FormatText(); !strings.Contains(txt, "honkd kernel status") {
		t.Fatalf("unexpected Status FormatText:\n%s", txt)
	}
}

func TestUpgradeWithProgressDryRunAndStepLabels(t *testing.T) {
	var events []ProgressEvent
	res, err := UpgradeWithProgress(context.Background(), UpgradeOptions{
		Flavor:   "xanmod",
		Branch:   "main",
		Level:    "v3",
		Arch:     "amd64",
		Codename: "bookworm",
		DryRun:   true,
	}, func(ev ProgressEvent) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("UpgradeWithProgress dry-run failed: %v", err)
	}
	if !res.DryRun || res.Plan == nil || res.Plan.Codename != "bookworm" {
		t.Fatalf("unexpected dry-run result: %+v", res)
	}
	if len(events) != 0 {
		t.Fatalf("expected 0 progress events on dry-run, got %d", len(events))
	}

	// Verify human-readable labels for each step action
	for _, st := range res.Plan.Steps {
		lbl := stepProgressLabel(st)
		if strings.TrimSpace(lbl) == "" {
			t.Fatalf("empty step label for step %+v", st)
		}
	}
}

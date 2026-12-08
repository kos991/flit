package admin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"honkd/internal/service"
)

type mockServiceController struct {
	unit     string
	status   service.Status
	actions  []string
	doErrors map[string]error
}

func (m *mockServiceController) Unit() string {
	if m.unit != "" {
		return m.unit
	}
	return "honk-core.service"
}

func (m *mockServiceController) Status(_ context.Context) service.Status {
	st := m.status
	if st.Unit == "" {
		st.Unit = m.Unit()
	}
	return st
}

func (m *mockServiceController) Do(_ context.Context, action string) (service.ActionResult, error) {
	m.actions = append(m.actions, action)
	res := service.ActionResult{
		Unit:   m.Unit(),
		Action: action,
		Output: "mock " + action + " " + m.Unit(),
	}
	if err := m.doErrors[action]; err != nil {
		res.Error = err.Error()
		return res, err
	}
	res.OK = true
	return res, nil
}

func TestStatusSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"api_major": 1,
			"name":      "honk-core",
			"auth": map[string]any{
				"mode":           "password",
				"setup_required": true,
			},
			"links": map[string]any{
				"auth_setup": "/api/v1/auth/setup",
				"auth_login": "/api/v1/auth/login",
			},
		})
	}))
	defer srv.Close()

	st, err := Status(context.Background(), srv.URL+"/", srv.Client())
	if err != nil {
		t.Fatalf("Status returned error: %v", err)
	}
	if st.Upstream != srv.URL {
		t.Errorf("Upstream = %q, want %q", st.Upstream, srv.URL)
	}
	if st.APIMajor != 1 {
		t.Errorf("APIMajor = %d, want 1", st.APIMajor)
	}
	if st.Name != "honk-core" {
		t.Errorf("Name = %q, want honk-core", st.Name)
	}
	if st.AuthMode != "password" {
		t.Errorf("AuthMode = %q, want password", st.AuthMode)
	}
	if !st.SetupRequired {
		t.Errorf("SetupRequired = false, want true")
	}
	if st.AuthSetupLink != "/api/v1/auth/setup" {
		t.Errorf("AuthSetupLink = %q, want /api/v1/auth/setup", st.AuthSetupLink)
	}
	if st.AuthLoginLink != "/api/v1/auth/login" {
		t.Errorf("AuthLoginLink = %q, want /api/v1/auth/login", st.AuthLoginLink)
	}

	txt := st.FormatText()
	if !strings.Contains(txt, "setup required") {
		t.Errorf("FormatText missing setup required: %s", txt)
	}
}

func TestStatusErrors(t *testing.T) {
	t.Run("upstream HTTP error envelope", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"starting up"}}`))
		}))
		defer srv.Close()

		_, err := Status(context.Background(), srv.URL, srv.Client())
		if err == nil {
			t.Fatal("expected error, got nil")
		}
		if !strings.Contains(err.Error(), "503") || !strings.Contains(err.Error(), "starting up") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	t.Run("invalid JSON response", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`not-json`))
		}))
		defer srv.Close()

		_, err := Status(context.Background(), srv.URL, srv.Client())
		if err == nil {
			t.Fatal("expected decode error, got nil")
		}
	})
}

func TestGeneratePassword(t *testing.T) {
	pwd, err := GeneratePassword(0)
	if err != nil {
		t.Fatalf("GeneratePassword(0) error: %v", err)
	}
	if len(pwd) != DefaultPasswordLength {
		t.Errorf("default length = %d, want %d", len(pwd), DefaultPasswordLength)
	}

	seen := make(map[string]struct{})
	for i := 0; i < 20; i++ {
		p, err := GeneratePassword(16)
		if err != nil {
			t.Fatalf("GeneratePassword(16) error: %v", err)
		}
		if len(p) != 16 {
			t.Fatalf("len = %d, want 16", len(p))
		}
		var hasUpper, hasLower, hasDigit bool
		for _, r := range p {
			switch {
			case unicode.IsUpper(r):
				hasUpper = true
			case unicode.IsLower(r):
				hasLower = true
			case unicode.IsDigit(r):
				hasDigit = true
			default:
				t.Fatalf("non-alphanumeric char %q in generated password %q", r, p)
			}
		}
		if !hasUpper || !hasLower || !hasDigit {
			t.Fatalf("password %q missing required char class (upper=%v lower=%v digit=%v)", p, hasUpper, hasLower, hasDigit)
		}
		seen[p] = struct{}{}
	}
	if len(seen) < 18 {
		t.Errorf("expected distinct random passwords, got only %d unique out of 20", len(seen))
	}

	if _, err := GeneratePassword(7); err == nil {
		t.Error("expected error for length 7")
	}
	if _, err := GeneratePassword(129); err == nil {
		t.Error("expected error for length 129")
	}
	if p, err := GeneratePassword(8); err != nil || len(p) != 8 {
		t.Errorf("GeneratePassword(8) = (%q, %v), want 8 chars", p, err)
	}
}

func TestSetupSuccessExplicitPassword(t *testing.T) {
	const secretToken = "honk_secret_bearer_token_should_not_leak"
	var gotBody setupRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_major": 1,
				"name":      "honk-core",
				"auth":      map[string]any{"mode": "password", "setup_required": true},
				"links":     map[string]any{"auth_setup": "/api/v1/auth/setup", "auth_login": "/api/v1/auth/login"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/setup":
			if err := json.NewDecoder(r.Body).Decode(&gotBody); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      secretToken,
				"expires_at": "2026-12-01T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Setup(context.Background(), SetupOptions{
		Upstream:   srv.URL,
		Password:   "MyStrongPass123",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Setup error: %v", err)
	}
	if gotBody.Username != "admin" {
		t.Errorf("sent username = %q, want admin", gotBody.Username)
	}
	if gotBody.Password != "MyStrongPass123" {
		t.Errorf("sent password = %q, want MyStrongPass123", gotBody.Password)
	}
	if res.Username != "admin" {
		t.Errorf("res.Username = %q, want admin", res.Username)
	}
	if res.GeneratedPassword != "" {
		t.Errorf("res.GeneratedPassword = %q, want empty when Generate==false", res.GeneratedPassword)
	}
	if res.ExpiresAt != "2026-12-01T00:00:00Z" {
		t.Errorf("res.ExpiresAt = %q, want 2026-12-01T00:00:00Z", res.ExpiresAt)
	}
	if res.Upstream != srv.URL {
		t.Errorf("res.Upstream = %q, want %q", res.Upstream, srv.URL)
	}

	rawJSON, _ := json.Marshal(res)
	if strings.Contains(string(rawJSON), secretToken) {
		t.Errorf("JSON output leaked bearer token")
	}
	txt := res.FormatText()
	if strings.Contains(txt, secretToken) {
		t.Errorf("FormatText leaked bearer token")
	}
	if strings.Contains(txt, "MyStrongPass123") {
		t.Errorf("FormatText echoed explicit password unexpectedly")
	}
}

func TestSetupSuccessGeneratedPassword(t *testing.T) {
	var gotBody setupRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_major": 1,
				"name":      "honk-core",
				"auth":      map[string]any{"mode": "password", "setup_required": true},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/setup":
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token":      "secret_tok",
				"expires_at": "2026-12-02T00:00:00Z",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := Setup(context.Background(), SetupOptions{
		Upstream:   srv.URL,
		Username:   "opsadmin",
		Generate:   true,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Setup error: %v", err)
	}
	if res.Username != "opsadmin" || gotBody.Username != "opsadmin" {
		t.Errorf("username mismatch: res=%q sent=%q", res.Username, gotBody.Username)
	}
	if len(res.GeneratedPassword) != DefaultPasswordLength {
		t.Errorf("GeneratedPassword length = %d, want %d", len(res.GeneratedPassword), DefaultPasswordLength)
	}
	if gotBody.Password != res.GeneratedPassword {
		t.Errorf("sent password %q != GeneratedPassword %q", gotBody.Password, res.GeneratedPassword)
	}
	if !strings.Contains(res.FormatText(), res.GeneratedPassword) {
		t.Errorf("FormatText should display generated password")
	}
}

func TestSetupAlreadyInitialized(t *testing.T) {
	setupCalled := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_major": 1,
				"name":      "honk-core",
				"auth":      map[string]any{"mode": "password", "setup_required": false},
			})
		case r.URL.Path == "/api/v1/auth/setup":
			setupCalled = true
			w.WriteHeader(http.StatusConflict)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	_, err := Setup(context.Background(), SetupOptions{
		Upstream:   srv.URL,
		Password:   "ValidPass1234",
		HTTPClient: srv.Client(),
	})
	if !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("err = %v, want ErrAlreadyInitialized", err)
	}
	if !strings.Contains(err.Error(), "honkd admin reset") {
		t.Errorf("error should suggest honkd admin reset, got: %v", err)
	}
	if setupCalled {
		t.Error("POST /api/v1/auth/setup should not be called when setup_required is false")
	}
}

func TestSetupValidation(t *testing.T) {
	cases := []struct {
		name string
		opts SetupOptions
	}{
		{
			name: "whitespace username",
			opts: SetupOptions{Username: "   ", Password: "ValidPass123"},
		},
		{
			name: "short password",
			opts: SetupOptions{Username: "admin", Password: "short77"},
		},
		{
			name: "long password",
			opts: SetupOptions{Username: "admin", Password: strings.Repeat("a", 129)},
		},
		{
			name: "password and generate conflict",
			opts: SetupOptions{Username: "admin", Password: "ValidPass123", Generate: true},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Setup(context.Background(), tc.opts); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestPlanResetAndDryRun(t *testing.T) {
	t.Run("active service plans stop reset start", func(t *testing.T) {
		mgr := &mockServiceController{
			unit:   "honk-core.service",
			status: service.Status{Available: true, Active: true, ActiveState: "active"},
		}
		plan := PlanReset(ResetOptions{ServiceMgr: mgr})
		want := []string{
			"systemctl stop honk-core.service",
			"/usr/local/bin/honk-core admin reset --data-dir /var/lib/honk",
			"systemctl start honk-core.service",
		}
		if len(plan.Commands) != len(want) {
			t.Fatalf("Commands = %v, want %v", plan.Commands, want)
		}
		for i := range want {
			if plan.Commands[i] != want[i] {
				t.Errorf("Commands[%d] = %q, want %q", i, plan.Commands[i], want[i])
			}
		}

		cmdCalled := false
		res, err := Reset(context.Background(), ResetOptions{
			DryRun:     true,
			ServiceMgr: mgr,
			CmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				cmdCalled = true
				return nil, nil
			},
		})
		if err != nil {
			t.Fatalf("Reset dry-run error: %v", err)
		}
		if !res.DryRun || res.Executed {
			t.Errorf("unexpected DryRun=%v Executed=%v", res.DryRun, res.Executed)
		}
		if cmdCalled || len(mgr.actions) > 0 {
			t.Errorf("dry-run should not execute commands (cmdCalled=%v actions=%v)", cmdCalled, mgr.actions)
		}
		if !strings.Contains(res.FormatText(), "DRY-RUN") {
			t.Errorf("FormatText missing DRY-RUN header: %s", res.FormatText())
		}
	})

	t.Run("inactive service without start plans reset only", func(t *testing.T) {
		mgr := &mockServiceController{
			unit:   "honk-core.service",
			status: service.Status{Available: true, Active: false, ActiveState: "inactive"},
		}
		plan := PlanReset(ResetOptions{
			HonkBin:    "/opt/honk/honk-core",
			DataDir:    "/srv/honk",
			ServiceMgr: mgr,
		})
		want := []string{
			"/opt/honk/honk-core admin reset --data-dir /srv/honk",
		}
		if len(plan.Commands) != 1 || plan.Commands[0] != want[0] {
			t.Fatalf("Commands = %v, want %v", plan.Commands, want)
		}
	})

	t.Run("inactive service with Start true plans reset and start", func(t *testing.T) {
		mgr := &mockServiceController{
			unit:   "honk-core.service",
			status: service.Status{Available: true, Active: false, ActiveState: "inactive"},
		}
		plan := PlanReset(ResetOptions{
			Start:      true,
			ServiceMgr: mgr,
		})
		want := []string{
			"/usr/local/bin/honk-core admin reset --data-dir /var/lib/honk",
			"systemctl start honk-core.service",
		}
		if len(plan.Commands) != len(want) {
			t.Fatalf("Commands = %v, want %v", plan.Commands, want)
		}
		for i := range want {
			if plan.Commands[i] != want[i] {
				t.Errorf("Commands[%d] = %q, want %q", i, plan.Commands[i], want[i])
			}
		}
	})
}

func TestResetRequiresConfirmation(t *testing.T) {
	mgr := &mockServiceController{
		status: service.Status{Available: true, Active: true},
	}
	cmdCalled := false
	_, err := Reset(context.Background(), ResetOptions{
		DryRun:     false,
		Yes:        false,
		ServiceMgr: mgr,
		CmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmdCalled = true
			return nil, nil
		},
	})
	if !errors.Is(err, ErrConfirmRequired) {
		t.Fatalf("err = %v, want ErrConfirmRequired", err)
	}
	if cmdCalled || len(mgr.actions) > 0 {
		t.Errorf("nothing should execute without --yes")
	}
}

func TestResetExecutionOrchestration(t *testing.T) {
	t.Run("active service full cycle", func(t *testing.T) {
		var order []string
		mgr := &mockServiceController{
			unit:   "honk-core.service",
			status: service.Status{Available: true, Active: true},
		}
		wrappedMgr := &recordingServiceController{
			inner: mgr,
			onDo: func(action string) {
				order = append(order, "service:"+action)
			},
		}
		runner := func(ctx context.Context, name string, args ...string) ([]byte, error) {
			order = append(order, name+" "+strings.Join(args, " "))
			return []byte("admin credentials cleared\n"), nil
		}

		res, err := Reset(context.Background(), ResetOptions{
			Yes:        true,
			ServiceMgr: wrappedMgr,
			CmdRunner:  runner,
		})
		if err != nil {
			t.Fatalf("Reset error: %v", err)
		}
		wantOrder := []string{
			"service:stop",
			"/usr/local/bin/honk-core admin reset --data-dir /var/lib/honk",
			"service:start",
		}
		if strings.Join(order, "|") != strings.Join(wantOrder, "|") {
			t.Fatalf("execution order = %v, want %v", order, wantOrder)
		}
		if !res.Executed || !res.WasActive || !res.Stopped || !res.Started {
			t.Errorf("unexpected flags: executed=%v wasActive=%v stopped=%v started=%v",
				res.Executed, res.WasActive, res.Stopped, res.Started)
		}
	})

	t.Run("inactive service skips stop and start", func(t *testing.T) {
		mgr := &mockServiceController{
			status: service.Status{Available: true, Active: false},
		}
		var ran string
		res, err := Reset(context.Background(), ResetOptions{
			Yes:        true,
			ServiceMgr: mgr,
			CmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				ran = name + " " + strings.Join(args, " ")
				return []byte("ok"), nil
			},
		})
		if err != nil {
			t.Fatalf("Reset error: %v", err)
		}
		if len(mgr.actions) != 0 {
			t.Errorf("expected no service actions, got %v", mgr.actions)
		}
		if ran != "/usr/local/bin/honk-core admin reset --data-dir /var/lib/honk" {
			t.Errorf("unexpected cmd: %q", ran)
		}
		if res.WasActive || res.Stopped || res.Started || !res.Executed {
			t.Errorf("unexpected flags: %+v", res)
		}
	})

	t.Run("stop failure aborts before reset command", func(t *testing.T) {
		mgr := &mockServiceController{
			status:   service.Status{Available: true, Active: true},
			doErrors: map[string]error{"stop": errors.New("permission denied")},
		}
		cmdCalled := false
		_, err := Reset(context.Background(), ResetOptions{
			Yes:        true,
			ServiceMgr: mgr,
			CmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				cmdCalled = true
				return nil, nil
			},
		})
		if err == nil || !strings.Contains(err.Error(), "stop") {
			t.Fatalf("expected stop error, got %v", err)
		}
		if cmdCalled {
			t.Error("reset command must not run if stop failed")
		}
	})

	t.Run("reset failure restarts previously active service", func(t *testing.T) {
		mgr := &mockServiceController{
			status: service.Status{Available: true, Active: true},
		}
		res, err := Reset(context.Background(), ResetOptions{
			Yes:        true,
			ServiceMgr: mgr,
			CmdRunner: func(ctx context.Context, name string, args ...string) ([]byte, error) {
				return []byte("db locked"), errors.New("exit status 1")
			},
		})
		if err == nil || !strings.Contains(err.Error(), "admin reset") {
			t.Fatalf("expected admin reset error, got %v", err)
		}
		if strings.Join(mgr.actions, ",") != "stop,start" {
			t.Errorf("expected stop then recovery start, got %v", mgr.actions)
		}
		if !res.Stopped || !res.Started {
			t.Errorf("expected Stopped=true Started=true after recovery, got %+v", res)
		}
	})
}

type recordingServiceController struct {
	inner *mockServiceController
	onDo  func(action string)
}

func (r *recordingServiceController) Unit() string { return r.inner.Unit() }
func (r *recordingServiceController) Status(ctx context.Context) service.Status {
	return r.inner.Status(ctx)
}
func (r *recordingServiceController) Do(ctx context.Context, action string) (service.ActionResult, error) {
	if r.onDo != nil {
		r.onDo(action)
	}
	return r.inner.Do(ctx, action)
}

func TestDetectUpstreamPriority(t *testing.T) {
	tmpDir := t.TempDir()
	unitPath := filepath.Join(tmpDir, "honkd.service")
	unitContent := `[Unit]
Description=honkd
# ExecStart=/usr/local/bin/honkd serve --upstream http://ignored:1111

[Service]
ExecStart=/usr/local/bin/honkd serve --listen :9528 --upstream http://127.0.0.1:19527/ --config-dir /etc/honk
`
	if err := os.WriteFile(unitPath, []byte(unitContent), 0o644); err != nil {
		t.Fatalf("write unit file: %v", err)
	}

	// 1. Explicit flag wins over env and service file.
	t.Setenv("HONKD_UPSTREAM", "http://127.0.0.1:29527")
	if got := DetectUpstreamWithServiceFile("http://127.0.0.1:39527/", unitPath); got != "http://127.0.0.1:39527" {
		t.Errorf("flag priority = %q, want http://127.0.0.1:39527", got)
	}

	// 2. HONKD_UPSTREAM env wins over service file when flag is empty.
	if got := DetectUpstreamWithServiceFile("", unitPath); got != "http://127.0.0.1:29527" {
		t.Errorf("env priority = %q, want http://127.0.0.1:29527", got)
	}

	// 3. Systemd unit file wins over default fallback when flag and env are empty.
	t.Setenv("HONKD_UPSTREAM", "")
	if got := DetectUpstreamWithServiceFile("", unitPath); got != "http://127.0.0.1:19527" {
		t.Errorf("unit priority = %q, want http://127.0.0.1:19527", got)
	}

	// 4. Fallback when service file is missing.
	if got := DetectUpstreamWithServiceFile("", filepath.Join(tmpDir, "missing.service")); got != DefaultUpstream {
		t.Errorf("fallback = %q, want %q", got, DefaultUpstream)
	}
}

func TestParseUpstreamFromSystemdUnitVariants(t *testing.T) {
	cases := []struct {
		name string
		unit string
		want string
	}{
		{
			name: "space separated flag",
			unit: "ExecStart=/usr/local/bin/honkd serve --listen :9528 --upstream http://127.0.0.1:9527 --config-dir /etc/honk",
			want: "http://127.0.0.1:9527",
		},
		{
			name: "equals syntax",
			unit: "ExecStart=/usr/local/bin/honkd serve --upstream=http://10.0.0.2:9527",
			want: "http://10.0.0.2:9527",
		},
		{
			name: "single dash and double quotes",
			unit: `ExecStart=/usr/local/bin/honkd serve -upstream "https://127.0.0.1:8443"`,
			want: "https://127.0.0.1:8443",
		},
		{
			name: "single quotes with equals",
			unit: `ExecStart=/usr/local/bin/honkd serve --upstream='http://[::1]:9527'`,
			want: "http://[::1]:9527",
		},
		{
			name: "commented out only",
			unit: "# ExecStart=/usr/local/bin/honkd serve --upstream http://127.0.0.1:9999\n",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ParseUpstreamFromSystemdUnit(tc.unit); got != tc.want {
				t.Errorf("ParseUpstreamFromSystemdUnit() = %q, want %q", got, tc.want)
			}
		})
	}
}

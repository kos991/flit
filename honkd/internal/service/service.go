package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// ErrSystemctlUnavailable is returned when systemd/systemctl is not present on the host.
var ErrSystemctlUnavailable = errors.New("systemctl is not available on this host")

// ErrInvalidAction is returned when an unsupported service action is requested.
var ErrInvalidAction = errors.New("invalid service action")

// AllowedActions enumerates valid systemd actions supported by honkd.
var AllowedActions = []string{"status", "start", "stop", "restart", "reload"}

// Runner executes a command and returns combined stdout/stderr output.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// Status describes the state of a systemd unit.
type Status struct {
	Unit        string `json:"unit"`
	Available   bool   `json:"available"`
	Active      bool   `json:"active"`
	ActiveState string `json:"active_state"`
	SubState    string `json:"sub_state"`
	LoadState   string `json:"load_state"`
	MainPID     int    `json:"main_pid"`
	Output      string `json:"output,omitempty"`
	Error       string `json:"error,omitempty"`
}

// ActionResult describes the outcome of a service control operation.
type ActionResult struct {
	Unit   string  `json:"unit"`
	Action string  `json:"action"`
	OK     bool    `json:"ok"`
	Output string  `json:"output,omitempty"`
	Status *Status `json:"status,omitempty"`
	Error  string  `json:"error,omitempty"`
}

// Manager wraps systemctl for a single systemd service unit (default honk-core.service).
type Manager struct {
	unit     string
	timeout  time.Duration
	lookPath func(string) (string, error)
	run      Runner
}

// NewManager creates a Manager targeting the given service name.
// If serviceName is empty, "honk-core.service" is used.
func NewManager(serviceName string) *Manager {
	return &Manager{
		unit:     NormalizeUnit(serviceName),
		timeout:  15 * time.Second,
		lookPath: exec.LookPath,
		run:      defaultRunner,
	}
}

// NormalizeUnit ensures the unit name ends with .service (default honk-core.service).
func NormalizeUnit(name string) string {
	n := strings.TrimSpace(name)
	if n == "" {
		return "honk-core.service"
	}
	if !strings.Contains(n, ".") {
		return n + ".service"
	}
	return n
}

// Unit returns the normalized systemd unit name.
func (m *Manager) Unit() string {
	return m.unit
}

// IsValidAction reports whether action is one of status, start, stop, restart, reload.
func IsValidAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "status", "start", "stop", "restart", "reload":
		return true
	default:
		return false
	}
}

// Available reports whether systemctl exists on PATH.
func (m *Manager) Available() bool {
	_, err := m.lookPath("systemctl")
	return err == nil
}

// Status queries the current systemd status of the managed unit.
func (m *Manager) Status(ctx context.Context) Status {
	st := Status{
		Unit:        m.unit,
		Available:   m.Available(),
		ActiveState: "unknown",
	}
	if !st.Available {
		st.Error = ErrSystemctlUnavailable.Error()
		return st
	}

	cctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	out, err := m.run(cctx, "systemctl", "show", m.unit,
		"--property=ActiveState,SubState,LoadState,MainPID", "--no-pager")
	text := strings.TrimSpace(string(out))
	st.Output = text

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch k {
		case "ActiveState":
			st.ActiveState = v
			st.Active = (v == "active")
		case "SubState":
			st.SubState = v
		case "LoadState":
			st.LoadState = v
		case "MainPID":
			if pid, perr := strconv.Atoi(v); perr == nil {
				st.MainPID = pid
			}
		}
	}

	if err != nil {
		st.Error = err.Error()
	}
	return st
}

// Do executes one of status, start, stop, restart, or reload on the unit.
func (m *Manager) Do(ctx context.Context, action string) (ActionResult, error) {
	act := strings.ToLower(strings.TrimSpace(action))
	res := ActionResult{
		Unit:   m.unit,
		Action: act,
	}

	if !IsValidAction(act) {
		err := fmt.Errorf("%w: %q (allowed: %s)", ErrInvalidAction, action, strings.Join(AllowedActions, ", "))
		res.Error = err.Error()
		return res, err
	}

	if !m.Available() {
		res.Error = ErrSystemctlUnavailable.Error()
		return res, ErrSystemctlUnavailable
	}

	if act == "status" {
		st := m.Status(ctx)
		res.Status = &st
		res.Output = st.Output
		res.OK = (st.Error == "")
		if st.Error != "" {
			res.Error = st.Error
			return res, errors.New(st.Error)
		}
		return res, nil
	}

	cctx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	out, err := m.run(cctx, "systemctl", act, m.unit)
	res.Output = strings.TrimSpace(string(out))
	st := m.Status(ctx)
	res.Status = &st

	if err != nil {
		msg := err.Error()
		if res.Output != "" {
			msg = fmt.Sprintf("%s: %s", msg, res.Output)
		}
		res.Error = msg
		return res, errors.New(msg)
	}

	res.OK = true
	return res, nil
}

func defaultRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.Bytes(), err
}

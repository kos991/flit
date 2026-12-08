package service

import (
	"context"
	"errors"
	"testing"
)

func TestNormalizeUnitAndIsValidAction(t *testing.T) {
	if got := NormalizeUnit(""); got != "honk-core.service" {
		t.Fatalf("NormalizeUnit(\"\") = %q, want honk-core.service", got)
	}
	if got := NormalizeUnit("honk-mosdns"); got != "honk-mosdns.service" {
		t.Fatalf("NormalizeUnit(honk-mosdns) = %q, want honk-mosdns.service", got)
	}
	if got := NormalizeUnit("honk.timer"); got != "honk.timer" {
		t.Fatalf("NormalizeUnit(honk.timer) = %q, want honk.timer", got)
	}

	for _, act := range AllowedActions {
		if !IsValidAction(act) {
			t.Fatalf("expected %q to be valid action", act)
		}
	}
	if IsValidAction("destroy") || IsValidAction("") {
		t.Fatalf("expected invalid actions to be rejected")
	}
}

func TestManagerStatusAndDo(t *testing.T) {
	m := NewManager("honk-core")
	m.lookPath = func(string) (string, error) { return "/usr/bin/systemctl", nil }
	m.run = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "show" {
			return []byte("ActiveState=active\nSubState=running\nLoadState=loaded\nMainPID=4242\n"), nil
		}
		return []byte("ok"), nil
	}

	st := m.Status(context.Background())
	if !st.Available || !st.Active || st.SubState != "running" || st.MainPID != 4242 {
		t.Fatalf("unexpected status: %+v", st)
	}

	res, err := m.Do(context.Background(), "restart")
	if err != nil || !res.OK || res.Status == nil || !res.Status.Active {
		t.Fatalf("restart failed: res=%+v err=%v", res, err)
	}

	if _, err := m.Do(context.Background(), "bad-action"); !errors.Is(err, ErrInvalidAction) {
		t.Fatalf("expected ErrInvalidAction, got %v", err)
	}

	// Unavailable systemctl path.
	m.lookPath = func(string) (string, error) { return "", errors.New("not found") }
	if _, err := m.Do(context.Background(), "status"); !errors.Is(err, ErrSystemctlUnavailable) {
		t.Fatalf("expected ErrSystemctlUnavailable, got %v", err)
	}
}

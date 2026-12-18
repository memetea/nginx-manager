package manager

import (
	"context"
	"errors"
	"testing"
)

type renewalRunner struct {
	timer, service string
	fail           bool
}

func (r renewalRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	if r.fail {
		return "", errors.New("systemd unavailable")
	}
	if name != "systemctl" || len(args) < 2 {
		return "", errors.New("unexpected command")
	}
	if args[1] == "ngm-renew.timer" {
		return r.timer, nil
	}
	return r.service, nil
}

func TestRenewalStatus(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		runner                            renewalRunner
		known, installed, enabled, active bool
		result                            string
	}{
		{"unavailable", renewalRunner{fail: true}, false, false, false, false, ""},
		{"absent", renewalRunner{timer: "LoadState=not-found\nActiveState=inactive\n"}, true, false, false, false, ""},
		{"stopped", renewalRunner{timer: "LoadState=loaded\nUnitFileState=enabled\nActiveState=inactive\n", service: "LoadState=loaded\nActiveState=inactive\n"}, true, true, true, false, ""},
		{"active", renewalRunner{timer: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nNextElapseUSecRealtime=Fri 2026-12-18 12:30:00 CST\nLastTriggerUSec=Fri 2026-12-18 00:30:00 CST\n", service: "LoadState=loaded\nActiveState=inactive\nResult=success\nExecMainStatus=0\nExecMainStartTimestamp=Fri 2026-12-18 00:30:00 CST\n"}, true, true, true, true, "success"},
		{"failed", renewalRunner{timer: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n", service: "LoadState=loaded\nActiveState=failed\nResult=exit-code\nExecMainStatus=1\nExecMainStartTimestamp=Fri 2026-12-18 00:30:00 CST\n"}, true, true, true, true, "exit-code"},
		{"never-run", renewalRunner{timer: "LoadState=loaded\nUnitFileState=disabled\nActiveState=inactive\n", service: "LoadState=loaded\nResult=success\nExecMainStatus=0\nExecMainStartTimestamp=\n"}, true, true, false, false, ""},
		{"missing-service", renewalRunner{timer: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n", service: "LoadState=not-found\n"}, true, true, true, true, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := DetectRenewal(context.Background(), tc.runner)
			if s.Known != tc.known || s.Installed != tc.installed || s.Enabled != tc.enabled || s.Active != tc.active || s.LastResult != tc.result {
				t.Fatalf("unexpected status: %+v", s)
			}
			if s.Message == "" {
				t.Fatal("missing explanation")
			}
			if tc.name == "active" && (s.NextCheck == "" || s.LastCheck == "" || s.ExitCode != "0") {
				t.Fatal(s)
			}
		})
	}
}

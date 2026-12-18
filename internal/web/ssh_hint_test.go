package web

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestSSHHint(t *testing.T) {
	for _, tc := range []struct {
		name, listen, connection, probe, want string
		opts                                  Options
		fail, called                          bool
	}{
		{"detected", "127.0.0.1:18765", "", "203.0.113.10", "ssh -N -L 18765:127.0.0.1:18765 root@203.0.113.10", Options{}, false, true},
		{"public-ssh", "127.0.0.1:18765", "198.51.100.1 50000 203.0.113.11 22", "", "ssh -N -L 18765:127.0.0.1:18765 root@203.0.113.11", Options{}, false, false},
		{"private-eip", "127.0.0.1:18765", "198.51.100.1 50000 10.0.0.8 2222", "203.0.113.12", "ssh -N -L 18765:127.0.0.1:18765 -p 2222 root@203.0.113.12", Options{}, false, true},
		{"override", "127.0.0.1:19000", "198.51.100.1 50000 203.0.113.11 2222", "", "ssh -N -L 19000:127.0.0.1:19000 -p 2200 admin@203.0.113.13", Options{SSHHost: "203.0.113.13", SSHUser: "admin", SSHPort: 2200}, false, false},
		{"ipv6", "[::1]:19000", "", "2001:db8::8", "ssh -N -L 19000:[::1]:19000 root@2001:db8::8", Options{}, false, true},
		{"failed", "127.0.0.1:18765", "", "", "ssh -N -L 18765:127.0.0.1:18765 root@VPS_IP", Options{}, true, true},
		{"invalid-probe", "127.0.0.1:18765", "", "host;command", "ssh -N -L 18765:127.0.0.1:18765 root@VPS_IP", Options{}, false, true},
		{"normalized", "127.0.0.1:18765", "", "", "ssh -N -L 18765:127.0.0.1:18765 root@203.0.113.13", Options{SSHHost: " 203.0.113.13 "}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			lookup := func(ctx context.Context) (string, error) {
				called = true
				deadline, ok := ctx.Deadline()
				if !ok || time.Until(deadline) > 3*time.Second {
					t.Error("probe timeout missing")
				}
				if tc.fail {
					return "", errors.New("offline")
				}
				return tc.probe, nil
			}
			got, note := sshHint(context.Background(), tc.listen, tc.opts, tc.connection, lookup)
			if got != tc.want || called != tc.called {
				t.Fatalf("got %q, probe=%v; want %q, probe=%v", got, called, tc.want, tc.called)
			}
			if strings.Contains(got, "VPS_IP") && !strings.Contains(note, "检测失败") {
				t.Fatal("missing failure guidance")
			}
		})
	}
}

func TestSSHOptionsRejectShellContent(t *testing.T) {
	for _, opts := range []Options{{SSHUser: "root;id"}, {SSHUser: "root\nwhoami"}, {SSHHost: "8.8.8.8;id"}, {SSHHost: "10.0.0.1"}, {SSHPort: -1}, {SSHPort: 65536}} {
		if err := validateSSHOptions(opts); err == nil {
			t.Fatalf("accepted invalid options: %+v", opts)
		}
	}
}

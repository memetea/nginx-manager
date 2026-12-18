package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestInputValidation(t *testing.T) {
	for _, s := range []string{"example.com; return 200;", "*.example.com", "a\n.example.com", "-a.example.com", "localhost", "127.0.0.1", "a..example.com", "中文.com"} {
		if _, err := Domain(s); err == nil {
			t.Errorf("accepted domain %q", s)
		}
	}
	if d, err := Domain(" A.Example.COM. "); err != nil || d != "a.example.com" {
		t.Fatal(d, err)
	}
	for _, s := range []string{"http://example.com:80", "http://10.0.0.1:80", "http://127.0.0.1", "http://127.0.0.1:0", "http://127.0.0.1:65536", "http://127.0.0.1:80/path", "http://user@127.0.0.1:80", "http://127.0.0.1:80?x=1", "http://127.0.0.1:80;return 200;", "file:///etc/passwd"} {
		if _, err := ValidateUpstream(s); err == nil {
			t.Errorf("accepted upstream %q", s)
		}
	}
	for _, s := range []string{"http://127.0.0.1:9090", "https://[::1]:8443", "http://localhost:80/"} {
		if _, err := ValidateUpstream(s); err != nil {
			t.Error(s, err)
		}
	}
	for _, s := range []string{"127.0.0.1", "10.0.0.1", "169.254.1.1", "::", "::1", "invalid"} {
		if _, err := ValidateIP(s); err == nil {
			t.Errorf("accepted IP %q", s)
		}
	}
	if InZone("evilexample.com", "example.com") {
		t.Fatal("suffix confusion")
	}
}

func TestDistributionDetection(t *testing.T) {
	for _, tc := range []struct{ id, like, want string }{{"ubuntu", "debian", "apt-get"}, {"debian", "", "apt-get"}, {"rocky", "rhel centos fedora", "dnf"}, {"alinux", "rhel fedora", "dnf"}, {"anolis", "rhel", "dnf"}, {"custom", "debian", "apt-get"}, {"alpine", "", ""}} {
		if got := PackageManager(tc.id, tc.like); got != tc.want {
			t.Errorf("%s: %s", tc.id, got)
		}
	}
	m := ParseOSRelease("# comment\nID=alinux\nPRETTY_NAME=\"Alibaba Cloud Linux 3\"\nVERSION_ID='3'\n")
	if m["ID"] != "alinux" || m["PRETTY_NAME"] != "Alibaba Cloud Linux 3" || m["VERSION_ID"] != "3" {
		t.Fatal(m)
	}
}

func TestWildcardAndRelativeRenewal(t *testing.T) {
	now := time.Now()
	c := Certificate{Domains: []string{"example.com", "*.example.com"}, NotBefore: now.Add(-40 * time.Hour), ExpiresAt: now.Add(20 * time.Hour)}
	for domain, want := range map[string]bool{"example.com": true, "a.example.com": true, "a.b.example.com": false, "evilexample.com": false} {
		if covers(c, domain) != want {
			t.Error(domain)
		}
	}
	if !renewDue(c, now) {
		t.Fatal("60-hour certificate should renew at hour 40")
	}
	c.NotBefore = now.Add(-10 * time.Hour)
	if renewDue(c, now) {
		t.Fatal("not due")
	}
}

func TestStoreLockAndSecretRedaction(t *testing.T) {
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err = m.SetProfile(ctx, "default", Profile{Provider: "cloudflare", Zone: "example.com", Token: "very-secret"}, true); err != nil {
		t.Fatal(err)
	}
	m.Runner = &fakeRunner{}
	snap, err := m.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Config.Profiles["default"].Token != "" || !snap.Config.Profiles["default"].Configured {
		t.Fatal("secret leaked or missing status")
	}
	if err = m.Store.Locked(ctx, func() error {
		other, _ := NewStore(m.Store.Dir)
		if err := other.Locked(ctx, func() error { return nil }); err == nil {
			t.Fatal("concurrent lock accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err = AtomicWrite(filepath.Join(m.Store.Dir, "transaction.json"), []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if err = m.SetProfile(ctx, "other", Profile{Provider: "cloudflare", Zone: "example.com", Token: "secret"}, true); err == nil {
		t.Fatal("mutation with pending journal accepted")
	}
	b, _ := os.ReadFile(filepath.Join(m.Store.Dir, "audit.jsonl"))
	if strings.Contains(string(b), "very-secret") {
		t.Fatal("secret logged")
	}
}

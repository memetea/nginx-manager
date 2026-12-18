package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fakeRunner struct {
	include, extra       string
	failTest, failReload bool
	tests, reloads       int
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name != "nginx" {
		return "", fmt.Errorf("not installed")
	}
	switch args[0] {
	case "-T":
		return "# configuration file /etc/nginx/nginx.conf:\nhttp {\n include " + filepath.ToSlash(filepath.Join(f.include, "*.conf")) + ";\n}\n" + f.extra, nil
	case "-t":
		f.tests++
		if f.failTest {
			f.failTest = false
			return "", fmt.Errorf("invalid config")
		}
		return "ok", nil
	case "-s":
		f.reloads++
		if f.failReload {
			f.failReload = false
			return "", fmt.Errorf("reload failed")
		}
		return "ok", nil
	case "-v":
		return "nginx test", nil
	}
	return "", nil
}

func nginxFixture(t *testing.T) (*Manager, Config, State, *fakeRunner) {
	t.Helper()
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, st, _ := m.Store.Load()
	c.IncludeDir = t.TempDir()
	c.NginxConf = filepath.Join(c.IncludeDir, "nginx.conf")
	if err = m.Store.SaveConfig(c); err != nil {
		t.Fatal(err)
	}
	f := &fakeRunner{include: c.IncludeDir}
	m.Runner = f
	st.Certificates["cert"] = Certificate{ID: "cert", Directory: filepath.Join(m.Store.Dir, "cert"), ExpiresAt: time.Now().Add(time.Hour * 24)}
	return m, c, st, f
}

func TestNginxTransactionAndRollback(t *testing.T) {
	for _, failure := range []string{"none", "test", "reload"} {
		t.Run(failure, func(t *testing.T) {
			m, c, st, r := nginxFixture(t)
			if err := m.Store.SaveState(st); err != nil {
				t.Fatal(err)
			}
			original := managedHeader + "# original\n"
			sitePath := filepath.Join(c.IncludeDir, "ngm-a.example.com.conf")
			os.WriteFile(sitePath, []byte(original), 0644)
			next := cloneState(st)
			next.Sites["a.example.com"] = Site{Domain: "a.example.com", Upstream: "http://127.0.0.1:9090", Certificate: "cert", Enabled: true, WebSocket: true}
			r.failTest = failure == "test"
			r.failReload = failure == "reload"
			err := m.apply(context.Background(), c, st, next)
			data, _ := os.ReadFile(sitePath)
			_, saved, e := m.Store.Load()
			if e != nil {
				t.Fatal(e)
			}
			if failure == "none" {
				if err != nil || !strings.Contains(string(data), "proxy_pass http://127.0.0.1:9090;") || len(saved.Sites) != 1 {
					t.Fatal(string(data), saved, err)
				}
			} else {
				if err == nil || string(data) != original || len(saved.Sites) != 0 {
					t.Fatal(string(data), saved, err)
				}
				if r.reloads == 0 {
					t.Fatal("rollback not reloaded")
				}
			}
			if _, e = os.Stat(filepath.Join(m.Store.Dir, "transaction.json")); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("journal remains", e)
			}
		})
	}
}

func TestRefusesUnmanagedConfigAndDuplicateDomain(t *testing.T) {
	m, c, st, r := nginxFixture(t)
	path := filepath.Join(c.IncludeDir, "ngm-00-common.conf")
	os.WriteFile(path, []byte("# user file\n"), 0644)
	if err := m.apply(context.Background(), c, st, cloneState(st)); err == nil {
		t.Fatal("overwrote unmanaged file")
	}
	r.extra = "# configuration file /etc/nginx/other.conf:\nserver { server_name a.example.com; }\n"
	if err := m.inspectNginx(context.Background(), c, "a.example.com"); err == nil {
		t.Fatal("duplicate domain accepted")
	}
}

func TestRecoverInterruptedTransaction(t *testing.T) {
	m, c, st, r := nginxFixture(t)
	path := filepath.Join(c.IncludeDir, "ngm-a.example.com.conf")
	before := []byte(managedHeader + "# before\n")
	os.WriteFile(path, []byte(managedHeader+"# incomplete\n"), 0644)
	j := journal{Files: []fileBackup{{Path: path, Exists: true, Data: before}}, State: st}
	if err := writeJSON(filepath.Join(m.Store.Dir, "transaction.json"), j); err != nil {
		t.Fatal(err)
	}
	if err := m.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if string(data) != string(before) || r.reloads != 1 {
		t.Fatal(string(data), r.reloads)
	}
}

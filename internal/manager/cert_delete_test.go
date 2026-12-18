package manager

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func deletionFixture(t *testing.T) (*Manager, string, string) {
	t.Helper()
	m, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	id := certID("default", "example.com", ProductionCA)
	dir := filepath.Join(m.Store.Dir, "certificates", id, "0123456789abcdef")
	if err = os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, "key.pem"), []byte("test private key"), 0600); err != nil {
		t.Fatal(err)
	}
	_, st, _ := m.Store.Load()
	st.Certificates[id] = Certificate{ID: id, Domains: []string{"example.com", "*.example.com"}, Directory: dir}
	if err = m.Store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	return m, id, dir
}

func TestDeleteUnusedCertificate(t *testing.T) {
	m, id, dir := deletionFixture(t)
	otherID := certID("other", "other.example", ProductionCA)
	otherDir := filepath.Join(m.Store.Dir, "certificates", otherID, "0123456789abcdef")
	os.MkdirAll(otherDir, 0700)
	_, st, _ := m.Store.Load()
	st.Certificates[otherID] = Certificate{ID: otherID, Directory: otherDir}
	m.Store.SaveState(st)
	oldVersion := filepath.Join(filepath.Dir(dir), "fedcba9876543210")
	os.MkdirAll(oldVersion, 0700)
	os.WriteFile(filepath.Join(oldVersion, "key.pem"), []byte("old key"), 0600)
	if err := m.DeleteCertificate(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	_, after, _ := m.Store.Load()
	if _, ok := after.Certificates[id]; ok {
		t.Fatal("certificate still in renewal set")
	}
	if _, err := os.Stat(filepath.Dir(dir)); !os.IsNotExist(err) {
		t.Fatal("versions not removed", err)
	}
	if _, ok := after.Certificates[otherID]; !ok {
		t.Fatal("other certificate removed")
	}
	if _, err := os.Stat(otherDir); err != nil {
		t.Fatal("other directory removed", err)
	}
}

func TestDeleteCertificateRejectsReferences(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		t.Run(map[bool]string{true: "enabled", false: "disabled"}[enabled], func(t *testing.T) {
			m, id, dir := deletionFixture(t)
			_, st, _ := m.Store.Load()
			st.Sites["a.example.com"] = Site{Domain: "a.example.com", Certificate: id, Enabled: enabled}
			m.Store.SaveState(st)
			if err := m.DeleteCertificate(context.Background(), id); err == nil || !strings.Contains(err.Error(), "a.example.com") {
				t.Fatal(err)
			}
			_, after, _ := m.Store.Load()
			if _, ok := after.Certificates[id]; !ok {
				t.Fatal("record lost")
			}
			if _, err := os.Stat(dir); err != nil {
				t.Fatal("files lost", err)
			}
		})
	}
}

func TestDeleteCertificatePathBoundaries(t *testing.T) {
	m, id, dir := deletionFixture(t)
	outside := t.TempDir()
	for _, bad := range []string{m.Store.Dir, filepath.Join(m.Store.Dir, "certificates"), filepath.Dir(dir), filepath.Join(outside, "0123456789abcdef"), filepath.Join(m.Store.Dir, "certificates", "other", "0123456789abcdef")} {
		if _, err := m.certificateDeletePath(id, bad); err == nil {
			t.Errorf("accepted unsafe path %s", bad)
		}
	}
	for _, badID := range []string{"", "../accounts", "../../outside", strings.Repeat("a", 25)} {
		if err := m.DeleteCertificate(context.Background(), badID); err == nil {
			t.Errorf("accepted ID %q", badID)
		}
	}
	_, st, _ := m.Store.Load()
	cert := st.Certificates[id]
	cert.Directory = outside
	st.Certificates[id] = cert
	m.Store.SaveState(st)
	if err := m.DeleteCertificate(context.Background(), id); err == nil {
		t.Fatal("outside directory accepted")
	}
	_, st, _ = m.Store.Load()
	if _, ok := st.Certificates[id]; !ok {
		t.Fatal("invalid-path failure removed renewal state")
	}
}

func TestDeleteCertificateMissingFiles(t *testing.T) {
	m, id, dir := deletionFixture(t)
	// Remove only explicitly named fixture files/directories, no recursive deletion.
	os.Remove(filepath.Join(dir, "key.pem"))
	os.Remove(dir)
	os.Remove(filepath.Dir(dir))
	if err := m.DeleteCertificate(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteCertificateRejectsSymlink(t *testing.T) {
	m, id, dir := deletionFixture(t)
	outside := t.TempDir()
	link := filepath.Join(m.Store.Dir, "certificates", "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlink unavailable:", err)
	}
	if err := os.Rename(filepath.Dir(dir), filepath.Join(m.Store.Dir, "certificates", "backup")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Dir(dir)); err != nil {
		t.Fatal(err)
	}
	if err := m.DeleteCertificate(context.Background(), id); err == nil {
		t.Fatal("symlink target accepted")
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatal("outside directory affected", err)
	}
}

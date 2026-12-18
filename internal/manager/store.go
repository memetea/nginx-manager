package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/gofrs/flock"
)

type Store struct{ Dir string }

func NewStore(dir string) (*Store, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(abs, "\r\n\x00\";$") {
		return nil, fmt.Errorf("数据目录含不支持的字符")
	}
	if info, e := os.Lstat(abs); e == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("数据目录不能是符号链接")
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	if err = os.Chmod(abs, 0700); err != nil {
		return nil, err
	}
	return &Store{Dir: abs}, nil
}

func AtomicWrite(path string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".ngm-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	// Persist the directory entry as well as file content on Linux.
	if runtime.GOOS != "windows" {
		d, err := os.Open(filepath.Dir(path))
		if err != nil {
			return err
		}
		defer d.Close()
		return d.Sync()
	}
	return nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWrite(path, append(b, '\n'), 0600)
}
func readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (s *Store) Load() (Config, State, error) {
	c := Config{ACMEDirectory: ProductionCA, NginxConf: "/etc/nginx/nginx.conf", IncludeDir: "/etc/nginx/conf.d", DefaultProfile: "default", Profiles: map[string]Profile{}}
	st := State{Sites: map[string]Site{}, Certificates: map[string]Certificate{}, DNS: map[string]DNSBinding{}}
	if err := readJSON(filepath.Join(s.Dir, "config.json"), &c); err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, st, err
	}
	if err := readJSON(filepath.Join(s.Dir, "state.json"), &st); err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, st, err
	}
	if c.Profiles == nil {
		c.Profiles = map[string]Profile{}
	}
	if st.Sites == nil {
		st.Sites = map[string]Site{}
	}
	if st.Certificates == nil {
		st.Certificates = map[string]Certificate{}
	}
	if st.DNS == nil {
		st.DNS = map[string]DNSBinding{}
	}
	return c, st, nil
}

func (s *Store) SaveConfig(c Config) error { return writeJSON(filepath.Join(s.Dir, "config.json"), c) }
func (s *Store) SaveState(st State) error  { return writeJSON(filepath.Join(s.Dir, "state.json"), st) }

func (s *Store) Locked(ctx context.Context, fn func() error) error {
	l := flock.New(filepath.Join(s.Dir, "operation.lock"))
	ok, err := l.TryLock()
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("另一项管理操作正在执行，请稍后重试")
	}
	defer l.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	// A journal is left after process termination/power loss. Only recovery may write.
	return fn()
}

func (s *Store) Audit(action string, err error) {
	entry := map[string]any{"time": time.Now().UTC(), "action": action, "success": err == nil}
	// Do not record provider responses, secrets or login keys in the audit log.
	b, _ := json.Marshal(entry)
	f, e := os.OpenFile(filepath.Join(s.Dir, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

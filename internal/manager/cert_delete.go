package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var certificateIDPattern = regexp.MustCompile(`^[0-9a-f]{24}$`)
var generationPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// DeleteCertificate removes local management and files, not CA revocation.
// The operation lock also covers renewal, so a deleted record cannot be renewed
// by a concurrent CLI or Web operation using an older state snapshot.
func (m *Manager) DeleteCertificate(ctx context.Context, id string) error {
	if !certificateIDPattern.MatchString(id) {
		return fmt.Errorf("无效证书 ID")
	}
	return m.mutate(ctx, "certificate.delete", func(c Config, st State) error {
		cert, ok := st.Certificates[id]
		if !ok {
			return fmt.Errorf("证书不存在，请刷新列表")
		}
		var references []string
		for _, site := range st.Sites {
			if site.Certificate == id {
				references = append(references, site.Domain)
			}
		}
		if len(references) > 0 {
			sort.Strings(references)
			return fmt.Errorf("证书仍被站点引用（含停用站点），不能删除：%s", strings.Join(references, "、"))
		}
		target, err := m.certificateDeletePath(id, cert.Directory)
		if err != nil {
			return err
		}
		// Refuse unexpected shared storage, even if state was manually edited.
		for otherID, other := range st.Certificates {
			if otherID == id {
				continue
			}
			rel, err := filepath.Rel(target, filepath.Clean(other.Directory))
			if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return fmt.Errorf("证书目录仍被其他证书记录引用，拒绝删除")
			}
		}
		delete(st.Certificates, id)
		// Stop renewal first. A crash or cleanup failure must not renew this cert.
		if err = m.Store.SaveState(st); err != nil {
			return err
		}
		if err = os.RemoveAll(target); err != nil {
			return fmt.Errorf("证书已移出列表并停止续期，但本机文件清理失败（%s）：%w", target, err)
		}
		return nil
	})
}

func (m *Manager) certificateDeletePath(id, directory string) (string, error) {
	base := filepath.Join(m.Store.Dir, "certificates")
	target := filepath.Join(base, id)
	directory = filepath.Clean(directory)
	if !filepath.IsAbs(directory) || filepath.Dir(directory) != target || !generationPattern.MatchString(filepath.Base(directory)) {
		return "", fmt.Errorf("证书路径不属于该证书的受管目录，拒绝删除")
	}
	// Verify the final absolute target and each component below the data directory
	// before recursive deletion. Never traverse a symlink or Windows junction.
	rel, err := filepath.Rel(m.Store.Dir, target)
	if err != nil || rel != filepath.Join("certificates", id) {
		return "", fmt.Errorf("证书删除路径超出数据目录")
	}
	for _, path := range []string{m.Store.Dir, base, target} {
		info, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("拒绝删除非普通证书目录或符号链接：%s", path)
		}
	}
	return target, nil
}

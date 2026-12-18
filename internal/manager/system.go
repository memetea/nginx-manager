package manager

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type Runner interface {
	Run(context.Context, string, ...string) (string, error)
}
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	b, err := c.CombinedOutput()
	if err != nil {
		return string(b), fmt.Errorf("%s 执行失败: %w\n%s", name, err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

type Environment struct {
	OS             string          `json:"os"`
	Arch           string          `json:"arch"`
	ID             string          `json:"id"`
	Version        string          `json:"version"`
	Name           string          `json:"name"`
	PackageManager string          `json:"package_manager"`
	Supported      bool            `json:"supported"`
	Root           bool            `json:"root"`
	Systemd        bool            `json:"systemd"`
	Nginx          string          `json:"nginx"`
	NginxActive    bool            `json:"nginx_active"`
	Ports          map[string]bool `json:"ports_in_use"`
}

func ParseOSRelease(data string) map[string]string {
	m := map[string]string{}
	scan := bufio.NewScanner(strings.NewReader(data))
	for scan.Scan() {
		line := strings.TrimSpace(scan.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			m[k] = strings.Trim(v, "\"'")
		}
	}
	return m
}

func PackageManager(id, like string) string {
	switch id {
	case "ubuntu", "debian":
		return "apt-get"
	case "rocky", "almalinux", "rhel", "centos", "alinux", "anolis":
		return "dnf"
	}
	for _, id = range strings.Fields(like) {
		switch id {
		case "debian", "ubuntu":
			return "apt-get"
		case "rhel", "fedora", "centos":
			return "dnf"
		}
	}
	return ""
}

func Detect(ctx context.Context, r Runner) Environment {
	e := Environment{OS: runtime.GOOS, Arch: runtime.GOARCH, Root: os.Geteuid() == 0, Ports: map[string]bool{}}
	b, _ := os.ReadFile("/etc/os-release")
	m := ParseOSRelease(string(b))
	e.ID = m["ID"]
	e.Version = m["VERSION_ID"]
	e.Name = m["PRETTY_NAME"]
	e.PackageManager = PackageManager(e.ID, m["ID_LIKE"])
	e.Supported = e.OS == "linux" && e.PackageManager != ""
	_, err := os.Stat("/run/systemd/system")
	e.Systemd = err == nil
	if out, err := r.Run(ctx, "nginx", "-v"); err == nil {
		e.Nginx = strings.TrimSpace(out)
	}
	_, err = r.Run(ctx, "systemctl", "is-active", "--quiet", "nginx")
	e.NginxActive = err == nil
	for _, port := range []string{"80", "443"} {
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 200*time.Millisecond)
		e.Ports[port] = err == nil
		if c != nil {
			c.Close()
		}
	}
	return e
}

func InstallNginx(ctx context.Context, r Runner) error {
	e := Detect(ctx, r)
	if !e.Supported {
		return fmt.Errorf("当前系统不支持自动安装: %s；支持 Debian/Ubuntu、Rocky/RHEL 和 Alibaba Cloud Linux", e.Name)
	}
	if !e.Root {
		return fmt.Errorf("安装需要 root 权限")
	}
	if !e.Systemd {
		return fmt.Errorf("自动安装要求 systemd；容器或其他 init 系统请手动安装 Nginx")
	}
	if e.Nginx == "" {
		if e.PackageManager == "apt-get" {
			if _, err := r.Run(ctx, "apt-get", "update"); err != nil {
				return err
			}
			if _, err := r.Run(ctx, "env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "install", "-y", "nginx", "ca-certificates"); err != nil {
				return err
			}
		} else {
			pm := "dnf"
			if _, err := exec.LookPath(pm); err != nil {
				pm = "yum"
			}
			if _, err := r.Run(ctx, pm, "install", "-y", "nginx", "ca-certificates"); err != nil {
				return err
			}
		}
	}
	_, err := r.Run(ctx, "systemctl", "enable", "--now", "nginx")
	return err
}

// RHEL family SELinux needs outbound proxy access and readable certificate labels.
// This is an explicit operation because it changes a persistent system policy.
func SetupSELinux(ctx context.Context, r Runner, dir string) error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return fmt.Errorf("需要在 Linux 上以 root 执行")
	}
	out, err := r.Run(ctx, "getenforce")
	if err != nil {
		return fmt.Errorf("无法检测 SELinux，请确认已安装 policycoreutils: %w", err)
	}
	if strings.TrimSpace(out) == "Disabled" {
		return nil
	}
	if _, err := exec.LookPath("semanage"); err != nil {
		pm, pkg := "dnf", "policycoreutils-python-utils"
		if _, err := exec.LookPath(pm); err != nil {
			pm, pkg = "yum", "policycoreutils-python"
		}
		if _, err := r.Run(ctx, pm, "install", "-y", pkg); err != nil {
			return err
		}
	}
	if _, err = r.Run(ctx, "setsebool", "-P", "httpd_can_network_connect", "on"); err != nil {
		return err
	}
	// Data directory is fixed at initialization, escaped for semanage's regex syntax.
	pattern := regexpQuote(dir) + "(/.*)?"
	if _, err = r.Run(ctx, "semanage", "fcontext", "-a", "-t", "httpd_config_t", pattern); err != nil {
		if _, err = r.Run(ctx, "semanage", "fcontext", "-m", "-t", "httpd_config_t", pattern); err != nil {
			return err
		}
	}
	_, err = r.Run(ctx, "restorecon", "-RF", dir)
	return err
}

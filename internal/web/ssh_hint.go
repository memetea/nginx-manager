package web

import (
	"context"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"nginx-manager/internal/manager"
)

var sshUserPattern = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$`)

func validateSSHOptions(opts Options) error {
	if opts.SSHHost != "" {
		if _, err := manager.ValidateIP(opts.SSHHost); err != nil {
			return fmt.Errorf("--ssh-host 需要公网 IP：%w", err)
		}
	}
	if opts.SSHUser != "" && !sshUserPattern.MatchString(opts.SSHUser) {
		return fmt.Errorf("--ssh-user 不是有效的 SSH 用户名")
	}
	if opts.SSHPort < 0 || opts.SSHPort > 65535 {
		return fmt.Errorf("--ssh-port 应为 1–65535，0 表示自动检测")
	}
	return nil
}

// SSH_CONNECTION uses: client-IP client-port server-IP server-port. A private
// server-IP on an ECS/EIP instance must not be presented as the public endpoint.
func sshHint(ctx context.Context, listen string, opts Options, connection string, lookup func(context.Context) (string, error)) (string, string) {
	host, port, _ := net.SplitHostPort(listen)
	remote, _ := manager.ValidateIP(opts.SSHHost)
	sshPort := opts.SSHPort
	fields := strings.Fields(connection)
	if len(fields) == 4 {
		if remote == "" {
			remote, _ = manager.ValidateIP(fields[2])
		}
		if sshPort == 0 {
			p, err := strconv.Atoi(fields[3])
			if err == nil && p > 0 && p <= 65535 {
				sshPort = p
			}
		}
	}
	note := ""
	if remote == "" {
		probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		ip, err := lookup(probeCtx)
		if err == nil {
			remote, _ = manager.ValidateIP(ip)
		}
		if remote != "" {
			note = "公网 IP 为自动检测结果；NAT/EIP 或多公网入口环境请核对，可用 --ssh-host 指定。"
		}
	}
	if remote == "" {
		remote = "VPS_IP"
		note = "公网 IP 检测失败，请把 VPS_IP 替换为 VPS 的公网 IP，或用 --ssh-host 指定。"
	}
	if sshPort == 0 {
		sshPort = 22
	}
	user := opts.SSHUser
	if user == "" {
		user = "root"
	}
	command := "ssh -N -L " + port + ":" + net.JoinHostPort(host, port)
	if sshPort != 22 {
		command += " -p " + strconv.Itoa(sshPort)
	}
	command += " " + user + "@" + remote
	return command, note
}

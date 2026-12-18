package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"
	"nginx-manager/internal/manager"
	"nginx-manager/internal/web"
)

var version = "dev"

const help = `ngm — Linux Nginx 管理工具

用法：ngm [--data-dir /var/lib/ngm] 命令

  doctor                            检测系统、端口与 Nginx
  init [--no-install]                安装并初始化 Nginx
  settings --email 邮箱 --accept-tos [--staging]
  profile configure 名称 --zone example.com [--provider cloudflare|alidns]
  profile list                      查看 DNS 配置（隐藏凭据）
  dns sync 域名 --ip 公网IP [--profile 名称] [--proxied]
  dns list                          查看本工具记录的 DNS 绑定
  cert issue example.com [--profile 名称] [--force]
                                    申请根域名及泛域名证书
  cert list                         查看证书
  cert delete 证书ID                 删除未被站点引用的本机证书并停止其续期
  cert renew                        检查并续期到达生命周期 2/3 的证书
  site add 域名 --upstream http://127.0.0.1:9090 --ip 公网IP
           [--profile 名称] [--proxied] [--skip-dns] [--websocket]
  site list                         查看站点
  site enable|disable|remove 域名    启用、停用、移除站点
                  remove 可选 --delete-dns（仅删除本工具创建且未被外部修改的记录）
  timer install                     安装 systemd 自动续期任务
  selinux setup                     配置 RHEL 系 SELinux 反代权限与证书标签
  recover                           恢复中断的 Nginx 配置事务
  web [--listen 127.0.0.1:18765] [--idle 30m] [--max-age 2h]
                                    前台启动临时 Web 控制台
  version                           显示版本

Cloudflare 凭据：CF_DNS_API_TOKEN 或交互输入；需要区域读取和 DNS 编辑权限。
阿里云凭据：ALICLOUD_ACCESS_KEY、ALICLOUD_SECRET_KEY，可选 ALICLOUD_SECURITY_TOKEN。
profile configure 支持 --token-file、--access-key-id-file、--access-key-secret-file。
所有全局参数放在命令前。所有管理数据保存于 --data-dir。
`

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "错误:", err)
		os.Exit(1)
	}
}

func flags(name string) *flag.FlagSet { return flag.NewFlagSet(name, flag.ContinueOnError) }
func output(v any) error              { e := json.NewEncoder(os.Stdout); e.SetIndent("", "  "); return e.Encode(v) }
func arg(args []string) (string, []string, error) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", nil, fmt.Errorf("缺少名称或域名参数")
	}
	return args[0], args[1:], nil
}
func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return fmt.Errorf("未知参数: %s", strings.Join(f.Args(), " "))
	}
	return nil
}

func readSecret(path, envName, prompt string) (string, error) {
	if path != "" {
		b, err := os.ReadFile(path)
		return strings.TrimSpace(string(b)), err
	}
	if value := os.Getenv(envName); value != "" {
		return value, nil
	}
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return "", fmt.Errorf("请设置 %s 或指定凭据文件", envName)
	}
	fmt.Fprint(os.Stderr, prompt+": ")
	b, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	return strings.TrimSpace(string(b)), err
}

func run() error {
	f := flags("ngm")
	dir := f.String("data-dir", "/var/lib/ngm", "管理数据目录")
	if err := f.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Print(help)
			return nil
		}
		return err
	}
	args := f.Args()
	if len(args) == 0 || args[0] == "help" {
		fmt.Print(help)
		return nil
	}
	if args[0] == "version" {
		fmt.Println(version)
		return nil
	}
	m, err := manager.New(*dir)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cmd := args[0]
	args = args[1:]
	switch cmd {
	case "doctor":
		snap, err := m.Snapshot(ctx)
		if err != nil {
			return err
		}
		return output(snap)
	case "init":
		f := flags(cmd)
		noInstall := f.Bool("no-install", false, "使用已有 Nginx")
		conf := f.String("nginx-conf", "", "Nginx 主配置绝对路径")
		include := f.String("include-dir", "", "http 块中 include 的目录")
		if err := parse(f, args); err != nil {
			return err
		}
		return m.Initialize(ctx, !*noInstall, *conf, *include)
	case "settings":
		f := flags(cmd)
		email := f.String("email", "", "ACME 邮箱")
		tos := f.Bool("accept-tos", false, "同意 Let's Encrypt 服务条款")
		staging := f.Bool("staging", false, "测试 CA")
		if err := parse(f, args); err != nil {
			return err
		}
		return m.SetSettings(ctx, manager.Settings{Email: *email, AcceptTOS: *tos, Staging: *staging})
	case "profile":
		if len(args) == 0 {
			return fmt.Errorf("缺少 profile 子命令")
		}
		if args[0] == "list" {
			c, _, err := m.Store.Load()
			if err != nil {
				return err
			}
			for n, p := range c.Profiles {
				c.Profiles[n] = p.Redacted()
			}
			return output(c.Profiles)
		}
		if args[0] != "configure" {
			return fmt.Errorf("未知 profile 子命令")
		}
		name, rest, err := arg(args[1:])
		if err != nil {
			return err
		}
		f := flags(cmd)
		provider := f.String("provider", "cloudflare", "DNS 提供商")
		zone := f.String("zone", "", "DNS 区域")
		zoneID := f.String("zone-id", "", "Cloudflare 区域 ID（可选）")
		def := f.Bool("default", false, "设为默认")
		tokenFile := f.String("token-file", "", "Token 文件")
		idFile := f.String("access-key-id-file", "", "AccessKey ID 文件")
		secretFile := f.String("access-key-secret-file", "", "AccessKey Secret 文件")
		if err = parse(f, rest); err != nil {
			return err
		}
		p := manager.Profile{Provider: *provider, Zone: *zone, ZoneID: *zoneID}
		switch *provider {
		case "cloudflare":
			p.Token, err = readSecret(*tokenFile, "CF_DNS_API_TOKEN", "Cloudflare API Token")
		case "alidns":
			p.AccessKeyID, err = readSecret(*idFile, "ALICLOUD_ACCESS_KEY", "阿里云 AccessKey ID")
			if err == nil {
				p.AccessKeySecret, err = readSecret(*secretFile, "ALICLOUD_SECRET_KEY", "阿里云 AccessKey Secret")
			}
			p.SecurityToken = os.Getenv("ALICLOUD_SECURITY_TOKEN")
		default:
			return fmt.Errorf("DNS 提供商应为 cloudflare 或 alidns")
		}
		if err != nil {
			return err
		}
		return m.SetProfile(ctx, name, p, *def)
	case "dns":
		if len(args) == 0 {
			return fmt.Errorf("缺少 dns 子命令")
		}
		if args[0] == "list" {
			_, st, err := m.Store.Load()
			if err != nil {
				return err
			}
			return output(st.DNS)
		}
		if args[0] != "sync" {
			return fmt.Errorf("未知 dns 子命令")
		}
		domain, rest, err := arg(args[1:])
		if err != nil {
			return err
		}
		f := flags(cmd)
		profile := f.String("profile", "", "DNS 配置")
		ip := f.String("ip", "", "公网 IP")
		proxied := f.Bool("proxied", false, "Cloudflare 代理")
		if err = parse(f, rest); err != nil {
			return err
		}
		return m.SyncDNS(ctx, *profile, domain, *ip, *proxied)
	case "cert":
		if len(args) == 0 {
			return fmt.Errorf("缺少 cert 子命令")
		}
		switch args[0] {
		case "list":
			_, st, err := m.Store.Load()
			if err != nil {
				return err
			}
			return output(st.Certificates)
		case "renew":
			return m.Renew(ctx)
		case "delete":
			id, rest, err := arg(args[1:])
			if err != nil {
				return err
			}
			if len(rest) != 0 {
				return fmt.Errorf("用法: ngm cert delete 证书ID")
			}
			return m.DeleteCertificate(ctx, id)
		case "issue":
			domain, rest, err := arg(args[1:])
			if err != nil {
				return err
			}
			f := flags(cmd)
			profile := f.String("profile", "", "DNS 配置")
			force := f.Bool("force", false, "强制重新签发")
			if err = parse(f, rest); err != nil {
				return err
			}
			return m.IssueCertificate(ctx, *profile, domain, *force)
		}
		return fmt.Errorf("未知 cert 子命令")
	case "site":
		if len(args) == 0 {
			return fmt.Errorf("缺少 site 子命令")
		}
		if args[0] == "list" {
			_, st, err := m.Store.Load()
			if err != nil {
				return err
			}
			return output(st.Sites)
		}
		domain, rest, err := arg(args[1:])
		if err != nil {
			return err
		}
		f := flags(cmd)
		switch args[0] {
		case "add":
			upstream := f.String("upstream", "", "本机后端 URL")
			profile := f.String("profile", "", "DNS 配置")
			ip := f.String("ip", "", "公网 IP")
			proxy := f.Bool("proxied", false, "Cloudflare 代理")
			skip := f.Bool("skip-dns", false, "保留 DNS")
			ws := f.Bool("websocket", false, "WebSocket")
			if err = parse(f, rest); err != nil {
				return err
			}
			return m.AddSite(ctx, manager.SiteInput{Domain: domain, Upstream: *upstream, Profile: *profile, IP: *ip, Proxied: *proxy, SkipDNS: *skip, WebSocket: *ws})
		case "enable", "disable":
			if err = parse(f, rest); err != nil {
				return err
			}
			return m.SetSiteEnabled(ctx, domain, args[0] == "enable")
		case "remove":
			del := f.Bool("delete-dns", false, "清理本工具创建的 DNS 记录")
			if err = parse(f, rest); err != nil {
				return err
			}
			return m.RemoveSite(ctx, domain, *del)
		}
		return fmt.Errorf("未知 site 子命令")
	case "timer":
		if len(args) != 1 || args[0] != "install" {
			return fmt.Errorf("用法: ngm timer install")
		}
		return m.InstallTimer(ctx)
	case "selinux":
		if len(args) != 1 || args[0] != "setup" {
			return fmt.Errorf("用法: ngm selinux setup")
		}
		return m.Store.Locked(ctx, func() error { return manager.SetupSELinux(ctx, m.Runner, m.Store.Dir) })
	case "recover":
		return m.Recover(ctx)
	case "web":
		f := flags(cmd)
		listen := f.String("listen", "127.0.0.1:18765", "仅支持回环地址")
		idle := f.Duration("idle", 30*time.Minute, "空闲关闭时间")
		maxAge := f.Duration("max-age", 2*time.Hour, "最长开启时间")
		sshHost := f.String("ssh-host", "", "SSH 公网 IP，留空自动检测")
		sshUser := f.String("ssh-user", "root", "SSH 登录用户名")
		sshPort := f.Int("ssh-port", 0, "SSH 端口，0 表示从当前 SSH 连接检测或使用 22")
		if err := parse(f, args); err != nil {
			return err
		}
		return web.Serve(ctx, m, web.Options{Listen: *listen, Idle: *idle, MaxAge: *maxAge, SSHHost: *sshHost, SSHUser: *sshUser, SSHPort: *sshPort}, os.Stdout)
	default:
		return fmt.Errorf("未知命令 %s；使用 ngm help 查看用法", cmd)
	}
}

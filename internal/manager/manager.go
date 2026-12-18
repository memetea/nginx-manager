package manager

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type Manager struct {
	Store    *Store
	Runner   Runner
	Provider func(Profile) (DNSProvider, error)
}

func New(dir string) (*Manager, error) {
	s, err := NewStore(dir)
	if err != nil {
		return nil, err
	}
	return &Manager{Store: s, Runner: ExecRunner{}, Provider: NewDNSProvider}, nil
}

func (m *Manager) mutate(ctx context.Context, action string, fn func(Config, State) error) (err error) {
	defer func() { m.Store.Audit(action, err) }()
	return m.Store.Locked(ctx, func() error {
		if err := m.pending(); err != nil {
			return err
		}
		c, st, err := m.Store.Load()
		if err != nil {
			return err
		}
		return fn(c, st)
	})
}

func cloneState(s State) State {
	b, _ := json.Marshal(s)
	var out State
	json.Unmarshal(b, &out)
	return out
}
func requireLinux() error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return fmt.Errorf("此操作需要在 Linux 上以 root 执行")
	}
	return nil
}

type Settings struct {
	Email     string `json:"email"`
	AcceptTOS bool   `json:"accept_tos"`
	Staging   bool   `json:"staging"`
}

func (m *Manager) SetSettings(ctx context.Context, input Settings) error {
	a, err := mail.ParseAddress(input.Email)
	if err != nil || a.Address != input.Email {
		return fmt.Errorf("请填写有效的 ACME 联系邮箱")
	}
	return m.mutate(ctx, "settings", func(c Config, st State) error {
		c.Email = input.Email
		c.AcceptTOS = input.AcceptTOS
		c.ACMEDirectory = ProductionCA
		if input.Staging {
			c.ACMEDirectory = StagingCA
		}
		return m.Store.SaveConfig(c)
	})
}

func (m *Manager) SetProfile(ctx context.Context, name string, p Profile, makeDefault bool) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("DNS 配置名称只能包含字母、数字、下划线或横线，最长 64 字符")
	}
	if p.Provider == "" {
		p.Provider = "cloudflare"
	}
	zone, err := Domain(p.Zone)
	if err != nil {
		return err
	}
	p.Zone = zone
	return m.mutate(ctx, "profile.configure", func(c Config, st State) error {
		old, exists := c.Profiles[name]
		// An empty secret means keep the saved value, only for the same provider.
		if exists && old.Provider == p.Provider {
			if p.Token == "" {
				p.Token = old.Token
			}
			if p.AccessKeyID == "" {
				p.AccessKeyID = old.AccessKeyID
			}
			if p.AccessKeySecret == "" {
				p.AccessKeySecret = old.AccessKeySecret
			}
		}
		if err := p.Validate(); err != nil {
			return err
		}
		if exists && (old.Provider != p.Provider || old.Zone != p.Zone || old.ZoneID != p.ZoneID) {
			for _, s := range st.Sites {
				if s.Profile == name {
					return fmt.Errorf("该 DNS 配置被站点使用，请创建新配置")
				}
			}
			for _, cert := range st.Certificates {
				if cert.Profile == name {
					return fmt.Errorf("该 DNS 配置被证书使用，请创建新配置")
				}
			}
			for _, b := range st.DNS {
				if b.Profile == name {
					return fmt.Errorf("该 DNS 配置被解析记录使用，请创建新配置")
				}
			}
		}
		p.Configured = false
		c.Profiles[name] = p
		if makeDefault || len(c.Profiles) == 1 {
			c.DefaultProfile = name
		}
		return m.Store.SaveConfig(c)
	})
}

func (m *Manager) Initialize(ctx context.Context, install bool, conf, include string) error {
	if err := requireLinux(); err != nil {
		return err
	}
	return m.mutate(ctx, "init", func(c Config, st State) error {
		if install {
			if err := InstallNginx(ctx, m.Runner); err != nil {
				return err
			}
		}
		if conf != "" {
			c.NginxConf = conf
		}
		if include != "" {
			c.IncludeDir = include
		}
		for _, p := range []string{c.NginxConf, c.IncludeDir} {
			if !filepath.IsAbs(p) || strings.ContainsAny(p, "\r\n\x00\"';$") {
				return fmt.Errorf("Nginx 配置路径必须是合法的绝对路径")
			}
		}
		previous, _, err := m.Store.Load()
		if err != nil {
			return err
		}
		if len(st.Sites) > 0 && (c.NginxConf != previous.NginxConf || c.IncludeDir != previous.IncludeDir) {
			return fmt.Errorf("已有站点时不能更改 Nginx 配置路径")
		}
		if err := m.inspectNginx(ctx, c, ""); err != nil {
			return err
		}
		return m.Store.SaveConfig(c)
	})
}

func (m *Manager) IssueCertificate(ctx context.Context, profile, domain string, force bool) error {
	if err := requireLinux(); err != nil {
		return err
	}
	domain, err := Domain(domain)
	if err != nil {
		return err
	}
	return m.mutate(ctx, "certificate.issue", func(c Config, st State) error {
		if profile == "" {
			profile = c.DefaultProfile
		}
		id := certID(profile, domain, c.ACMEDirectory)
		if cert, ok := st.Certificates[id]; ok && !force && covers(cert, domain) && !renewDue(cert, time.Now()) {
			return nil
		}
		cert, err := m.issue(ctx, c, profile, domain)
		if err != nil {
			return err
		}
		next := cloneState(st)
		next.Certificates[id] = cert
		if len(st.Sites) == 0 {
			return m.Store.SaveState(next)
		}
		return m.apply(ctx, c, st, next)
	})
}

func (m *Manager) Renew(ctx context.Context) error {
	if err := requireLinux(); err != nil {
		return err
	}
	return m.mutate(ctx, "certificate.renew", func(c Config, st State) error {
		var errs []error
		ids := make([]string, 0, len(st.Certificates))
		for id := range st.Certificates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			old := st.Certificates[id]
			if !renewDue(old, time.Now()) {
				continue
			}
			if err := ctx.Err(); err != nil {
				return errors.Join(append(errs, err)...)
			}
			cc := c
			cc.ACMEDirectory = old.CA
			domain := ""
			for _, d := range old.Domains {
				if !strings.HasPrefix(d, "*.") {
					domain = d
					break
				}
			}
			cert, err := m.issue(ctx, cc, old.Profile, domain)
			if err == nil {
				next := cloneState(st)
				next.Certificates[id] = cert
				if len(st.Sites) == 0 {
					err = m.Store.SaveState(next)
				} else {
					err = m.apply(ctx, c, st, next)
				}
				if err == nil {
					st = next
				}
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("证书 %s: %w", domain, err))
				if m.pending() != nil {
					break
				}
			}
		}
		return errors.Join(errs...)
	})
}

func resolveProfile(c Config, name string) (string, Profile, error) {
	if name == "" {
		name = c.DefaultProfile
	}
	p, ok := c.Profiles[name]
	if !ok {
		return name, p, fmt.Errorf("请先配置 DNS 提供商")
	}
	return name, p, p.Validate()
}

func (m *Manager) AddSite(ctx context.Context, in SiteInput) error {
	if err := requireLinux(); err != nil {
		return err
	}
	domain, err := Domain(in.Domain)
	if err != nil {
		return err
	}
	upstream, err := ValidateUpstream(in.Upstream)
	if err != nil {
		return err
	}
	return m.mutate(ctx, "site.add", func(c Config, st State) error {
		profile, p, err := resolveProfile(c, in.Profile)
		if err != nil {
			return err
		}
		if !InZone(domain, p.Zone) {
			return fmt.Errorf("域名不属于区域 %s", p.Zone)
		}
		if err = m.inspectNginx(ctx, c, domain); err != nil {
			return err
		}
		if existing, ok := st.Sites[domain]; ok && existing.Profile != profile {
			return fmt.Errorf("更换 DNS 配置前请移除原站点（DNS 记录默认保留）")
		}
		if !in.SkipDNS {
			if _, err = ValidateIP(in.IP); err != nil {
				return err
			}
			if in.Proxied && p.Provider != "cloudflare" {
				return fmt.Errorf("仅 Cloudflare 支持代理开关")
			}
		}
		certKey := ""
		ids := make([]string, 0, len(st.Certificates))
		for id := range st.Certificates {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, id := range ids {
			cert := st.Certificates[id]
			if cert.Profile == profile && cert.CA == c.ACMEDirectory && covers(cert, domain) {
				certKey = id
				break
			}
		}
		if certKey == "" {
			// A zone certificate is shared by all first-level sites. Nested names get
			// a separate certificate rather than incorrectly reusing the zone wildcard.
			base := p.Zone
			if strings.Contains(strings.TrimSuffix(domain, "."+p.Zone), ".") && domain != p.Zone {
				base = domain
			}
			cert, err := m.issue(ctx, c, profile, base)
			if err != nil {
				return err
			}
			st.Certificates[cert.ID] = cert
			certKey = cert.ID
			// Keep successful issuance even if DNS or site deployment later fails.
			if err = m.Store.SaveState(st); err != nil {
				return err
			}
		}
		if !in.SkipDNS {
			ip, _ := ValidateIP(in.IP)
			typ := "A"
			if strings.Contains(ip, ":") {
				typ = "AAAA"
			}
			dp, err := m.Provider(p)
			if err != nil {
				return err
			}
			binding, err := SyncRecord(ctx, dp, &st, profile, Record{Name: domain, Type: typ, Content: ip, Proxied: in.Proxied, TTL: 600})
			if err != nil {
				return err
			}
			st.DNS[bindingKey(profile, domain, typ)] = binding
			if err = m.Store.SaveState(st); err != nil {
				return fmt.Errorf("DNS 已同步，但保存记录失败，请检查 DNS 控制台: %w", err)
			}
		}
		next := cloneState(st)
		next.Sites[domain] = Site{Domain: domain, Upstream: upstream, Profile: profile, Certificate: certKey, Enabled: true, WebSocket: in.WebSocket, UpdatedAt: time.Now().UTC()}
		if err = m.apply(ctx, c, st, next); err != nil {
			return fmt.Errorf("%w；已完成的证书签发及 DNS 同步保留，可重试", err)
		}
		return nil
	})
}

func (m *Manager) SetSiteEnabled(ctx context.Context, domain string, enabled bool) error {
	if err := requireLinux(); err != nil {
		return err
	}
	domain, err := Domain(domain)
	if err != nil {
		return err
	}
	return m.mutate(ctx, "site.toggle", func(c Config, st State) error {
		s, ok := st.Sites[domain]
		if !ok {
			return fmt.Errorf("站点不存在")
		}
		if s.Enabled == enabled {
			return nil
		}
		if enabled {
			if err = m.inspectNginx(ctx, c, domain); err != nil {
				return err
			}
			cert, ok := st.Certificates[s.Certificate]
			if !ok || !covers(cert, domain) {
				return fmt.Errorf("证书已到期或不可用，请先续期")
			}
		}
		next := cloneState(st)
		s.Enabled = enabled
		s.UpdatedAt = time.Now().UTC()
		next.Sites[domain] = s
		return m.apply(ctx, c, st, next)
	})
}

func (m *Manager) RemoveSite(ctx context.Context, domain string, deleteDNS bool) error {
	if err := requireLinux(); err != nil {
		return err
	}
	domain, err := Domain(domain)
	if err != nil {
		return err
	}
	return m.mutate(ctx, "site.remove", func(c Config, st State) error {
		s, ok := st.Sites[domain]
		if !ok {
			return fmt.Errorf("站点不存在")
		}
		next := cloneState(st)
		delete(next.Sites, domain)
		if err = m.apply(ctx, c, st, next); err != nil {
			return err
		}
		if !deleteDNS {
			return nil
		}
		_, p, err := resolveProfile(c, s.Profile)
		if err != nil {
			return err
		}
		dp, err := m.Provider(p)
		if err != nil {
			return err
		}
		for _, typ := range []string{"A", "AAAA"} {
			key := bindingKey(s.Profile, domain, typ)
			b, ok := next.DNS[key]
			if !ok || !b.Owned {
				continue
			}
			// Re-read before deletion, so externally replaced/edited records survive.
			records, err := dp.List(ctx, domain)
			if err != nil {
				return fmt.Errorf("站点已移除，DNS 清理失败: %w", err)
			}
			for _, r := range records {
				if r.ID == b.Record.ID {
					if r.Content != b.Record.Content || r.Type != b.Record.Type || r.Proxied != b.Record.Proxied {
						return fmt.Errorf("站点已移除，DNS 记录已被外部修改，保留记录")
					}
					if err = dp.Delete(ctx, r.ID); err != nil {
						return err
					}
				}
			}
			delete(next.DNS, key)
			if err = m.Store.SaveState(next); err != nil {
				return err
			}
		}
		return nil
	})
}

func (m *Manager) SyncDNS(ctx context.Context, profile, domain, ip string, proxied bool) error {
	domain, err := Domain(domain)
	if err != nil {
		return err
	}
	ip, err = ValidateIP(ip)
	if err != nil {
		return err
	}
	return m.mutate(ctx, "dns.sync", func(c Config, st State) error {
		profile, p, err := resolveProfile(c, profile)
		if err != nil {
			return err
		}
		if !InZone(domain, p.Zone) {
			return fmt.Errorf("域名不属于配置区域")
		}
		dp, err := m.Provider(p)
		if err != nil {
			return err
		}
		typ := "A"
		if strings.Contains(ip, ":") {
			typ = "AAAA"
		}
		binding, err := SyncRecord(ctx, dp, &st, profile, Record{Name: domain, Type: typ, Content: ip, TTL: 600, Proxied: proxied})
		if err != nil {
			return err
		}
		st.DNS[bindingKey(profile, domain, typ)] = binding
		return m.Store.SaveState(st)
	})
}

func PublicIP(ctx context.Context) (string, error) {
	client := &http.Client{Timeout: 8 * time.Second}
	for _, endpoint := range []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", endpoint, nil)
		res, err := client.Do(req)
		if err != nil {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 128))
		res.Body.Close()
		if err != nil || res.StatusCode != 200 {
			continue
		}
		if ip, err := ValidateIP(string(b)); err == nil {
			return ip, nil
		}
	}
	return "", fmt.Errorf("公网 IP 检测失败，请手动填写公网 IP/EIP")
}

func (m *Manager) InstallTimer(ctx context.Context) error {
	if err := requireLinux(); err != nil {
		return err
	}
	return m.mutate(ctx, "timer.install", func(c Config, st State) error {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		exe, err = filepath.EvalSymlinks(exe)
		if err != nil {
			return err
		}
		// systemd has its own escaping rules; reject ambiguous paths instead of guessing.
		for _, p := range []string{exe, m.Store.Dir} {
			if strings.ContainsAny(p, " \t\r\n\"'%$\\") {
				return fmt.Errorf("安装续期任务要求程序和数据路径不包含空格或特殊字符")
			}
		}
		service := "[Unit]\nDescription=ngm certificate renewal\nWants=network-online.target\nAfter=network-online.target\n\n[Service]\nType=oneshot\nUMask=0077\nExecStart=" + exe + " --data-dir " + m.Store.Dir + " cert renew\nTimeoutStartSec=1h\n"
		timer := "[Unit]\nDescription=Check ngm certificates twice daily\n\n[Timer]\nOnCalendar=*-*-* 00,12:00:00\nRandomizedDelaySec=3600\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
		for name, body := range map[string]string{"ngm-renew.service": service, "ngm-renew.timer": timer} {
			path := filepath.Join("/etc/systemd/system", name)
			if b, err := os.ReadFile(path); err == nil && !strings.Contains(string(b), "ngm certificate") && !strings.Contains(string(b), "ngm certificates") {
				return fmt.Errorf("拒绝覆盖已有服务 %s", path)
			}
			if err = AtomicWrite(path, []byte(body), 0644); err != nil {
				return err
			}
		}
		if _, err = m.Runner.Run(ctx, "systemctl", "daemon-reload"); err != nil {
			return err
		}
		_, err = m.Runner.Run(ctx, "systemctl", "enable", "--now", "ngm-renew.timer")
		return err
	})
}

type Snapshot struct {
	Config         Config        `json:"config"`
	State          State         `json:"state"`
	Environment    Environment   `json:"environment"`
	RecoveryNeeded bool          `json:"recovery_needed"`
	Renewal        RenewalStatus `json:"renewal"`
}

func (m *Manager) Snapshot(ctx context.Context) (Snapshot, error) {
	c, st, err := m.Store.Load()
	if err != nil {
		return Snapshot{}, err
	}
	for name, p := range c.Profiles {
		c.Profiles[name] = p.Redacted()
	}
	return Snapshot{Config: c, State: st, Environment: Detect(ctx, m.Runner), RecoveryNeeded: m.pending() != nil, Renewal: DetectRenewal(ctx, m.Runner)}, nil
}

package manager

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const ProductionCA = "https://acme-v02.api.letsencrypt.org/directory"
const StagingCA = "https://acme-staging-v02.api.letsencrypt.org/directory"

type Config struct {
	Email          string             `json:"email"`
	AcceptTOS      bool               `json:"accept_tos"`
	ACMEDirectory  string             `json:"acme_directory"`
	NginxConf      string             `json:"nginx_conf"`
	IncludeDir     string             `json:"include_dir"`
	DefaultProfile string             `json:"default_profile"`
	Profiles       map[string]Profile `json:"profiles"`
}

type Profile struct {
	Provider        string `json:"provider"`
	Zone            string `json:"zone"`
	ZoneID          string `json:"zone_id,omitempty"`
	Token           string `json:"token,omitempty"`
	AccessKeyID     string `json:"access_key_id,omitempty"`
	AccessKeySecret string `json:"access_key_secret,omitempty"`
	SecurityToken   string `json:"security_token,omitempty"`
	Configured      bool   `json:"configured,omitempty"`
}

type State struct {
	Sites        map[string]Site        `json:"sites"`
	Certificates map[string]Certificate `json:"certificates"`
	DNS          map[string]DNSBinding  `json:"dns"`
}

type Site struct {
	Domain      string    `json:"domain"`
	Upstream    string    `json:"upstream"`
	Profile     string    `json:"profile"`
	Certificate string    `json:"certificate"`
	Enabled     bool      `json:"enabled"`
	WebSocket   bool      `json:"websocket"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type Certificate struct {
	ID        string    `json:"id"`
	Profile   string    `json:"profile"`
	Domains   []string  `json:"domains"`
	Directory string    `json:"directory"`
	ExpiresAt time.Time `json:"expires_at"`
	NotBefore time.Time `json:"not_before"`
	CA        string    `json:"ca"`
}

type DNSBinding struct {
	Profile string `json:"profile"`
	Record  Record `json:"record"`
	Owned   bool   `json:"owned"`
}

type SiteInput struct {
	Domain    string `json:"domain"`
	Upstream  string `json:"upstream"`
	Profile   string `json:"profile"`
	IP        string `json:"ip"`
	Proxied   bool   `json:"proxied"`
	SkipDNS   bool   `json:"skip_dns"`
	WebSocket bool   `json:"websocket"`
}

var nameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
var labelRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func Domain(s string) (string, error) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return "", fmt.Errorf("无效域名，请使用完整域名（国际域名请使用 Punycode）")
	}
	for _, p := range strings.Split(s, ".") {
		if !labelRE.MatchString(p) {
			return "", fmt.Errorf("无效域名: %q", s)
		}
	}
	return s, nil
}

func InZone(domain, zone string) bool { return domain == zone || strings.HasSuffix(domain, "."+zone) }

func ValidateUpstream(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" {
		return "", fmt.Errorf("后端格式应为 http(s)://127.0.0.1:端口")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", fmt.Errorf("后端必须包含端口")
	}
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", fmt.Errorf("后端仅支持本机回环地址")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", fmt.Errorf("端口应为 1–65535")
	}
	// Canonicalize localhost to avoid DNS lookup and IPv4/IPv6 surprises.
	if host == "localhost" {
		host = "127.0.0.1"
	}
	return u.Scheme + "://" + net.JoinHostPort(host, strconv.Itoa(p)), nil
}

func ValidateIP(s string) (string, error) {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", fmt.Errorf("请指定可访问此 VPS 的公网 IPv4 或 IPv6（NAT 环境填写公网入口）")
	}
	return ip.String(), nil
}

func (p Profile) Validate() error {
	zone, err := Domain(p.Zone)
	if err != nil || zone != p.Zone {
		return fmt.Errorf("DNS 区域需为规范小写域名")
	}
	switch p.Provider {
	case "cloudflare":
		if strings.TrimSpace(p.Token) == "" {
			return fmt.Errorf("缺少 Cloudflare API Token")
		}
	case "alidns":
		if p.AccessKeyID == "" || p.AccessKeySecret == "" {
			return fmt.Errorf("缺少阿里云 AccessKey ID 或 Secret")
		}
	default:
		return fmt.Errorf("DNS 提供商应为 cloudflare 或 alidns")
	}
	return nil
}

func (p Profile) Redacted() Profile {
	p.Configured = p.Token != "" || p.AccessKeySecret != ""
	p.Token = ""
	p.AccessKeyID = ""
	p.AccessKeySecret = ""
	p.SecurityToken = ""
	return p
}

func RandomKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

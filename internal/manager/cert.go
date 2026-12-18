package manager

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

type account struct {
	Email        string                 `json:"email"`
	Registration *registration.Resource `json:"registration"`
	Key          crypto.PrivateKey      `json:"-"`
}

func (a *account) GetEmail() string                        { return a.Email }
func (a *account) GetRegistration() *registration.Resource { return a.Registration }
func (a *account) GetPrivateKey() crypto.PrivateKey        { return a.Key }

type contextTransport struct {
	base http.RoundTripper
	ctx  context.Context
}

func (t contextTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(r.Clone(t.ctx))
}

type dnsChallenge struct {
	ctx      context.Context
	provider DNSProvider
	zone     string
	mu       sync.Mutex
	created  map[string]Record
}

func (p *dnsChallenge) Timeout() (time.Duration, time.Duration) {
	return 5 * time.Minute, 3 * time.Second
}
func (p *dnsChallenge) Present(domain, token, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	name := strings.TrimSuffix(info.EffectiveFQDN, ".")
	if !InZone(name, p.zone) {
		return fmt.Errorf("ACME 验证被委派到 %s，超出当前 DNS 区域；请使用直接管理的验证记录", name)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.created[token]; ok {
		return nil
	}
	// Preserve other TXT records and never follow or overwrite an existing CNAME.
	records, err := p.provider.List(p.ctx, name)
	if err != nil {
		return err
	}
	for _, r := range records {
		if r.Type == "CNAME" {
			return fmt.Errorf("ACME 验证记录存在 CNAME，请先处理 DNS 委派")
		}
	}
	r, err := p.provider.Create(p.ctx, Record{Name: name, Type: "TXT", Content: info.Value, TTL: 600})
	if err == nil {
		p.created[token] = r
	}
	return err
}
func (p *dnsChallenge) CleanUp(domain, token, keyAuth string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	r, ok := p.created[token]
	if !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	records, err := p.provider.List(ctx, r.Name)
	if err != nil {
		return err
	}
	for _, current := range records {
		if current.ID == r.ID && (current.Type != "TXT" || current.Content != r.Content) {
			return fmt.Errorf("验证记录已被外部修改，保留记录 %s", r.ID)
		}
	}
	if err := p.provider.Delete(ctx, r.ID); err != nil {
		return err
	}
	delete(p.created, token)
	return nil
}

func certID(profile, domain, ca string) string {
	h := sha256.Sum256([]byte(profile + "\x00" + domain + "\x00" + ca))
	return hex.EncodeToString(h[:12])
}

func (m *Manager) acmeClient(ctx context.Context, c Config, p Profile) (*lego.Client, error) {
	if !c.AcceptTOS || c.Email == "" {
		return nil, fmt.Errorf("请先配置 ACME 邮箱并明确同意 CA 服务条款（--accept-tos）")
	}
	if c.ACMEDirectory != ProductionCA && c.ACMEDirectory != StagingCA {
		return nil, fmt.Errorf("仅支持 Let's Encrypt 正式或测试环境")
	}
	h := sha256.Sum256([]byte(c.ACMEDirectory + "\x00" + c.Email))
	dir := filepath.Join(m.Store.Dir, "accounts", hex.EncodeToString(h[:12]))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	a := &account{Email: c.Email}
	keyPath := filepath.Join(dir, "key.pem")
	b, err := os.ReadFile(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		a.Key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(a.Key)
		if err != nil {
			return nil, err
		}
		if err = AtomicWrite(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	} else {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("ACME 账户私钥格式无效")
		}
		a.Key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, err
		}
	}
	if err = readJSON(filepath.Join(dir, "account.json"), a); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	lc := lego.NewConfig(a)
	lc.CADirURL = c.ACMEDirectory
	lc.Certificate.KeyType = certcrypto.EC256
	lc.Certificate.Timeout = 2 * time.Minute
	base := lc.HTTPClient.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	lc.HTTPClient.Transport = contextTransport{base: base, ctx: ctx}
	client, err := lego.NewClient(lc)
	if err != nil {
		return nil, err
	}
	dp, err := m.Provider(p)
	if err != nil {
		return nil, err
	}
	challenge := &dnsChallenge{ctx: ctx, provider: dp, zone: p.Zone, created: map[string]Record{}}
	if err = client.Challenge.SetDNS01Provider(challenge); err != nil {
		return nil, err
	}
	if a.Registration == nil {
		a.Registration, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, err
		}
		if err = writeJSON(filepath.Join(dir, "account.json"), a); err != nil {
			return nil, err
		}
	}
	return client, nil
}

// Issue writes certificates into immutable generation directories. Config deployment
// selects the generation, so a failed reload never replaces the active key pair.
func (m *Manager) issue(ctx context.Context, c Config, profile, domain string) (Certificate, error) {
	p, ok := c.Profiles[profile]
	if !ok {
		return Certificate{}, fmt.Errorf("DNS 配置 %s 不存在", profile)
	}
	if !InZone(domain, p.Zone) {
		return Certificate{}, fmt.Errorf("证书域名不属于区域 %s", p.Zone)
	}
	client, err := m.acmeClient(ctx, c, p)
	if err != nil {
		return Certificate{}, err
	}
	domains := []string{domain, "*." + domain}
	res, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: domains, Bundle: true})
	if err != nil {
		return Certificate{}, fmt.Errorf("申请证书失败: %w", err)
	}
	pair, err := tls.X509KeyPair(res.Certificate, res.PrivateKey)
	if err != nil {
		return Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return Certificate{}, err
	}
	for _, d := range domains {
		if err = leaf.VerifyHostname(d); err != nil {
			return Certificate{}, fmt.Errorf("签发证书不包含 %s", d)
		}
	}
	id := certID(profile, domain, c.ACMEDirectory)
	dir := filepath.Join(m.Store.Dir, "certificates", id, RandomKey()[:16])
	if err = os.MkdirAll(dir, 0700); err != nil {
		return Certificate{}, err
	}
	for name, data := range map[string][]byte{"fullchain.pem": res.Certificate, "key.pem": res.PrivateKey, "issuer.pem": res.IssuerCertificate} {
		if err = AtomicWrite(filepath.Join(dir, name), data, 0600); err != nil {
			return Certificate{}, err
		}
	}
	if err = writeJSON(filepath.Join(dir, "resource.json"), res); err != nil {
		return Certificate{}, err
	}
	if _, err = os.Stat("/sys/fs/selinux/enforce"); err == nil {
		if _, err = m.Runner.Run(ctx, "restorecon", "-RF", dir); err != nil {
			return Certificate{}, err
		}
	}
	return Certificate{ID: id, Profile: profile, Domains: leaf.DNSNames, Directory: dir, ExpiresAt: leaf.NotAfter, NotBefore: leaf.NotBefore, CA: c.ACMEDirectory}, nil
}

func covers(cert Certificate, domain string) bool {
	if !cert.ExpiresAt.After(time.Now().Add(time.Hour)) {
		return false
	}
	for _, d := range cert.Domains {
		if d == domain {
			return true
		}
		if strings.HasPrefix(d, "*.") {
			base := strings.TrimPrefix(d, "*.")
			if strings.HasSuffix(domain, "."+base) && !strings.Contains(strings.TrimSuffix(domain, "."+base), ".") {
				return true
			}
		}
	}
	return false
}

func renewDue(c Certificate, now time.Time) bool {
	// Relative lifetime supports shorter-lived certificates without hard-coding 90 days.
	lifetime := c.ExpiresAt.Sub(c.NotBefore)
	if lifetime <= 0 {
		return true
	}
	return !now.Before(c.NotBefore.Add(lifetime * 2 / 3))
}

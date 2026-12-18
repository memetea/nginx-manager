package manager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

type prefixRunner struct{ prefix string }

func (r prefixRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	if name == "nginx" {
		args = append([]string{"-p", r.prefix + "/"}, args...)
	}
	return (ExecRunner{}).Run(ctx, name, args...)
}

// Run only in a disposable Linux environment with nginx installed and free 80/443.
// This does not use DNS credentials or call a real certificate authority.
func TestRealNginx(t *testing.T) {
	if os.Getenv("NGM_INTEGRATION") != "1" {
		t.Skip("set NGM_INTEGRATION=1 for real nginx integration")
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("Linux root required")
	}
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Fatal(err)
	}
	for _, port := range []string{"80", "443"} {
		ln, err := net.Listen("tcp", "127.0.0.1:"+port)
		if err != nil {
			t.Skip("integration requires free port " + port)
		}
		ln.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	m, c, st, _ := nginxFixture(t)
	prefix := t.TempDir()
	// Keep the main configuration outside the *.conf include directory. Putting
	// it there makes nginx load its own main directives inside the http block.
	c.NginxConf = filepath.Join(prefix, "nginx.conf")
	if err := m.Store.SaveConfig(c); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(prefix, "logs"), 0755); err != nil {
		t.Fatal(err)
	}
	m.Runner = prefixRunner{prefix: prefix}
	main := fmt.Sprintf("worker_processes 1;\npid %s;\nerror_log %s;\nevents { worker_connections 128; }\nhttp {\n access_log off;\n include %s;\n}\n", strconv.Quote(filepath.Join(prefix, "nginx.pid")), strconv.Quote(filepath.Join(prefix, "error.log")), strconv.Quote(filepath.Join(c.IncludeDir, "*.conf")))
	if err := os.WriteFile(c.NginxConf, []byte(main), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Runner.Run(ctx, "nginx", "-c", c.NginxConf); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		m.Runner.Run(cleanupCtx, "nginx", "-s", "quit", "-c", c.NginxConf)
	})
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s", r.Host, r.Header.Get("X-Forwarded-Proto"), r.URL.Path)
	}))
	defer backend.Close()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.test"}, DNSNames: []string{"example.test", "*.example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certDir := filepath.Join(m.Store.Dir, "integration-cert")
	os.MkdirAll(certDir, 0700)
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	os.WriteFile(filepath.Join(certDir, "fullchain.pem"), certPEM, 0600)
	os.WriteFile(filepath.Join(certDir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600)
	st.Certificates["cert"] = Certificate{ID: "cert", Directory: certDir, Domains: template.DNSNames, NotBefore: template.NotBefore, ExpiresAt: template.NotAfter}
	if err = m.Store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	next := cloneState(st)
	next.Sites["a.example.test"] = Site{Domain: "a.example.test", Upstream: backend.URL, Enabled: true, Certificate: "cert", WebSocket: true}
	if err = m.apply(ctx, c, st, next); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+port)
	}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: time.Second}
	var body string
	for attempt := 0; attempt < 30; attempt++ {
		res, e := client.Get("https://a.example.test/health")
		if e == nil {
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			body = string(b)
			if body == "a.example.test https /health" {
				break
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	if body != "a.example.test https /health" {
		t.Fatal("HTTPS reverse proxy failed:", body)
	}
	redirectClient := &http.Client{Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := redirectClient.Get("http://a.example.test/test?q=1")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 301 || res.Header.Get("Location") != "https://a.example.test/test?q=1" {
		t.Fatal(res.StatusCode, res.Header)
	}
	// Force a real syntax error and verify the previously working site survives.
	broken := cloneState(next)
	site := broken.Sites["a.example.test"]
	site.Upstream = "http://127.0.0.1:9090; unknown_ngm_directive on"
	broken.Sites[site.Domain] = site
	if err = m.apply(ctx, c, next, broken); err == nil || !strings.Contains(err.Error(), "已恢复原配置") {
		t.Fatal("rollback not verified", err)
	}
	res, err = client.Get("https://a.example.test/health")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if string(b) != "a.example.test https /health" {
		t.Fatal(string(b))
	}
}

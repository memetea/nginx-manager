package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"nginx-manager/internal/manager"
)

//go:embed static/*
var static embed.FS

type Options struct {
	Listen       string
	Idle, MaxAge time.Duration
	SSHHost      string
	SSHUser      string
	SSHPort      int
}
type Job struct {
	ID       string     `json:"id"`
	Action   string     `json:"action"`
	Status   string     `json:"status"`
	Error    string     `json:"error,omitempty"`
	Result   string     `json:"result,omitempty"`
	Started  time.Time  `json:"started"`
	Finished *time.Time `json:"finished,omitempty"`
}
type console struct {
	m            *manager.Manager
	opts         Options
	keyHash      [32]byte
	port         string
	mu           sync.Mutex
	session      string
	csrf         string
	lastActivity time.Time
	started      time.Time
	attempts     int
	window       time.Time
	closing      bool
	active       bool
	jobs         []*Job
	done         chan struct{}
	stop         chan struct{}
	stopOnce     sync.Once
}

func Serve(ctx context.Context, m *manager.Manager, opts Options, out io.Writer) error {
	return serve(ctx, m, opts, out, manager.PublicIP)
}

func serve(ctx context.Context, m *manager.Manager, opts Options, out io.Writer, lookup func(context.Context) (string, error)) error {
	if err := validateSSHOptions(opts); err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(opts.Listen)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("管理界面仅允许监听回环 IP，请通过 SSH 转发访问")
	}
	if opts.Idle < time.Minute || opts.MaxAge < time.Minute {
		return fmt.Errorf("空闲时间和最长运行时间至少为 1 分钟")
	}
	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	key := manager.RandomKey()
	command, note := sshHint(ctx, ln.Addr().String(), opts, os.Getenv("SSH_CONNECTION"), lookup)
	now := time.Now()
	c := &console{m: m, opts: opts, port: port, keyHash: sha256.Sum256([]byte(key)), started: now, lastActivity: now, done: make(chan struct{}), stop: make(chan struct{})}
	fmt.Fprintf(out, "管理地址：http://%s\n临时密钥：%s\n空闲关闭：%s；最长开启：%s\n\n在你的电脑上执行 SSH 转发命令：\n  %s\n然后在电脑浏览器打开：http://127.0.0.1:%s\n%s\n按 Ctrl+C 关闭控制台。\n", ln.Addr(), key, opts.Idle, opts.MaxAge, command, port, note)
	srv := &http.Server{Handler: c, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(ln) }()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var result error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case <-c.stop:
			break loop
		case err := <-serveErr:
			if err != http.ErrServerClosed {
				result = err
			}
			break loop
		case <-ticker.C:
			c.mu.Lock()
			expired := time.Since(c.lastActivity) >= opts.Idle || time.Since(c.started) >= opts.MaxAge
			busy := c.active
			c.mu.Unlock()
			if expired && !busy {
				fmt.Fprintln(out, "管理控制台已到期，正在关闭。")
				break loop
			}
		}
	}
	c.mu.Lock()
	c.closing = true
	c.session = ""
	busy := c.active
	done := c.done
	c.mu.Unlock()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv.Shutdown(shutdownCtx)
	if busy {
		fmt.Fprintln(out, "等待当前管理操作完成后退出……")
		<-done
	}
	return result
}

func response(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, msg string) {
	response(w, status, map[string]string{"error": msg})
}
func equal(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// Called with mu held. Polling does not extend the management window.
func (c *console) expired() bool {
	return time.Since(c.started) >= c.opts.MaxAge || time.Since(c.lastActivity) >= c.opts.Idle
}

func (c *console) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil || port != c.port || (host != "localhost" && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback())) {
		fail(w, 403, "不允许的 Host")
		return
	}
	// API is same-origin only. No CORS or forwarded headers are trusted.
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		fail(w, 403, "不允许的请求来源")
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
		fail(w, 403, "不允许跨站请求")
		return
	}
	if r.Method != "GET" && r.Method != "POST" {
		w.Header().Set("Allow", "GET, POST")
		fail(w, 405, "不支持的请求方法")
		return
	}
	if r.URL.Path == "/api/login" && r.Method == "POST" {
		c.login(w, r)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		if r.Method != "GET" {
			fail(w, 405, "不支持的请求方法")
			return
		}
		name := map[string]string{"/": "index.html", "/app.js": "app.js", "/style.css": "style.css"}[r.URL.Path]
		if name == "" {
			http.NotFound(w, r)
			return
		}
		b, err := static.ReadFile("static/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		mime := map[string]string{"index.html": "text/html; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8"}
		w.Header().Set("Content-Type", mime[name])
		w.Write(b)
		return
	}
	c.mu.Lock()
	cookie, err := r.Cookie("ngm_session")
	authed := err == nil && c.session != "" && equal(cookie.Value, c.session) && !c.closing && (!c.expired() || c.active)
	csrf := c.csrf
	c.mu.Unlock()
	if !authed {
		fail(w, 401, "请使用本次启动的临时密钥登录")
		return
	}
	if r.Method == "POST" && !equal(r.Header.Get("X-CSRF-Token"), csrf) {
		fail(w, 403, "会话校验失败，请重新登录")
		return
	}
	switch {
	case r.URL.Path == "/api/session" && r.Method == "GET":
		response(w, 200, map[string]any{"csrf": csrf, "idle_seconds": c.opts.Idle.Seconds(), "max_age_seconds": c.opts.MaxAge.Seconds()})
	case r.URL.Path == "/api/logout" && r.Method == "POST":
		c.mu.Lock()
		c.session = ""
		c.csrf = ""
		c.mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "ngm_session", Value: "", Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		response(w, 200, map[string]bool{"ok": true})
	case r.URL.Path == "/api/shutdown" && r.Method == "POST":
		c.mu.Lock()
		c.closing = true
		c.session = ""
		c.stopOnce.Do(func() { close(c.stop) })
		c.mu.Unlock()
		response(w, 200, map[string]bool{"ok": true})
	case r.URL.Path == "/api/touch" && r.Method == "POST":
		c.mu.Lock()
		c.lastActivity = time.Now()
		c.mu.Unlock()
		response(w, 200, map[string]bool{"ok": true})
	case r.URL.Path == "/api/state" && r.Method == "GET":
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		snap, err := c.m.Snapshot(ctx)
		if err != nil {
			fail(w, 500, err.Error())
			return
		}
		response(w, 200, snap)
	case r.URL.Path == "/api/jobs" && r.Method == "GET":
		c.mu.Lock()
		defer c.mu.Unlock()
		response(w, 200, c.jobs)
	case r.URL.Path == "/api/action" && r.Method == "POST":
		c.action(w, r)
	default:
		http.NotFound(w, r)
	}
}

func decode(w http.ResponseWriter, r *http.Request, out any) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		fail(w, 415, "请发送 JSON 请求")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		fail(w, 400, "请求 JSON 格式无效或包含未知字段")
		return false
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		fail(w, 400, "请求只能包含一个 JSON 对象")
		return false
	}
	return true
}

func (c *console) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Key string `json:"key"`
	}
	if !decode(w, r, &in) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.expired() {
		fail(w, 503, "管理控制台正在关闭")
		return
	}
	if time.Since(c.window) >= time.Minute {
		c.window = time.Now()
		c.attempts = 0
	}
	if c.attempts >= 5 {
		w.Header().Set("Retry-After", strconv.Itoa(60))
		fail(w, 429, "登录尝试过多，请一分钟后重试")
		return
	}
	h := sha256.Sum256([]byte(in.Key))
	if subtle.ConstantTimeCompare(h[:], c.keyHash[:]) != 1 {
		c.attempts++
		fail(w, 401, "临时密钥无效")
		return
	}
	c.session = manager.RandomKey()
	c.csrf = manager.RandomKey()
	c.lastActivity = time.Now()
	c.attempts = 0
	http.SetCookie(w, &http.Cookie{Name: "ngm_session", Value: c.session, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
	response(w, 200, map[string]string{"csrf": c.csrf})
}

type actionInput struct {
	Action        string            `json:"action"`
	Name          string            `json:"name"`
	Profile       manager.Profile   `json:"profile"`
	Default       bool              `json:"default"`
	Settings      manager.Settings  `json:"settings"`
	Site          manager.SiteInput `json:"site"`
	Domain        string            `json:"domain"`
	ProfileName   string            `json:"profile_name"`
	IP            string            `json:"ip"`
	Proxied       bool              `json:"proxied"`
	Enabled       bool              `json:"enabled"`
	DeleteDNS     bool              `json:"delete_dns"`
	Force         bool              `json:"force"`
	Install       bool              `json:"install"`
	CertificateID string            `json:"certificate_id"`
}

func (c *console) action(w http.ResponseWriter, r *http.Request) {
	var in actionInput
	if !decode(w, r, &in) {
		return
	}
	var work func(context.Context) error
	var result string
	switch in.Action {
	case "settings":
		work = func(ctx context.Context) error { return c.m.SetSettings(ctx, in.Settings) }
	case "profile":
		work = func(ctx context.Context) error { return c.m.SetProfile(ctx, in.Name, in.Profile, in.Default) }
	case "init":
		work = func(ctx context.Context) error { return c.m.Initialize(ctx, in.Install, "", "") }
	case "site.add":
		work = func(ctx context.Context) error { return c.m.AddSite(ctx, in.Site) }
	case "site.toggle":
		work = func(ctx context.Context) error { return c.m.SetSiteEnabled(ctx, in.Domain, in.Enabled) }
	case "site.remove":
		work = func(ctx context.Context) error { return c.m.RemoveSite(ctx, in.Domain, in.DeleteDNS) }
	case "cert.issue":
		work = func(ctx context.Context) error { return c.m.IssueCertificate(ctx, in.ProfileName, in.Domain, in.Force) }
	case "cert.renew":
		work = c.m.Renew
	case "cert.delete":
		work = func(ctx context.Context) error { return c.m.DeleteCertificate(ctx, in.CertificateID) }
	case "dns.sync":
		work = func(ctx context.Context) error { return c.m.SyncDNS(ctx, in.ProfileName, in.Domain, in.IP, in.Proxied) }
	case "timer.install":
		work = c.m.InstallTimer
	case "selinux.setup":
		work = func(ctx context.Context) error {
			return c.m.Store.Locked(ctx, func() error { return manager.SetupSELinux(ctx, c.m.Runner, c.m.Store.Dir) })
		}
	case "recover":
		work = c.m.Recover
	case "ip.detect":
		work = func(ctx context.Context) error {
			ip, err := manager.PublicIP(ctx)
			if err == nil {
				result = ip
			}
			return err
		}
	default:
		fail(w, 400, "未知操作")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closing || c.expired() {
		fail(w, 503, "管理控制台正在关闭")
		return
	}
	if c.active {
		fail(w, 409, "已有操作正在执行，请等待完成")
		return
	}
	j := &Job{ID: manager.RandomKey()[:16], Action: in.Action, Status: "running", Started: time.Now().UTC()}
	if len(c.jobs) >= 32 {
		c.jobs = c.jobs[len(c.jobs)-31:]
	}
	c.jobs = append(c.jobs, j)
	c.active = true
	c.lastActivity = time.Now()
	c.done = make(chan struct{})
	done := c.done
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		err := work(ctx)
		c.mu.Lock()
		defer c.mu.Unlock()
		now := time.Now().UTC()
		j.Finished = &now
		j.Status = "success"
		j.Result = result
		if err != nil {
			j.Status = "failed"
			j.Error = err.Error()
		}
		c.active = false
		close(done)
	}()
	response(w, http.StatusAccepted, j)
}

package web

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"nginx-manager/internal/manager"
)

type testRunner struct{}

func (testRunner) Run(context.Context, string, ...string) (string, error) {
	return "", fmt.Errorf("not installed")
}

func fixture(t *testing.T) (*console, string) {
	t.Helper()
	m, err := manager.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m.Runner = testRunner{}
	if err = m.SetProfile(context.Background(), "default", manager.Profile{Provider: "cloudflare", Zone: "example.com", Token: "super-secret-token"}, true); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	return &console{m: m, opts: Options{Idle: 30 * time.Minute, MaxAge: 2 * time.Hour}, port: "18765", keyHash: sha256.Sum256([]byte("login-secret")), started: now, lastActivity: now, done: make(chan struct{}), stop: make(chan struct{})}, "login-secret"
}

func request(c *console, method, path, body, session, csrf, origin string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://127.0.0.1:18765"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if session != "" {
		r.AddCookie(&http.Cookie{Name: "ngm_session", Value: session})
	}
	if csrf != "" {
		r.Header.Set("X-CSRF-Token", csrf)
	}
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	return w
}

func login(t *testing.T, c *console, key string) (string, string) {
	t.Helper()
	w := request(c, "POST", "/api/login", `{"key":"`+key+`"}`, "", "", "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	var data map[string]string
	json.Unmarshal(w.Body.Bytes(), &data)
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("weak cookie")
	}
	return cookie.Value, data["csrf"]
}

func TestAuthenticationAndCSRF(t *testing.T) {
	c, key := fixture(t)
	if w := request(c, "GET", "/api/state", "", "", "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request(c, "POST", "/api/login", `{"key":"wrong"}`, "", "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	session, csrf := login(t, c, key)
	if w := request(c, "POST", "/api/action", `{"action":"settings"}`, session, "", ""); w.Code != 403 {
		t.Fatal("CSRF missing", w.Code)
	}
	if w := request(c, "POST", "/api/action", `{"action":"settings"}`, session, csrf, "https://evil.example"); w.Code != 403 {
		t.Fatal("cross origin", w.Code)
	}
	w := request(c, "GET", "/api/state", "", session, "", "")
	if w.Code != 200 || strings.Contains(w.Body.String(), "super-secret-token") || strings.Contains(w.Body.String(), "login-secret") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing security headers")
	}
	if w := request(c, "POST", "/api/logout", `{}`, session, csrf, ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := request(c, "GET", "/api/state", "", session, "", ""); w.Code != 401 {
		t.Fatal("logout did not invalidate session")
	}
}

func TestLoginRateLimitAndKeyRotation(t *testing.T) {
	c, key := fixture(t)
	for i := 0; i < 5; i++ {
		if w := request(c, "POST", "/api/login", `{"key":"wrong"}`, "", "", ""); w.Code != 401 {
			t.Fatal(i, w.Code)
		}
	}
	if w := request(c, "POST", "/api/login", `{"key":"`+key+`"}`, "", "", ""); w.Code != 429 {
		t.Fatal("no rate limiting", w.Code)
	}
	c.window = time.Now().Add(-time.Minute)
	session, _ := login(t, c, key)
	second, newKey := fixture(t)
	second.keyHash = sha256.Sum256([]byte(newKey + "new"))
	if w := request(second, "GET", "/api/state", "", session, "", ""); w.Code != 401 {
		t.Fatal("session reused across restarts")
	}
	if w := request(second, "POST", "/api/login", `{"key":"`+key+`"}`, "", "", ""); w.Code != 401 {
		t.Fatal("old key reused")
	}
}

func TestHostAndExpiry(t *testing.T) {
	c, key := fixture(t)
	session, csrf := login(t, c, key)
	r := httptest.NewRequest("GET", "http://evil.example:18765/api/state", nil)
	r.AddCookie(&http.Cookie{Name: "ngm_session", Value: session})
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("DNS rebinding", w.Code)
	}
	c.lastActivity = time.Now().Add(-31 * time.Minute)
	if w := request(c, "GET", "/api/session", "", session, "", ""); w.Code != 401 {
		t.Fatal("idle session accepted", w.Code)
	}
	c.active = true
	c.started = time.Now().Add(-3 * time.Hour)
	if w := request(c, "POST", "/api/action", `{"action":"recover"}`, session, csrf, ""); w.Code != 503 {
		t.Fatal("new task after max age", w.Code)
	}
}

func TestAsyncJobAndStrictInput(t *testing.T) {
	c, key := fixture(t)
	session, csrf := login(t, c, key)
	if w := request(c, "POST", "/api/action", `{"action":"settings","unknown":true}`, session, csrf, ""); w.Code != 400 {
		t.Fatal("unknown field accepted", w.Code)
	}
	w := request(c, "POST", "/api/action", `{"action":"settings","settings":{"email":"admin@example.com","accept_tos":true,"staging":true}}`, session, csrf, "")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("job never finished")
	}
	w = request(c, "GET", "/api/jobs", "", session, "", "")
	var jobs []Job
	json.Unmarshal(w.Body.Bytes(), &jobs)
	if len(jobs) != 1 || jobs[0].Status != "success" {
		t.Fatal(w.Body.String())
	}
	config, _, err := c.m.Store.Load()
	if err != nil || config.ACMEDirectory != manager.StagingCA || config.Email != "admin@example.com" {
		t.Fatal(config, err)
	}
}

func TestStaticAssetsAndListenRestriction(t *testing.T) {
	c, _ := fixture(t)
	for _, path := range []string{"/", "/app.js", "/style.css"} {
		if w := request(c, "GET", path, "", "", "", ""); w.Code != 200 || w.Body.Len() == 0 {
			t.Fatal(path, w.Code)
		}
	}
	if err := Serve(context.Background(), c.m, Options{Listen: "0.0.0.0:18765", Idle: time.Minute, MaxAge: time.Hour}, nil); err == nil {
		t.Fatal("public listen allowed")
	}
}

func TestShutdownRequiresAuthAndStopsAdmission(t *testing.T) {
	c, key := fixture(t)
	if w := request(c, "POST", "/api/shutdown", `{}`, "", "", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	session, csrf := login(t, c, key)
	if w := request(c, "POST", "/api/shutdown", `{}`, session, csrf, ""); w.Code != 200 {
		t.Fatal(w.Code)
	}
	select {
	case <-c.stop:
	default:
		t.Fatal("shutdown signal missing")
	}
	if w := request(c, "GET", "/api/state", "", session, "", ""); w.Code != 401 {
		t.Fatal("session survived shutdown")
	}
}

func TestDeleteCertificateAPI(t *testing.T) {
	c, key := fixture(t)
	id := "0123456789abcdef01234567"
	_, st, err := c.m.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.Certificates[id] = manager.Certificate{ID: id, Directory: filepath.Join(c.m.Store.Dir, "certificates", id, "0123456789abcdef")}
	if err = c.m.Store.SaveState(st); err != nil {
		t.Fatal(err)
	}
	body := `{"action":"cert.delete","certificate_id":"` + id + `"}`
	if w := request(c, "POST", "/api/action", body, "", "", ""); w.Code != 401 {
		t.Fatal("unauthenticated deletion accepted", w.Code)
	}
	session, csrf := login(t, c, key)
	if w := request(c, "POST", "/api/action", body, session, "", ""); w.Code != 403 {
		t.Fatal("deletion without CSRF accepted", w.Code)
	}
	w := request(c, "POST", "/api/action", body, session, csrf, "")
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	c.mu.Lock()
	done := c.done
	c.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("deletion timeout")
	}
	_, st, err = c.m.Store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Certificates[id]; ok {
		t.Fatal("certificate remained in renewal state")
	}
	w = request(c, "GET", "/api/jobs", "", session, "", "")
	var jobs []Job
	json.Unmarshal(w.Body.Bytes(), &jobs)
	if len(jobs) != 1 || jobs[0].Status != "success" {
		t.Fatal(w.Body.String())
	}
}

type startWriter chan string

func (w startWriter) Write(b []byte) (int, error) { w <- string(b); return len(b), nil }

func TestLiveServerLifecycle(t *testing.T) {
	c, _ := fixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	output := make(startWriter, 4)
	done := make(chan error, 1)
	go func() {
		done <- serve(ctx, c.m, Options{Listen: "127.0.0.1:0", Idle: time.Minute, MaxAge: time.Hour}, output, func(context.Context) (string, error) { return "203.0.113.10", nil })
	}()
	var started string
	select {
	case started = <-output:
	case err := <-done:
		t.Fatal(err)
	case <-time.After(5 * time.Second):
		t.Fatal("startup timeout")
	}
	address := regexp.MustCompile(`http://(127\.0\.0\.1:\d+)`).FindString(started)
	key := regexp.MustCompile(`[0-9a-f]{64}`).FindString(started)
	if address == "" || key == "" {
		t.Fatal("missing startup address/key")
	}
	if !strings.Contains(started, "ssh -N -L ") {
		t.Fatal("missing SSH startup command")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	res, err := client.Get(address + "/api/state")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatal(res.StatusCode)
	}
	res, err = client.Post(address+"/api/login", "application/json", strings.NewReader(`{"key":"`+key+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	var loginResult map[string]string
	json.NewDecoder(res.Body).Decode(&loginResult)
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	res, err = client.Get(address + "/")
	if err != nil {
		t.Fatal(err)
	}
	html, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(html), "关闭控制台") {
		t.Fatal("embedded UI missing")
	}
	req, _ := http.NewRequest("POST", address+"/api/shutdown", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", loginResult["csrf"])
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatal(res.StatusCode)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
	if res, err = client.Get(address + "/"); err == nil {
		res.Body.Close()
		t.Fatal("server still listening")
	}
}

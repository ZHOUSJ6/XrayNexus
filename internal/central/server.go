package central

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/argon2"
)

const sessionTTL = 12 * time.Hour

// A session created by a recovery-code login may disable TOTP with the admin
// password alone for this long, once. This keeps the panel reachable when the
// authenticator is lost.
const recoveryDisableWindow = 5 * time.Minute

type attempts struct {
	until time.Time
	count int
}
type Server struct {
	certificates   *TLSManager
	rules          *Rules
	vault          cipher.AEAD
	db             *pgxpool.Pool
	version        string
	secure         bool
	salt, password []byte
	loginSlots     chan struct{}
	authState      sync.Mutex // Login and security changes acquire this before mu.
	mu             sync.Mutex
	sessions       map[string]time.Time
	recoveryAt     map[string]time.Time
	limits         map[string]attempts
}

func randomKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func derive(secret string, salt []byte) []byte {
	return argon2.IDKey([]byte(secret), salt, 2, 19456, 1, 32)
}

func Handler(db *pgxpool.Pool, files fs.FS, version, adminPassword string, secure bool, vault cipher.AEAD, panel PanelAccess, rules *Rules, certificates *TLSManager) http.Handler {
	salt := []byte(randomKey())
	s := &Server{db: db, certificates: certificates, rules: rules, vault: vault, version: version, secure: secure, salt: salt, password: derive(adminPassword, salt), loginSlots: make(chan struct{}, 2), sessions: make(map[string]time.Time), recoveryAt: make(map[string]time.Time), limits: make(map[string]attempts)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("POST /api/v1/login", s.login)
	mux.HandleFunc("POST /api/v1/logout", s.auth(s.logout))
	mux.HandleFunc("GET /api/v1/nodes/{id}/inbound-meta", s.auth(s.inboundMeta))
	mux.HandleFunc("POST /api/v1/nodes/{id}/inbound-meta", s.auth(s.inboundMeta))
	mux.HandleFunc("GET /api/v1/nodes/{id}/configs", s.auth(s.configs))
	mux.HandleFunc("POST /api/v1/nodes/{id}/configs", s.auth(s.configs))
	mux.HandleFunc("GET /api/v1/alerts", s.auth(s.alerts))
	mux.HandleFunc("POST /api/v1/alerts", s.auth(s.alerts))
	mux.HandleFunc("GET /api/v1/certificate", s.auth(s.certificate))
	mux.HandleFunc("POST /api/v1/certificate", s.auth(s.certificate))
	mux.HandleFunc("GET /api/v1/security", s.auth(s.security))
	mux.HandleFunc("GET /api/v1/retention", s.auth(s.retention))
	mux.HandleFunc("POST /api/v1/retention", s.auth(s.retention))
	mux.HandleFunc("GET /api/v1/classification", s.auth(s.classification))
	mux.HandleFunc("POST /api/v1/classification", s.auth(s.classification))
	mux.HandleFunc("GET /api/v1/geoip", s.auth(s.geoip))
	mux.HandleFunc("POST /api/v1/geoip", s.auth(s.geoip))
	mux.HandleFunc("POST /api/v1/security", s.auth(s.security))
	mux.HandleFunc("GET /api/v1/analysis", s.auth(s.analysis))
	mux.HandleFunc("GET /api/v1/live", s.auth(s.live))
	mux.HandleFunc("GET /api/v1/overview", s.auth(s.overview))
	mux.HandleFunc("POST /api/v1/nodes", s.auth(s.edit))
	mux.HandleFunc("POST /api/v1/nodes/{id}/{action}", s.auth(s.edit))
	mux.HandleFunc("POST /api/v1/reports", s.report)
	mux.HandleFunc("POST /api/v2/batches", s.receive)
	mux.HandleFunc("GET /api/v1/nodes/{id}/access", s.auth(s.access))
	mux.HandleFunc("POST /api/v1/nodes/{id}/access", s.auth(s.access))
	mux.HandleFunc("GET /api/v1/nodes/{id}/subscriptions", s.auth(s.subscriptions))
	mux.HandleFunc("POST /api/v1/nodes/{id}/subscriptions", s.auth(s.subscriptions))
	mux.HandleFunc("POST /api/v1/keygen", s.auth(keygen))
	mux.HandleFunc("GET /api/v1/users", s.auth(s.users))
	mux.HandleFunc("POST /api/v1/users", s.auth(s.users))
	mux.HandleFunc("GET /api/v1/subscriptions", s.auth(s.dynamicSubscriptions))
	mux.HandleFunc("POST /api/v1/subscriptions", s.auth(s.dynamicSubscriptions))
	mux.HandleFunc("GET /sub/{token}", s.consume)
	mux.HandleFunc("POST /api/v2/control", s.control)
	mux.HandleFunc("GET /api/v1/nodes/{id}/manager", s.auth(s.manager))
	mux.HandleFunc("POST /api/v1/nodes/{id}/manager", s.auth(s.manager))
	mux.HandleFunc("POST /api/v2/system", s.recordSystem)
	mux.HandleFunc("GET /api/v1/systems", s.auth(s.systems))
	mux.HandleFunc("POST /api/v1/nodes/{id}/disconnect", s.auth(s.disconnect))
	mux.HandleFunc("POST /api/v1/nodes/{id}/plan", s.auth(s.plan))
	mux.HandleFunc("POST /api/v1/nodes/{id}/fleet", s.auth(s.fleet))
	mux.HandleFunc("GET /api/v1/enrollments", s.auth(s.enrollments))
	mux.HandleFunc("POST /api/v1/enrollments", s.auth(s.enrollments))
	mux.HandleFunc("POST /api/v2/enroll", s.enroll)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { fail(w, 404, "接口不存在") })
	assets := http.FileServerFS(files)
	mux.Handle("GET /{$}", assets)
	mux.HandleFunc("GET /mark.svg", func(w http.ResponseWriter, r *http.Request) {
		if !s.hasSession(r) {
			http.NotFound(w, r)
			return
		}
		assets.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /assets/{file}", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.PathValue("file"), "chunk-") && !s.hasSession(r) {
			http.NotFound(w, r)
			return
		}
		assets.ServeHTTP(w, r)
	})
	protected := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if !machineEndpoint(r.URL.Path) && !strings.HasPrefix(r.URL.Path, "/sub/") && r.URL.Path != "/healthz" && !panel.permits(r.RemoteAddr) {
			fail(w, 403, "禁止访问")
			return
		}
		if r.Method == http.MethodPost {
			typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || typ != "application/json" {
				fail(w, 415, "请使用 JSON")
				return
			}
			if !machineEndpoint(r.URL.Path) && r.Header.Get("X-Nexus-Request") != "console" {
				fail(w, 403, "请求被拒绝")
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		protected.ServeHTTP(w, r.WithContext(ctx))
	})
}

func reply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}
func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}
func decode(w http.ResponseWriter, r *http.Request, obj any) bool {
	return decodeLimit(w, r, obj, 8192)
}
func decodeLimit(w http.ResponseWriter, r *http.Request, obj any, n int64) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, n))
	dec.DisallowUnknownFields()
	if dec.Decode(obj) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, "请求内容无效")
		return false
	}
	return true
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if s.db.Ping(ctx) != nil {
		fail(w, 503, "数据库暂不可用")
		return
	}
	reply(w, 200, map[string]string{"status": "ok", "version": s.version})
}

func (s *Server) allow(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.limits {
		if !v.until.After(now) {
			delete(s.limits, k)
		}
	}
	a, ok := s.limits[ip]
	if !ok {
		if len(s.limits) >= 4096 {
			return false
		}
		a.until = now.Add(time.Minute)
	}
	if a.count >= 8 {
		return false
	}
	a.count++
	s.limits[ip] = a
	return true
}

func (s *Server) cookie(w http.ResponseWriter, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "nexus_session", Value: token, Path: "/", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &input) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.allow(ip) {
		fail(w, 429, "登录次数过多，请一分钟后重试")
		return
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		fail(w, 429, "登录繁忙，请稍后重试")
		return
	}
	if subtle.ConstantTimeCompare(derive(input.Password, s.salt), s.password) != 1 {
		fail(w, 401, "密码不正确")
		return
	}
	s.authState.Lock()
	defer s.authState.Unlock()
	recovery, err := s.verifyOTP(r.Context(), strings.TrimSpace(input.Code))
	if err != nil {
		if errors.Is(err, errOTP) {
			fail(w, 401, "验证码无效")
		} else {
			fail(w, 503, "验证暂不可用")
		}
		return
	}
	token := randomKey()
	now := time.Now()
	s.mu.Lock()
	delete(s.limits, ip)
	for k, t := range s.sessions {
		if !t.After(now) {
			delete(s.sessions, k)
		}
	}
	for k, until := range s.recoveryAt {
		if !now.Before(until) {
			delete(s.recoveryAt, k)
		}
	}
	if old, e := r.Cookie("nexus_session"); e == nil {
		delete(s.sessions, old.Value)
		delete(s.recoveryAt, old.Value)
	}
	if len(s.sessions) >= 128 {
		s.mu.Unlock()
		fail(w, 429, "活跃会话过多")
		return
	}
	s.sessions[token] = now.Add(sessionTTL)
	if recovery {
		s.recoveryAt[token] = now.Add(recoveryDisableWindow)
	}
	s.mu.Unlock()
	s.cookie(w, token, int(sessionTTL.Seconds()))
	reply(w, 200, map[string]bool{"ok": true})
}
func (s *Server) hasSession(r *http.Request) bool {
	c, err := r.Cookie("nexus_session")
	if err != nil {
		return false
	}
	s.mu.Lock()
	until := s.sessions[c.Value]
	s.mu.Unlock()
	return time.Now().Before(until)
}

// recoveryGrant reports whether this exact session logged in with a recovery
// code recently enough to disable TOTP with the password alone.
func (s *Server) recoveryGrant(token string) bool {
	if token == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.recoveryAt[token]
	return ok && time.Now().Before(until)
}
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			s.apiKey(next, w, r)
			return
		}
		if s.hasSession(r) {
			next(w, r)
			return
		}
		fail(w, 401, "未登录")
	}
}
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie("nexus_session")
	s.mu.Lock()
	delete(s.sessions, c.Value)
	delete(s.recoveryAt, c.Value)
	s.mu.Unlock()
	s.cookie(w, "", -1)
	w.WriteHeader(204)
}

func (s *Server) edit(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &input) {
		return
	}
	id := uuid.New()
	action := r.PathValue("action")
	if action == "" {
		action = "create"
		input.Name = strings.TrimSpace(input.Name)
		if input.Name == "" || len([]rune(input.Name)) > 48 || strings.IndexFunc(input.Name, unicode.IsControl) != -1 {
			fail(w, 400, "节点名称需为 1 至 48 个可显示字符")
			return
		}
	} else {
		var err error
		id, err = uuid.Parse(r.PathValue("id"))
		if err != nil || (action != "rotate" && action != "revoke" && action != "delete") {
			fail(w, 404, "操作不存在")
			return
		}
	}
	if action == "delete" {
		err := s.deleteNode(r.Context(), id)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			fail(w, 404, "找不到节点")
		case err != nil:
			fail(w, 503, "暂时无法删除，请检查数据库")
		default:
			reply(w, 200, map[string]any{"id": id, "deleted": true})
		}
		return
	}
	token, err := s.changeNode(r.Context(), id, input.Name, action)
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, 404, "找不到节点")
	case errors.As(err, &pgErr) && pgErr.Code == "23505":
		fail(w, 409, "节点名称已存在")
	case err != nil:
		fail(w, 503, "暂时无法保存，请检查数据库")
	default:
		reply(w, 200, map[string]any{"id": id, "token": token})
	}
}

func (s *Server) report(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 46 || !strings.HasPrefix(token, "nx_") {
		fail(w, 401, "节点令牌无效")
		return
	}
	var report Report
	if !decode(w, r, &report) {
		return
	}
	if !report.valid() {
		fail(w, 400, "请检查报告 ID、字节数和连接数")
		return
	}
	duplicate, err := s.ingestWithHost(r.Context(), token, report, r)
	switch {
	case errors.Is(err, errToken):
		fail(w, 401, "节点令牌无效")
	case errors.Is(err, errConflict):
		fail(w, 409, "同一报告 ID 对应不同内容")
	case errors.Is(err, errVersion):
		fail(w, 409, "该节点已启用 v2 批次上报，v1 报告不再入账")
	case err != nil:
		fail(w, 503, "上报未确认，请使用原报告重试")
	default:
		reply(w, 200, map[string]bool{"duplicate": duplicate})
	}
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "24h"
	}
	if period != "24h" && period != "7d" && period != "30d" {
		fail(w, 400, "统计周期无效")
		return
	}
	var node *uuid.UUID
	if raw := r.URL.Query().Get("node"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			fail(w, 400, "节点 ID 无效")
			return
		}
		node = &id
	}
	loc, tzName, err := parseTimezone(r.URL.Query().Get("tz"))
	if err != nil {
		fail(w, 400, "时区无效")
		return
	}
	overview, err := s.snapshotIn(r.Context(), period, node, loc, tzName)
	if err != nil {
		fail(w, 503, "暂时无法读取数据，请稍后重试")
		return
	}
	reply(w, 200, struct {
		Snapshot
		Version string `json:"version"`
	}{overview, s.version})
}

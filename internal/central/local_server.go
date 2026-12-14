//go:build standalone

package central

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
	"xraynexus/internal/classify"
)

const (
	localSessionTTL = 12 * time.Hour
	localMarker     = "xray-nexus/config/v1"
)

type localAttempt struct {
	until time.Time
	count int
}

// localServer backs the single-machine panel: one SQLite database, one node
// identity fixed to this machine, and the HTTP contract of the central server
// reduced to the endpoints a standalone deployment can serve. It never touches
// PostgreSQL; all authentication is enforced here before any handler runs.
type localServer struct {
	db    *sql.DB
	node  uuid.UUID
	rules *Rules
	vault cipher.AEAD

	files           fs.FS
	version         string
	secure          bool
	salt, password  []byte
	nodeTokenSha    [32]byte
	controlTokenSha [32]byte
	loginSlots      chan struct{}
	mu              sync.Mutex
	sessions        map[string]time.Time
	limits          map[string]localAttempt
}

type LocalServerOptions struct {
	// State is the absolute private NEXUS_STATE directory holding nexus.db.
	State string
	// Files is the embedded console asset root (the static directory).
	Files fs.FS
	// Version is reported by /healthz.
	Version string
	// AdminPassword is the panel login credential (12 to 256 bytes).
	AdminPassword string
	// ConfigKey is 32 hex-encoded bytes; it must match the stored vault
	// challenge or startup fails.
	ConfigKey string
	// NodeToken authenticates /api/v2/batches and /api/v2/system (nx_…).
	NodeToken string
	// ControlToken authenticates /api/v2/control (nc_…).
	ControlToken string
	// Secure marks the session cookie Secure (set when serving over a local
	// TLS-terminating proxy).
	Secure bool
	// Geosite and Locations are optional local rule library files.
	Geosite   string
	Locations string
}

func localKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func localDerive(secret string, salt []byte) []byte {
	return argon2.IDKey([]byte(secret), salt, 2, 19456, 1, 32)
}

func localReply(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func localFail(w http.ResponseWriter, code int, msg string) {
	localReply(w, code, map[string]string{"error": msg})
}

func localDecode(w http.ResponseWriter, r *http.Request, obj any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if dec.Decode(obj) != nil || dec.Decode(new(any)) != io.EOF {
		localFail(w, 400, "请求内容无效")
		return false
	}
	return true
}

// localCipher is the standalone counterpart of the central configuration
// cipher: AES-256-GCM keyed by 32 hex-encoded bytes, independent of admin
// passwords, sessions and machine tokens.
func localCipher(encoded string) (cipher.AEAD, error) {
	key, err := hex.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("NEXUS_CONFIG_KEY requires 32 hex-encoded bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// openLocalDB keeps a private database file, exactly one connection, WAL
// journalling with FULL synchronous writes, foreign keys on, and a bounded
// lock wait. The single connection serializes panel reads with report writes.
func openLocalDB(ctx context.Context, state string) (*sql.DB, error) {
	path := filepath.Join(state, "nexus.db")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, errors.New("cannot create the local database")
	}
	err = f.Chmod(0600)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return nil, errors.New("cannot keep the local database private")
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, errors.New("cannot open the local database")
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	var mode string
	if err = db.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		db.Close()
		return nil, errors.New("cannot enable WAL journalling")
	}
	for _, pragma := range []string{"PRAGMA busy_timeout=5000", "PRAGMA synchronous=FULL", "PRAGMA foreign_keys=ON"} {
		if _, err = db.ExecContext(ctx, pragma); err != nil {
			db.Close()
			return nil, errors.New("cannot configure the local database")
		}
	}
	return db, nil
}

// initVault stores a challenge sealed with the configured key and refuses to
// start when the key no longer opens it, mirroring the central vault check.
// The table is owned here so no other schema change can bypass the check.
func (s *localServer) initVault(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "CREATE TABLE IF NOT EXISTS vault(singleton INTEGER PRIMARY KEY CHECK(singleton=1),challenge BLOB NOT NULL)"); err != nil {
		return errors.New("configuration vault unavailable")
	}
	sealed := s.vault.Seal(nil, nil, []byte(localMarker), nil)
	if _, err := s.db.ExecContext(ctx, "INSERT INTO vault(singleton,challenge) VALUES(1,?) ON CONFLICT DO NOTHING", sealed); err != nil {
		return errors.New("configuration vault unavailable")
	}
	var saved []byte
	if err := s.db.QueryRowContext(ctx, "SELECT challenge FROM vault WHERE singleton=1").Scan(&saved); err != nil {
		return errors.New("configuration vault unavailable")
	}
	check, err := s.vault.Open(nil, nil, saved, nil)
	if err != nil || !bytes.Equal(check, []byte(localMarker)) {
		return errors.New("NEXUS_CONFIG_KEY does not match stored data")
	}
	return nil
}

// localIdentity pins one UUID to this machine across restarts and database
// rebuilds, persisted as a private file next to the database.
func localIdentity(state string) (uuid.UUID, error) {
	path := filepath.Join(state, "node-id")
	if raw, err := os.ReadFile(path); err == nil {
		id, err := uuid.Parse(strings.TrimSpace(string(raw)))
		if err != nil {
			return uuid.Nil, errors.New("the state node-id file is not a valid UUID")
		}
		return id, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return uuid.Nil, errors.New("cannot read the local node identity")
	}
	id, err := uuid.NewRandom()
	if err != nil {
		return uuid.Nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return uuid.Nil, errors.New("cannot create the local node identity")
	}
	_, err = f.WriteString(id.String() + "\n")
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return uuid.Nil, errors.New("cannot persist the local node identity")
	}
	return id, nil
}

// NewLocalServer opens the single-machine storage, verifies the configuration
// key against the stored vault challenge, initializes the local schema owned
// by initTraffic and initControl, and compiles the default classification
// rules against optional local rule library files. Authentication material is
// derived before any of that, so a missing or failed setup never leaves the
// panel serving requests without authentication.
func NewLocalServer(ctx context.Context, opts LocalServerOptions) (*localServer, error) {
	if opts.State == "" || opts.Files == nil {
		return nil, errors.New("the standalone panel requires a state directory and console assets")
	}
	if len(strings.TrimSpace(opts.AdminPassword)) < 12 || len(opts.AdminPassword) > 256 {
		return nil, errors.New("NEXUS_ADMIN_PASSWORD must have 12 to 256 bytes")
	}
	vault, err := localCipher(opts.ConfigKey)
	if err != nil {
		return nil, err
	}
	if len(opts.NodeToken) != 46 || !strings.HasPrefix(opts.NodeToken, "nx_") || len(opts.ControlToken) != 46 || !strings.HasPrefix(opts.ControlToken, "nc_") {
		return nil, errors.New("node and control tokens must follow the central format")
	}
	db, err := openLocalDB(ctx, opts.State)
	if err != nil {
		return nil, err
	}
	salt := []byte(localKey())
	s := &localServer{
		db:              db,
		rules:           &Rules{sites: opts.Geosite, geo: opts.Locations},
		vault:           vault,
		files:           opts.Files,
		version:         opts.Version,
		secure:          opts.Secure,
		salt:            salt,
		password:        localDerive(opts.AdminPassword, salt),
		nodeTokenSha:    sha256.Sum256([]byte(opts.NodeToken)),
		controlTokenSha: sha256.Sum256([]byte(opts.ControlToken)),
		loginSlots:      make(chan struct{}, 2),
		sessions:        make(map[string]time.Time),
		limits:          make(map[string]localAttempt),
	}
	if s.node, err = localIdentity(opts.State); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.initVault(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if err = s.initTraffic(); err != nil {
		db.Close()
		return nil, errors.New("cannot prepare the local traffic storage")
	}
	if err = s.initControl(); err != nil {
		db.Close()
		return nil, errors.New("cannot prepare the local control storage")
	}
	set, err := s.rules.compile(classify.Defaults())
	if err != nil {
		db.Close()
		return nil, err
	}
	s.rules.current.Store(set)
	return s, nil
}

func (s *localServer) Close() error {
	return s.db.Close()
}

func localMachinePath(path string) bool {
	switch path {
	case "/api/v2/batches", "/api/v2/control", "/api/v2/system":
		return true
	}
	return false
}

// Handler wires the standalone HTTP surface: health, the embedded console,
// session-authenticated panel endpoints restricted to this machine's node,
// token-authenticated machine endpoints, and an explicit 404 for every other
// API path. Security headers, JSON-only POST bodies, the console CSRF marker,
// origin protection and request timeouts match the central server.
func (s *localServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.localHealth)
	mux.HandleFunc("POST /api/v1/login", s.localLogin)
	mux.HandleFunc("POST /api/v1/logout", s.localSession(s.localLogout))
	mux.HandleFunc("GET /api/v1/overview", s.localSession(s.localOverview))
	mux.HandleFunc("GET /api/v1/live", s.localSession(s.localLive))
	mux.HandleFunc("GET /api/v1/analysis", s.localSession(s.localAnalysis))
	mux.HandleFunc("GET /api/v1/systems", s.localSession(s.localSystems))
	mux.HandleFunc("GET /api/v1/nodes/{id}/manager", s.localSession(s.localNode(s.localManager)))
	mux.HandleFunc("POST /api/v1/nodes/{id}/manager", s.localSession(s.localNode(s.localManager)))
	mux.HandleFunc("GET /api/v1/nodes/{id}/configs", s.localSession(s.localNode(s.localConfigs)))
	mux.HandleFunc("POST /api/v1/nodes/{id}/configs", s.localSession(s.localNode(s.localConfigs)))
	mux.HandleFunc("POST /api/v2/batches", s.localMachine(false, s.localReceive))
	mux.HandleFunc("POST /api/v2/control", s.localMachine(true, s.localControl))
	mux.HandleFunc("POST /api/v2/system", s.localMachine(false, s.localRecordSystem))
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { localFail(w, 404, "接口不存在") })
	assets := http.FileServerFS(s.files)
	mux.Handle("GET /{$}", assets)
	mux.HandleFunc("GET /mark.svg", func(w http.ResponseWriter, r *http.Request) {
		if !s.hasLocalSession(r) {
			http.NotFound(w, r)
			return
		}
		assets.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /assets/{file}", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.PathValue("file"), "chunk-") && !s.hasLocalSession(r) {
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
		if r.Method == http.MethodPost {
			typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || typ != "application/json" {
				localFail(w, 415, "请使用 JSON")
				return
			}
			if !localMachinePath(r.URL.Path) && r.Header.Get("X-Nexus-Request") != "console" {
				localFail(w, 403, "请求被拒绝")
				return
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		protected.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *localServer) localHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if s.db.PingContext(ctx) != nil {
		localFail(w, 503, "数据库暂不可用")
		return
	}
	localReply(w, 200, map[string]string{"status": "ok", "version": s.version})
}

func (s *localServer) localAllow(ip string) bool {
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

func (s *localServer) localCookie(w http.ResponseWriter, token string, age int) {
	http.SetCookie(w, &http.Cookie{Name: "nexus_session", Value: token, Path: "/", HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (s *localServer) localLogin(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Password string `json:"password"`
		Code     string `json:"code"` // accepted for console compatibility; the standalone panel has no second factor
	}
	if !localDecode(w, r, &input) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.localAllow(ip) {
		localFail(w, 429, "登录次数过多，请一分钟后重试")
		return
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		localFail(w, 429, "登录繁忙，请稍后重试")
		return
	}
	if subtle.ConstantTimeCompare(localDerive(input.Password, s.salt), s.password) != 1 {
		localFail(w, 401, "密码不正确")
		return
	}
	token := localKey()
	now := time.Now()
	s.mu.Lock()
	delete(s.limits, ip)
	for k, t := range s.sessions {
		if !t.After(now) {
			delete(s.sessions, k)
		}
	}
	if old, e := r.Cookie("nexus_session"); e == nil {
		delete(s.sessions, old.Value)
	}
	if len(s.sessions) >= 128 {
		s.mu.Unlock()
		localFail(w, 429, "活跃会话过多")
		return
	}
	s.sessions[token] = now.Add(localSessionTTL)
	s.mu.Unlock()
	s.localCookie(w, token, int(localSessionTTL.Seconds()))
	localReply(w, 200, map[string]bool{"ok": true})
}

func (s *localServer) localLogout(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie("nexus_session")
	s.mu.Lock()
	delete(s.sessions, c.Value)
	s.mu.Unlock()
	s.localCookie(w, "", -1)
	w.WriteHeader(204)
}

func (s *localServer) hasLocalSession(r *http.Request) bool {
	c, err := r.Cookie("nexus_session")
	if err != nil {
		return false
	}
	s.mu.Lock()
	until := s.sessions[c.Value]
	s.mu.Unlock()
	return time.Now().Before(until)
}

// localSession accepts only a live panel session. The standalone panel has no
// API keys and no fallback: a missing, expired or unknown cookie never reaches
// a handler.
func (s *localServer) localSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.hasLocalSession(r) {
			next(w, r)
			return
		}
		localFail(w, 401, "未登录")
	}
}

// localNode restricts the {id} routes to this machine's own node identity.
func (s *localServer) localNode(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.Parse(r.PathValue("id"))
		if err != nil {
			localFail(w, 400, "节点 ID 无效")
			return
		}
		if id != s.node {
			localFail(w, 404, "找不到节点")
			return
		}
		next(w, r)
	}
}

// localMachine authenticates the local agent and supervisor exactly as the
// central server formats its credentials: a 46-character nx_ or nc_ bearer
// token accepted by constant-time digest comparison against the token files
// the operator provisioned. Handlers run only after the token matches.
func (s *localServer) localMachine(control bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || len(raw) != 46 {
			localFail(w, 401, "凭据无效")
			return
		}
		prefix, want, msg := "nx_", s.nodeTokenSha, "节点令牌无效"
		if control {
			prefix, want, msg = "nc_", s.controlTokenSha, "托管令牌无效"
		}
		if !strings.HasPrefix(raw, prefix) {
			localFail(w, 401, msg)
			return
		}
		got := sha256.Sum256([]byte(raw))
		if subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			localFail(w, 401, msg)
			return
		}
		next(w, r)
	}
}

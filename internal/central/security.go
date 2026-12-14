package central

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // RFC 6238's widely supported SHA-1 profile
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Panel access uses the TCP peer only. A client-supplied forwarding header
// cannot move a request across the allowlist boundary.
type PanelAccess struct{ allow, deny []netip.Prefix }

func NewPanelAccess(allow, deny string) (PanelAccess, error) {
	var p PanelAccess
	for _, entry := range []struct {
		text string
		dest *[]netip.Prefix
	}{{allow, &p.allow}, {deny, &p.deny}} {
		if strings.TrimSpace(entry.text) == "" {
			continue
		}
		for _, s := range strings.Split(entry.text, ",") {
			s = strings.TrimSpace(s)
			if ip, err := netip.ParseAddr(s); err == nil {
				s = ip.Unmap().String() + fmt.Sprintf("/%d", ip.Unmap().BitLen())
			}
			prefix, err := netip.ParsePrefix(s)
			if err != nil {
				return p, errors.New("invalid management CIDR")
			}
			// Remotes are always compared unmapped, so an IPv4-mapped IPv6
			// CIDR would silently match nothing. Normalize it to the IPv4
			// prefix; mapped ranges wider than /96 cannot be represented.
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return p, errors.New("invalid management CIDR")
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			*entry.dest = append(*entry.dest, prefix.Masked())
		}
	}
	return p, nil
}
func (p PanelAccess) permits(remote string) bool {
	if len(p.allow)+len(p.deny) == 0 {
		return true
	}
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	for _, v := range p.deny {
		if v.Contains(ip.Unmap()) {
			return false
		}
	}
	for _, v := range p.allow {
		if v.Contains(ip.Unmap()) {
			return true
		}
	}
	return len(p.allow) == 0
}
func machineEndpoint(path string) bool {
	switch path {
	case "/api/v1/reports", "/api/v2/batches", "/api/v2/control", "/api/v2/system", "/api/v2/enroll":
		return true
	}
	return false
}

func totp(secret []byte, step int64) string {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(step))
	mac := hmac.New(sha1.New, secret)
	mac.Write(b[:])
	hash := mac.Sum(nil)
	offset := hash[len(hash)-1] & 15
	number := binary.BigEndian.Uint32(hash[offset:]) & 0x7fffffff
	return fmt.Sprintf("%06d", number%1000000)
}
func validStep(secret []byte, code string, last int64, now time.Time) int64 {
	if len(code) != 6 {
		return -1
	}
	step := now.Unix() / 30
	for _, n := range []int64{step, step - 1, step + 1} {
		if n > last && subtle.ConstantTimeCompare([]byte(totp(secret, n)), []byte(code)) == 1 {
			return n
		}
	}
	return -1
}

var errOTP = errors.New("invalid second factor")
var errOTPRequired = errors.New("second factor required")
var otpLabel = []byte("xray-nexus/totp/v1")

// Checking and advancing the replay guard are a single transaction. Recovery
// codes are random, single use, and distinct from API credentials. The bool
// reports a recovery-code login, which unlocks a short password-only TOTP
// disable window for that new session in case the authenticator is lost.
func (s *Server) verifyOTP(ctx context.Context, code string) (bool, error) {
	if s.db == nil {
		return false, nil
	} // database-free authentication unit tests
	recovery := false
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var sealed, recoveryDigest []byte
		var last int64
		if err := tx.QueryRow(ctx, "SELECT otp,last_step,recovery FROM control.auth WHERE singleton FOR UPDATE").Scan(&sealed, &last, &recoveryDigest); err != nil {
			return err
		}
		if len(sealed) == 0 {
			return nil
		}
		if s.vault == nil {
			return errors.New("vault unavailable")
		}
		raw, err := s.vault.Open(nil, nil, sealed, otpLabel)
		if err != nil {
			return err
		}
		if step := validStep(raw, code, last, time.Now()); step >= 0 {
			_, err = tx.Exec(ctx, "UPDATE control.auth SET last_step=$1 WHERE singleton", step)
			return err
		}
		digest := sha256.Sum256([]byte(code))
		if len(recoveryDigest) != 32 || !hmac.Equal(digest[:], recoveryDigest) {
			return errOTP
		}
		recovery = true
		if _, err = tx.Exec(ctx, "UPDATE control.auth SET recovery=NULL WHERE singleton"); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO control.security_events(action) VALUES('recovery_login')")
		return err
	})
	return recovery, err
}

// Disabling needs the admin password (checked by the caller) plus an unused
// TOTP code or the still-unused recovery code, verified under the same row
// lock that clears the secret. An empty code is only reachable through the
// caller's recovery-login grant for this exact session.
func (s *Server) disableTOTP(ctx context.Context, tx pgx.Tx, code, session string) error {
	var sealed, recovery []byte
	var last int64
	if err := tx.QueryRow(ctx, "SELECT otp,last_step,recovery FROM control.auth WHERE singleton FOR UPDATE").Scan(&sealed, &last, &recovery); err != nil {
		return err
	}
	if len(sealed) == 0 {
		return errConflict
	}
	if code == "" {
		if !s.recoveryGrant(session) {
			return errOTPRequired
		}
	} else {
		if s.vault == nil {
			return errors.New("vault unavailable")
		}
		raw, err := s.vault.Open(nil, nil, sealed, otpLabel)
		if err != nil {
			return err
		}
		digest := sha256.Sum256([]byte(code))
		if validStep(raw, code, last, time.Now()) < 0 && !hmac.Equal(digest[:], recovery) {
			return errOTP
		}
	}
	_, err := tx.Exec(ctx, "UPDATE control.auth SET otp=NULL,last_step=-1,recovery=NULL WHERE singleton")
	return err
}

func (s *Server) apiKey(next http.HandlerFunc, w http.ResponseWriter, r *http.Request) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(raw) != 46 || !strings.HasPrefix(raw, "na_") {
		fail(w, 401, "API 令牌无效")
		return
	}
	hash := sha256.Sum256([]byte(raw))
	var scope string
	err := s.db.QueryRow(r.Context(), "SELECT scope FROM control.api_keys WHERE token_sha=$1 AND expires_at>now()", hash[:]).Scan(&scope)
	if err != nil {
		fail(w, 401, "API 令牌无效或已过期")
		return
	}
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/api/v1/overview", "/api/v1/systems":
			next(w, r)
			return
		case "/api/v1/live", "/api/v1/analysis":
			if scope == "traffic" {
				next(w, r)
				return
			}
		}
	}
	fail(w, 403, "此凭据无权访问该资源")
}

type apiCredential struct {
	ID      uuid.UUID `json:"id"`
	Name    string    `json:"name"`
	Scope   string    `json:"scope"`
	Expires time.Time `json:"expires_at"`
}
type securityEvent struct {
	Action string    `json:"action"`
	At     time.Time `json:"at"`
}

func (s *Server) security(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == "GET" {
		var enabled bool
		if err := s.db.QueryRow(ctx, "SELECT otp IS NOT NULL FROM control.auth WHERE singleton").Scan(&enabled); err != nil {
			fail(w, 503, "安全设置不可用")
			return
		}
		rows, err := s.db.Query(ctx, "SELECT id,name,scope,expires_at FROM control.api_keys WHERE token_sha IS NOT NULL ORDER BY created_at DESC")
		if err != nil {
			fail(w, 503, "无法读取 API 凭据")
			return
		}
		tokens, err := pgx.CollectRows(rows, pgx.RowToStructByPos[apiCredential])
		if err != nil {
			fail(w, 503, "无法读取 API 凭据")
			return
		}
		rows, err = s.db.Query(ctx, "SELECT action,at FROM control.security_events ORDER BY id DESC LIMIT 50")
		if err != nil {
			fail(w, 503, "无法读取安全事件")
			return
		}
		events, err := pgx.CollectRows(rows, pgx.RowToStructByPos[securityEvent])
		if err != nil {
			fail(w, 503, "无法读取安全事件")
			return
		}
		reply(w, 200, map[string]any{"totp": enabled, "vault": s.vault != nil, "tokens": tokens, "events": events})
		return
	}
	var input struct {
		Action   string    `json:"action"`
		Name     string    `json:"name"`
		Scope    string    `json:"scope"`
		Days     int       `json:"days"`
		ID       uuid.UUID `json:"id"`
		Password string    `json:"password"`
		Secret   string    `json:"secret"`
		Code     string    `json:"code"`
	}
	if !decode(w, r, &input) {
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.allow(ip) {
		fail(w, 429, "请稍后重试")
		return
	}
	select {
	case s.loginSlots <- struct{}{}:
		defer func() { <-s.loginSlots }()
	default:
		fail(w, 429, "验证繁忙")
		return
	}
	if subtle.ConstantTimeCompare(derive(input.Password, s.salt), s.password) != 1 {
		fail(w, 403, "请核对管理员密码")
		return
	}
	// Serialize changes with login through session issuance and invalidation.
	s.authState.Lock()
	defer s.authState.Unlock()
	if !s.hasSession(r) {
		fail(w, 401, "登录已失效")
		return
	}
	c, _ := r.Cookie("nexus_session")
	session := c.Value
	result := map[string]any{}
	if input.Action == "begin" {
		if s.vault == nil {
			fail(w, 409, "请先设置配置密钥")
			return
		}
		key := make([]byte, 20)
		rand.Read(key)
		reply(w, 200, map[string]any{"secret": base32.StdEncoding.EncodeToString(key)})
		return
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var subject *uuid.UUID
		event := input.Action
		switch input.Action {
		case "enable_totp":
			if s.vault == nil {
				return errConflict
			}
			secret, err := base32.StdEncoding.DecodeString(input.Secret)
			if err != nil || len(secret) != 20 {
				return errOTP
			}
			step := validStep(secret, input.Code, -1, time.Now())
			if step < 0 {
				return errOTP
			}
			token := "recovery_" + randomKey()
			hash := sha256.Sum256([]byte(token))
			sealed := s.vault.Seal(nil, nil, secret, otpLabel)
			res, err := tx.Exec(ctx, "UPDATE control.auth SET otp=$1,last_step=$2,recovery=$3 WHERE singleton AND otp IS NULL", sealed, step, hash[:])
			if err != nil {
				return err
			}
			if res.RowsAffected() != 1 {
				return errConflict
			}
			result["recovery"] = token
		case "disable_totp":
			code := strings.TrimSpace(input.Code)
			if err := s.disableTOTP(ctx, tx, code, session); err != nil {
				return err
			}
			if code == "" {
				event = "disable_totp_recovery"
			}
		case "new_key":
			name := strings.TrimSpace(input.Name)
			if name == "" || len([]rune(name)) > 50 || strings.IndexFunc(name, unicode.IsControl) >= 0 || input.Days < 1 || input.Days > 365 || (input.Scope != "traffic" && input.Scope != "summary") {
				return errConflict
			}
			token := "na_" + randomKey()
			hash := sha256.Sum256([]byte(token))
			id := uuid.New()
			res, err := tx.Exec(ctx, "INSERT INTO control.api_keys(id,name,token_sha,scope,expires_at) VALUES($1,$2,$3,$4,now()+$5*interval '1 day') ON CONFLICT DO NOTHING", id, name, hash[:], input.Scope, float64(input.Days))
			if err != nil {
				return err
			}
			if res.RowsAffected() != 1 {
				return errConflict
			}
			result["token"] = token
			subject = &id
		case "revoke_key":
			res, err := tx.Exec(ctx, "UPDATE control.api_keys SET token_sha=NULL WHERE id=$1 AND token_sha IS NOT NULL", input.ID)
			if err != nil {
				return err
			}
			if res.RowsAffected() != 1 {
				return errConflict
			}
			subject = &input.ID
		default:
			return errConflict
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.security_events(action,subject) VALUES($1,$2)", event, subject)
		return err
	})
	switch {
	case errors.Is(err, errOTP):
		fail(w, 400, "动态验证码无效")
	case errors.Is(err, errOTPRequired):
		fail(w, 400, "请输入动态验证码或一次性恢复码")
	case errors.Is(err, errConflict):
		fail(w, 409, "请核对安全设置、凭据名称和有效期")
	case err != nil:
		fail(w, 503, "安全设置保存失败")
	default:
		s.mu.Lock()
		delete(s.limits, ip)
		if input.Action == "enable_totp" || input.Action == "disable_totp" {
			for k := range s.sessions {
				if k != session {
					delete(s.sessions, k)
				}
			}
			// Any TOTP state change ends every emergency disable window.
			s.recoveryAt = make(map[string]time.Time)
		}
		s.mu.Unlock()
		reply(w, 200, result)
	}
}

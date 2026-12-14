package central

import (
	"context"
	"crypto/cipher"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/idna"
)

// TLS cache entries are encrypted with a different associated-data namespace
// from node configuration versions, even if both use the same vault.
type cache struct {
	db    *pgxpool.Pool
	vault cipher.AEAD
}

func (c cache) Get(ctx context.Context, key string) ([]byte, error) {
	var sealed []byte
	err := c.db.QueryRow(ctx, "SELECT sealed FROM control.cert_cache WHERE name=$1", key).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, autocert.ErrCacheMiss
	}
	if err != nil {
		return nil, err
	}
	return c.vault.Open(nil, nil, sealed, []byte("cert/"+key))
}
func (c cache) Put(ctx context.Context, key string, data []byte) error {
	sealed := c.vault.Seal(nil, nil, data, []byte("cert/"+key))
	_, err := c.db.Exec(ctx, "INSERT INTO control.cert_cache(name,sealed) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET sealed=EXCLUDED.sealed,saved_at=now()", key, sealed)
	return err
}
func (c cache) Delete(ctx context.Context, key string) error {
	_, err := c.db.Exec(ctx, "DELETE FROM control.cert_cache WHERE name=$1", key)
	return err
}

type TLSManager struct {
	cache        cache
	mode, domain string
	mu           sync.Mutex
	loaded       atomic.Pointer[tls.Certificate]
	Config       *tls.Config
}
type pemFiles struct {
	Chain string `json:"chain"`
	Key   string `json:"key"`
}

const manualCert = "manual:panel"

func parsePair(input pemFiles, domain string) (*tls.Certificate, error) {
	pair, err := tls.X509KeyPair([]byte(input.Chain), []byte(input.Key))
	if err != nil {
		return nil, errors.New("证书和私钥不匹配或格式无效")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	now := time.Now()
	if err != nil || leaf.IsCA || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("请使用处于有效期内的服务器证书")
	}
	if domain != "" && leaf.VerifyHostname(domain) != nil {
		return nil, errors.New("证书不匹配管理域名")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		allowed := false
		for _, typ := range leaf.ExtKeyUsage {
			if typ == x509.ExtKeyUsageServerAuth || typ == x509.ExtKeyUsageAny {
				allowed = true
			}
		}
		if !allowed {
			return nil, errors.New("证书未授权服务器认证")
		}
	}
	pair.Leaf = leaf
	return &pair, nil
}
func NewTLS(ctx context.Context, db *pgxpool.Pool, vault cipher.AEAD, mode, host, email string, accept bool) (*TLSManager, error) {
	if mode == "" {
		mode = "off"
	}
	domain, err := idna.Lookup.ToASCII(strings.ToLower(host))
	if err != nil || mode != "off" && (domain == "" || len(domain) > 253) {
		return nil, errors.New("set a valid NEXUS_TLS_DOMAIN")
	}
	t := &TLSManager{mode: mode, domain: domain, cache: cache{db, vault}}
	if vault == nil {
		if mode == "off" {
			return t, nil
		}
		return nil, errors.New("TLS requires NEXUS_CONFIG_KEY")
	}
	if mode == "acme" {
		if !accept || !strings.Contains(email, "@") {
			return nil, errors.New("set NEXUS_ACME_EMAIL and accept CA terms explicitly")
		}
		manager := &autocert.Manager{Prompt: autocert.AcceptTOS, Email: email, HostPolicy: autocert.HostWhitelist(domain), Cache: t.cache}
		cfg := manager.TLSConfig()
		cfg.MinVersion = tls.VersionTLS12
		cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := manager.GetCertificate(hello)
			if err == nil && cert != nil && len(cert.Certificate) > 0 {
				leaf, e := x509.ParseCertificate(cert.Certificate[0])
				if e == nil && leaf.VerifyHostname(domain) == nil {
					challenge := false
					for _, p := range hello.SupportedProtos {
						if p == "acme-tls/1" {
							challenge = true
						}
					}
					if !challenge {
						copy := *cert
						copy.Leaf = leaf
						t.loaded.Store(&copy)
					}
				}
			}
			return cert, err
		}
		t.Config = cfg
		return t, nil
	}
	if mode != "off" && mode != "manual" {
		return nil, errors.New("unsupported TLS mode")
	}
	data, err := t.cache.Get(ctx, manualCert)
	if err == nil {
		var input pemFiles
		if json.Unmarshal(data, &input) != nil {
			return nil, errors.New("certificate cache unreadable")
		}
		pair, e := parsePair(input, domain)
		if e == nil {
			t.loaded.Store(pair)
		} else if mode == "manual" {
			return nil, e
		}
	} else if !errors.Is(err, autocert.ErrCacheMiss) {
		return nil, errors.New("cannot read certificate cache")
	}
	if mode == "manual" {
		if t.loaded.Load() == nil {
			return nil, errors.New("import a certificate before activating manual TLS")
		}
		t.Config = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return t.loaded.Load(), nil }}
	}
	return t, nil
}

func (s *Server) certificate(w http.ResponseWriter, r *http.Request) {
	t := s.certificates
	if t == nil || s.vault == nil {
		fail(w, 503, "需要配置独立密钥")
		return
	}
	if r.Method == "POST" {
		if t.mode == "acme" {
			fail(w, 409, "自动签发模式下无法替换证书")
			return
		}
		var input pemFiles
		if !decodeLimit(w, r, &input, 256<<10) {
			return
		}
		pair, err := parsePair(input, t.domain)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		data, _ := json.Marshal(input)
		t.mu.Lock()
		defer t.mu.Unlock()
		sealed := t.cache.vault.Seal(nil, nil, data, []byte("cert/"+manualCert))
		err = pgx.BeginFunc(r.Context(), s.db, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), "INSERT INTO control.cert_cache(name,sealed) VALUES($1,$2) ON CONFLICT(name) DO UPDATE SET sealed=EXCLUDED.sealed,saved_at=now()", manualCert, sealed)
			if err != nil {
				return err
			}
			_, err = tx.Exec(r.Context(), "INSERT INTO control.security_events(action) VALUES('certificate')")
			return err
		})
		if err != nil {
			fail(w, 503, "保存失败，已保留原证书")
			return
		}
		t.loaded.Store(pair)
	}
	result := map[string]any{"mode": t.mode, "domain": t.domain}
	if pair := t.loaded.Load(); pair != nil {
		result["expires_at"] = pair.Leaf.NotAfter
		result["names"] = pair.Leaf.DNSNames
		result["expiring"] = time.Until(pair.Leaf.NotAfter) < 14*24*time.Hour
	}
	reply(w, 200, result)
}

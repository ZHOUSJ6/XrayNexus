package meter

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
	"time"
)

type UserLimit struct {
	Disabled       bool  `json:"disabled,omitempty"`
	Expiry         int64 `json:"expiry,omitempty"`
	MaxIPs         int   `json:"max_ips,omitempty"`
	MaxConnections int   `json:"max_connections,omitempty"`
	Exhausted      bool  `json:"exhausted,omitempty"`
}

type Policy struct {
	Users   map[string]UserLimit `json:"users,omitempty"`
	Blocked map[string]bool      `json:"blocked,omitempty"`
	Allowed map[string]bool      `json:"allowed,omitempty"`
}

func (p Policy) Hash() string {
	b, _ := json.Marshal(p)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

type activeUser struct {
	total int
	ips   map[string]int
}
type gate struct {
	sync.Mutex
	policy  Policy
	version string
	entries map[string]*activeUser
}

func (g *gate) reload(file string) {
	if file == "" {
		return
	}
	b, err := os.ReadFile(file)
	if err != nil || len(b) > 2<<20 {
		return
	}
	var policy Policy
	if json.Unmarshal(b, &policy) != nil {
		return
	}
	hash := policy.Hash()
	g.Lock()
	g.policy = policy
	g.version = hash
	g.Unlock()
}
func (g *gate) hash() string { g.Lock(); defer g.Unlock(); return g.version }

// Existing streams remain alive after a policy change. Unknown addresses and
// identities are never guessed. Reserve and release are per logical stream.
func (r *Registry) Reserve(l Labels, peer bool) (func(), bool) {
	g := &r.gate
	g.Lock()
	defer g.Unlock()
	if peer && l.Source != "" && (g.policy.Blocked[l.Source] || len(g.policy.Allowed) > 0 && !g.policy.Allowed[l.Source]) {
		return nil, false
	}
	if l.User == "" {
		return nil, true
	}
	rule := g.policy.Users[l.User]
	if rule.Disabled || rule.Exhausted || rule.Expiry > 0 && time.Now().Unix() >= rule.Expiry {
		return nil, false
	}
	if g.entries == nil {
		g.entries = map[string]*activeUser{}
	}
	u := g.entries[l.User]
	if u == nil {
		u = &activeUser{ips: map[string]int{}}
		g.entries[l.User] = u
	}
	if rule.MaxConnections > 0 && u.total >= rule.MaxConnections {
		return nil, false
	}
	ip := ""
	if peer {
		ip = l.Source
	}
	if ip != "" && rule.MaxIPs > 0 && u.ips[ip] == 0 && len(u.ips) >= rule.MaxIPs {
		return nil, false
	}
	u.total++
	if ip != "" {
		u.ips[ip]++
	}
	return sync.OnceFunc(func() {
		g.Lock()
		defer g.Unlock()
		u.total--
		if ip != "" {
			u.ips[ip]--
			if u.ips[ip] == 0 {
				delete(u.ips, ip)
			}
		}
		if u.total == 0 {
			delete(g.entries, l.User)
		}
	}), true
}

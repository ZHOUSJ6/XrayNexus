// Pseudonymous client extraction for the heartbeat. The supervisor tells the
// central service which clients exist on each inbound so metered flows can be
// named there: every identifier travels as an HMAC pseudonym keyed by the
// node-local user.key, byte-for-byte the same value the core's meter computes.
// UUIDs, passwords and private keys never leave the node.
package supervisor

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"

	"xraynexus/internal/xconfig"
)

// maxClientBindings bounds the report. Central keys on
// (node, inbound_tag, client_index) and never needs a larger directory.
const maxClientBindings = 4096

// pseudonym mirrors meter.Registry.User exactly: HMAC-SHA256 keyed by the
// trimmed user.key file text, first 16 bytes of the sum hex-encoded. The
// parity is pinned by clients_test.go, so a meter change must update both.
func pseudonym(key []byte, label string) string {
	if label == "" || len(key) < 32 {
		return ""
	}
	h := hmac.New(sha256.New, key)
	h.Write([]byte(label))
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// sanitizeLabel keeps short, control-free display names. A display label may
// carry an email or account name; it must never carry a UUID or password.
func sanitizeLabel(s string) string {
	if s == "" || len(s) > 128 || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
}

// inboundTag names an inbound for central bookkeeping. Tags that are missing,
// overlong or contain control characters fall back to protocol#index so two
// untagged or unusable inbounds can never share one key.
func inboundTag(tag, protocol string, index int) string {
	if tag != "" && len(tag) <= 128 && strings.IndexFunc(tag, unicode.IsControl) < 0 {
		return tag
	}
	return fmt.Sprintf("%s#%d", protocol, index)
}

// extractClientBindings walks the active JSONC and lists every
// authenticatable client per inbound, capped at maxClientBindings. It mirrors
// the core's own label choice (corepatch/dispatcher.go.in): for vless/vmess a
// configured UUID outranks the email, while trojan, shadowsocks, hysteria, socks and
// http bind by email or account name, exactly where Xray populates
// inbound.User.Email.
func extractClientBindings(text string, key []byte) []ClientBinding {
	if text == "" || len(key) < 32 {
		return nil
	}
	doc, err := xconfig.Parse(text)
	if err != nil {
		return nil
	}
	type client struct {
		ID    string
		Email string
	}
	var config struct {
		Inbounds []struct {
			Tag      string
			Protocol string
			Settings struct {
				Clients  []client
				Users    []client
				Accounts []struct {
					User string
				}
			}
		}
	}
	if json.Unmarshal(doc.JSON, &config) != nil {
		return nil
	}
	var out []ClientBinding
	add := func(tag, protocol string, index int, raw, label string) bool {
		if len(out) >= maxClientBindings {
			return false
		}
		out = append(out, ClientBinding{
			InboundTag:  tag,
			Protocol:    protocol,
			ClientIndex: index,
			Label:       label,
			UserID:      pseudonym(key, raw),
		})
		return true
	}
	for i, in := range config.Inbounds {
		protocol := strings.ToLower(in.Protocol)
		tag := inboundTag(in.Tag, protocol, i)
		switch protocol {
		case "vless", "vmess":
			for ci, client := range in.Settings.Clients {
				var raw string
				switch {
				case client.ID != "":
					raw = "uuid/" + client.ID
				case client.Email != "":
					raw = client.Email
				default:
					continue
				}
				// The UUID is a credential: only the email may appear in Label.
				if !add(tag, protocol, ci, raw, sanitizeLabel(client.Email)) {
					return out
				}
			}
		case "trojan", "shadowsocks", "hysteria":
			clients := in.Settings.Clients
			if protocol == "hysteria" && len(clients) == 0 {
				clients = in.Settings.Users
			}
			for ci, client := range clients {
				if client.Email == "" {
					continue
				}
				// The password is a credential: only the email may appear in Label.
				if !add(tag, protocol, ci, client.Email, sanitizeLabel(client.Email)) {
					return out
				}
			}
		case "socks", "http":
			for ci, account := range in.Settings.Accounts {
				if account.User == "" {
					continue
				}
				// The password is a credential: only the account name may appear in Label.
				if !add(tag, protocol, ci, account.User, sanitizeLabel(account.User)) {
					return out
				}
			}
		}
	}
	return out
}

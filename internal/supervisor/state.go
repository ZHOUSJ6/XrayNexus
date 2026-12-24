// Package supervisor runs independently from the web UI and the Agent.
// No data-plane operation requires central availability.
package supervisor

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"xraynexus/internal/meter"
)

type Job struct {
	Policy   *meter.Policy `json:"policy,omitempty"`
	ID       int64         `json:"id"`
	Action   string        `json:"action"`
	Revision int64         `json:"revision"`
	Text     string        `json:"text,omitempty"`
	Deadline int64         `json:"deadline"`
}

// ClientBinding names one authenticatable client of one inbound. UserID is
// the node-local HMAC pseudonym, never a UUID, password or private key.
type ClientBinding struct {
	InboundTag  string `json:"inbound_tag"`
	Protocol    string `json:"protocol"`
	ClientIndex int    `json:"client_index"`
	Label       string `json:"label,omitempty"`
	UserID      string `json:"user_id"`
}
type Report struct {
	ID          int64           `json:"id"`
	Result      string          `json:"result"`
	State       string          `json:"state"`
	Version     string          `json:"version"`
	Fingerprint string          `json:"fingerprint"`
	Uptime      int64           `json:"uptime"`
	Clients     []ClientBinding `json:"clients,omitempty"`
}
type snapshot struct {
	Text     string
	Revision int64
}
type checkpoint struct {
	Active   snapshot
	Previous snapshot
	Enabled  bool
	Pending  int64
	Last     int64
	Outcome  string
}
type stateStore struct {
	dir   *os.File
	vault cipher.AEAD
	// userKey holds the trimmed user.key file text. The meter hashes labels
	// with exactly these bytes, so pseudonyms here and in the core match.
	userKey []byte
}

func persist(dir *os.File, name string, payload []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(dir.Name(), ".nx-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(payload); err == nil {
		err = tmp.Chmod(mode)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir.Name(), name)); err != nil {
		return err
	}
	return dir.Sync()
}

func privateDir(path string) (*os.File, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("absolute state path required")
	}
	if err := os.MkdirAll(path, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return nil, errors.New("supervisor directory must be private and owned by service account")
	}
	d, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if syscall.Flock(int(d.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		d.Close()
		return nil, errors.New("supervisor already running")
	}
	return d, nil
}

func openState(path string) (*stateStore, checkpoint, error) {
	dir, err := privateDir(path)
	if err != nil {
		return nil, checkpoint{}, err
	}
	db := &stateStore{dir: dir}
	state, err := db.load()
	if err != nil {
		dir.Close()
		return nil, checkpoint{}, err
	}
	return db, state, nil
}
func (s *stateStore) load() (checkpoint, error) {
	var state checkpoint
	data, err := os.ReadFile(filepath.Join(s.dir.Name(), "current.enc"))
	fresh := os.IsNotExist(err)
	if err != nil && !fresh {
		return state, err
	}
	for _, name := range []string{"vault.key", "user.key"} {
		b, err := os.ReadFile(filepath.Join(s.dir.Name(), name))
		if os.IsNotExist(err) && fresh {
			var raw [32]byte
			rand.Read(raw[:])
			b = []byte(hex.EncodeToString(raw[:]))
			err = persist(s.dir, name, b, 0600)
		}
		if err != nil {
			return state, errors.New("cannot load supervisor keys")
		}
		if name == "user.key" {
			// The meter keys HMACs with the trimmed file text (never the
			// decoded value), so keep exactly those bytes.
			b = []byte(strings.TrimSpace(string(b)))
		}
		key, err := hex.DecodeString(string(b))
		if err != nil || len(key) != 32 {
			return state, errors.New("invalid supervisor keys")
		}
		if name == "vault.key" {
			block, err := aes.NewCipher(key)
			if err != nil {
				return state, err
			}
			s.vault, err = cipher.NewGCMWithRandomNonce(block)
			if err != nil {
				return state, err
			}
		} else {
			s.userKey = b
		}
	}
	if fresh {
		return state, nil
	}
	decoded, err := s.vault.Open(nil, nil, data, []byte("nexus-supervisor-v1"))
	if err != nil || json.Unmarshal(decoded, &state) != nil {
		return checkpoint{}, errors.New("cannot authenticate saved configuration")
	}
	return state, nil
}
func (s *stateStore) save(state checkpoint) error {
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	data := s.vault.Seal(nil, nil, raw, []byte("nexus-supervisor-v1"))
	return persist(s.dir, "current.enc", data, 0600)
}
func fingerprint(text string) string {
	if text == "" {
		return ""
	}
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

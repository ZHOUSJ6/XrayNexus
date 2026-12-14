// Package release verifies an operator-pinned Ed25519 feed. It only replaces
// a locally chosen path; manifests cannot choose destinations or run commands.
package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type Manifest struct {
	Channel       string    `json:"channel"`
	Component     string    `json:"component"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	Version       string    `json:"version"`
	Sequence      int64     `json:"sequence"`
	Expires       time.Time `json:"expires"`
	Size          int64     `json:"size"`
	Digest        string    `json:"sha256"`
	File          string    `json:"file"`
	Compatibility int       `json:"compatibility"`
}
type Feed struct {
	URL                string
	Key                ed25519.PublicKey
	Channel, Component string
	Client             *http.Client
}

var safe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (f Feed) fetch(ctx context.Context, addr string, limit int64) ([]byte, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("expected HTTPS feed URL")
	}
	req, err := http.NewRequestWithContext(ctx, "GET", addr, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 90 * time.Second}
	if f.Client != nil {
		client.Transport = f.Client.Transport
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("fetch failed")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.ContentLength > limit {
		return nil, errors.New("unexpected download response")
	}
	payload, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(payload)) > limit {
		return nil, errors.New("size limit exceeded")
	}
	return payload, nil
}

func (f Feed) Check(ctx context.Context) (Manifest, error) {
	var m Manifest
	switch f.Component {
	case "node", "core", "central", "geosite", "locations":
	default:
		return m, errors.New("unsupported component")
	}
	if f.Channel != "stable" && f.Channel != "preview" {
		return m, errors.New("invalid release channel")
	}
	raw, err := f.fetch(ctx, f.URL, 32768)
	if err != nil {
		return m, err
	}
	encoded, err := f.fetch(ctx, f.URL+".sig", 512)
	if err != nil {
		return m, err
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil || len(f.Key) != ed25519.PublicKeySize || !ed25519.Verify(f.Key, raw, sig) {
		return m, errors.New("invalid update signature")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&m) != nil || dec.Decode(new(any)) != io.EOF || m.Channel != f.Channel || m.Component != f.Component ||
		m.OS != "linux" || m.Arch != runtime.GOARCH || m.Compatibility != 1 || m.Sequence <= 0 || !m.Expires.After(time.Now()) ||
		m.Size <= 0 || m.Size > 128<<20 || len(m.Digest) != 64 || !safe.MatchString(m.File) || !safe.MatchString(m.Version) {
		return Manifest{}, errors.New("incompatible or expired update")
	}
	if digest, err := hex.DecodeString(m.Digest); err != nil || hex.EncodeToString(digest) != m.Digest {
		return Manifest{}, errors.New("invalid digest")
	}
	return m, nil
}

// Recovery reports an interrupted update recorded beside target without
// touching it: the returned phase is staged or activated, and an empty
// manifest means no pending intent exists. Unverified recovery intent is
// never cleared here; apply resolves it through the re-entrant paths above.
func Recovery(target string) (Manifest, string, error) {
	raw, err := os.ReadFile(target + ".pending")
	if os.IsNotExist(err) {
		return Manifest{}, "", nil
	}
	if err != nil {
		return Manifest{}, "", err
	}
	var candidate pendingUpdate
	if json.Unmarshal(raw, &candidate) != nil || candidate.Sequence < 1 ||
		(candidate.Phase != phaseStaged && candidate.Phase != phaseActivated) {
		return Manifest{}, "", errors.New("unreadable pending update, resolve manually")
	}
	return candidate.Manifest, candidate.Phase, nil
}

func writeFile(dir *os.File, name string, payload []byte, mode os.FileMode) error {
	temp, err := os.CreateTemp(dir.Name(), ".nexus-stage-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if _, err = temp.Write(payload); err == nil {
		err = temp.Chmod(mode)
	}
	if err == nil {
		err = temp.Sync()
	}
	if e := temp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if err = os.Rename(temp.Name(), filepath.Join(dir.Name(), name)); err != nil {
		return err
	}
	return dir.Sync()
}

// pendingUpdate records the interrupted-update intent beside the artifact.
// phaseStaged means the new artifact replaced the target but activation is
// unconfirmed, so recovery must return the trusted previous artifact.
// phaseActivated means the health probe passed; recovery re-verifies instead
// of discarding the update, and only then commits the version state.
type pendingUpdate struct {
	Manifest
	Phase string `json:"phase"`
	// PreviousDigest pins the replaced artifact's SHA-256 so recovery can
	// verify the rollback even when the version state carries no digest yet
	// (first-ever upgrade or a .version without sha256).
	PreviousDigest string `json:"previous_sha256,omitempty"`
}

const (
	phaseStaged    = "staged"
	phaseActivated = "activated"
)

// Apply invokes a local health probe only after signature, digest, rollback
// copy and durable intent. Every step is crash-safe: the pending file names
// the phase, the trusted previous artifact and its manifest stay in place,
// rollback re-enters cleanly after a crash at any point, repeated runs
// refuse downgrades, and nothing outside the operator-chosen target and its
// derived state files is ever overwritten.
func (f Feed) Apply(ctx context.Context, target string, activate func() error) (Manifest, error) {
	var zero Manifest
	if !filepath.IsAbs(target) || activate == nil {
		return zero, errors.New("absolute destination and health check required")
	}
	dirPath := filepath.Dir(target)
	if info, err := os.Lstat(dirPath); err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return zero, errors.New("protected destination directory required")
	}
	dir, err := os.Open(dirPath)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return zero, errors.New("update already in progress")
	}
	st, err := os.Lstat(target)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return zero, errors.New("expected existing regular, protected artifact")
	}
	name := filepath.Base(target)
	pending := target + ".pending"
	backup := target + ".previous"
	state := target + ".version"
	var previous Manifest
	if data, err := os.ReadFile(state); err == nil {
		if json.Unmarshal(data, &previous) != nil || previous.Component != f.Component || previous.Sequence < 1 {
			return zero, errors.New("invalid local version state")
		}
	} else if !os.IsNotExist(err) {
		return zero, err
	}
	digest := func(path string) (string, error) {
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer file.Close()
		h := sha256.New()
		if _, err = io.Copy(h, file); err != nil {
			return "", err
		}
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	// restore returns the trusted artifact to the target and clears the
	// pending intent only after the health probe passes on it, so a crash
	// mid-restore keeps the intent alive: the next run still re-enters
	// recovery, verifies the trusted bytes against the recorded digest (the
	// version state, else the pending record's previous artifact digest)
	// before anything is removed, and converges instead of skipping recovery.
	restore := func(fallbackDigest string) error {
		trusted := backup
		if _, err := os.Lstat(backup); err != nil {
			if !os.IsNotExist(err) {
				return err
			}
			trusted = target
		}
		expected := previous.Digest
		if expected == "" {
			expected = fallbackDigest
		}
		if expected != "" {
			sum, err := digest(trusted)
			if err != nil {
				return err
			}
			if sum != expected {
				return errors.New("trusted previous artifact does not match its recorded digest")
			}
		}
		if trusted == backup {
			if err := os.Rename(backup, target); err != nil {
				return err
			}
			if err := dir.Sync(); err != nil {
				return err
			}
		}
		if err := activate(); err != nil {
			return err
		}
		if err := os.Remove(pending); err != nil && !os.IsNotExist(err) {
			return err
		}
		return dir.Sync()
	}
	if raw, err := os.ReadFile(pending); err == nil {
		var candidate pendingUpdate
		valid := json.Unmarshal(raw, &candidate) == nil && candidate.Component == f.Component &&
			candidate.Sequence >= 1 && len(candidate.Digest) == 64 &&
			(candidate.Phase == phaseStaged || candidate.Phase == phaseActivated)
		if !valid {
			return zero, errors.New("unreadable pending update, resolve manually")
		}
		if previous.Sequence == candidate.Sequence {
			if candidate.Digest != previous.Digest {
				return zero, errors.New("conflicting pending and version state, resolve manually")
			}
			sum, err := digest(target)
			if err != nil {
				return zero, err
			}
			if sum != candidate.Digest {
				return zero, errors.New("installed artifact does not match its recorded version, resolve manually")
			}
			if err := os.Remove(pending); err != nil {
				return zero, err
			}
			if err := dir.Sync(); err != nil {
				return zero, err
			}
		} else if candidate.Phase == phaseActivated {
			// The health probe had confirmed this update before the crash.
			// Re-verify rather than discarding a healthy artifact, then
			// commit the version state only after the probe passes again.
			if err = activate(); err != nil {
				if e := restore(candidate.PreviousDigest); e != nil {
					return zero, fmt.Errorf("activated update recovery failed: %w", e)
				}
				return zero, errors.New("activated update no longer healthy, restored previous artifact")
			}
			committed, err := json.Marshal(candidate.Manifest)
			if err != nil {
				return zero, err
			}
			if err = writeFile(dir, name+".version", committed, 0600); err != nil {
				return zero, err
			}
			previous = candidate.Manifest
			if err = os.Remove(pending); err != nil {
				return zero, err
			}
			if err = dir.Sync(); err != nil {
				return zero, err
			}
		} else {
			if err := restore(candidate.PreviousDigest); err != nil {
				return zero, fmt.Errorf("interrupted update recovery failed: %w", err)
			}
			return zero, errors.New("previous artifact restored after interrupted update, check again")
		}
	} else if !os.IsNotExist(err) {
		return zero, err
	}
	m, err := f.Check(ctx)
	if err != nil {
		return zero, err
	}
	if m.Sequence <= previous.Sequence {
		return zero, errors.New("version not newer than installed sequence")
	}
	u, _ := url.Parse(f.URL)
	payload, err := f.fetch(ctx, u.ResolveReference(&url.URL{Path: m.File}).String(), m.Size)
	if err != nil {
		return zero, err
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != m.Digest || int64(len(payload)) != m.Size {
		return zero, errors.New("artifact digest or size mismatch")
	}
	if m.Component == "core" && !bytes.Contains(payload, []byte("NEXUS_METER_SOCKET")) {
		return zero, errors.New("core does not expose metering")
	}
	// A crash between the link and its rename leaves the staging name behind;
	// clear it so this run is re-enterable instead of failing on EEXIST.
	if err = os.Remove(backup + ".new"); err != nil && !os.IsNotExist(err) {
		return zero, err
	}
	if err = os.Link(target, backup+".new"); err != nil {
		return zero, err
	}
	defer os.Remove(backup + ".new")
	if err = os.Rename(backup+".new", backup); err != nil {
		return zero, err
	}
	// The backup now pins the artifact being replaced; record its digest in
	// the pending intent so recovery can verify the rollback even when the
	// version state has no digest yet (first-ever upgrade).
	oldDigest, err := digest(target)
	if err != nil {
		return zero, err
	}
	saved, err := json.Marshal(m)
	if err != nil {
		return zero, err
	}
	stagedSaved, err := json.Marshal(pendingUpdate{Manifest: m, Phase: phaseStaged, PreviousDigest: oldDigest})
	if err != nil {
		return zero, err
	}
	activatedSaved, err := json.Marshal(pendingUpdate{Manifest: m, Phase: phaseActivated, PreviousDigest: oldDigest})
	if err != nil {
		return zero, err
	}
	if err = writeFile(dir, name+".pending", stagedSaved, 0600); err != nil {
		return zero, err
	}
	if err = writeFile(dir, name, payload, st.Mode().Perm()); err == nil {
		err = activate()
	}
	if err == nil {
		// Record the confirmed activation before committing the version, so
		// a crash in between re-verifies the update instead of discarding it.
		if err = writeFile(dir, name+".pending", activatedSaved, 0600); err == nil {
			err = writeFile(dir, name+".version", saved, 0600)
		}
	}
	if err != nil {
		if e := restore(oldDigest); e != nil {
			return zero, fmt.Errorf("activation failed, rollback also failed: %w", e)
		}
		return zero, errors.New("activation failed, restored previous artifact")
	}
	if err = os.Remove(pending); err != nil {
		return m, err
	}
	return m, dir.Sync()
}

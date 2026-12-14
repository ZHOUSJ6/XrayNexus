package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestSignedUpdate(t *testing.T) {
	pub, secret, _ := ed25519.GenerateKey(rand.Reader)
	artifact := []byte("next version")
	hash := sha256.Sum256(artifact)
	m := Manifest{Channel: "preview", Component: "node", OS: "linux", Arch: runtime.GOARCH, Version: "0.2.0-preview.2", Sequence: 2, Expires: time.Now().Add(time.Hour), Size: int64(len(artifact)), Digest: hex.EncodeToString(hash[:]), File: "app", Compatibility: 1}
	for _, tc := range []string{"bad signature", "bad bytes", "downgrade", "expired", "bad arch", "path escape", "activation fails", "interrupted", "interrupted recovery", "pass"} {
		t.Run(tc, func(t *testing.T) {
			test := m
			switch tc {
			case "expired":
				test.Expires = time.Now().Add(-time.Hour)
			case "bad arch":
				test.Arch = "other"
			case "path escape":
				test.File = "../bin"
			case "downgrade":
				test.Sequence = 1
			}
			data, _ := json.Marshal(test)
			sig := ed25519.Sign(secret, data)
			if tc == "bad signature" {
				sig[0] ^= 1
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/feed":
					w.Write(data)
				case "/feed.sig":
					w.Write([]byte(base64.StdEncoding.EncodeToString(sig)))
				case "/app":
					if tc == "bad bytes" {
						w.Write([]byte("wrong digest"))
					} else {
						w.Write(artifact)
					}
				default:
					http.NotFound(w, r)
				}
			}))
			defer server.Close()
			path := filepath.Join(t.TempDir(), "node")
			os.WriteFile(path, []byte("original"), 0700)
			os.WriteFile(path+".version", []byte(`{"component":"node","sequence":1}`), 0600)
			attempts := 0
			activate := func() error {
				attempts++
				if tc == "activation fails" && attempts == 1 {
					return errors.New("unhealthy")
				}
				return nil
			}
			feed := Feed{URL: server.URL + "/feed", Key: pub, Channel: "preview", Component: "node", Client: server.Client()}
			if tc == "interrupted" || tc == "interrupted recovery" {
				// Simulate losing execution immediately after the durable rename.
				// Recovery must work without any further requests to the feed.
				crash := func() {
					t.Helper()
					defer func() {
						if recover() != "power off" {
							t.Fatal("no interrupted activation")
						}
					}()
					_, _ = feed.Apply(t.Context(), path, func() error { panic("power off") })
				}
				crash()
				server.Close()
				if tc == "interrupted recovery" {
					crash()
				}
				_, err := feed.Apply(t.Context(), path, activate)
				data, _ := os.ReadFile(path)
				if err == nil || string(data) != "original" || attempts != 1 {
					t.Fatal("recovery should verify prior artifact exactly once", err, attempts)
				}
				if _, err := os.Stat(path + ".pending"); !os.IsNotExist(err) {
					t.Fatal("restored update not finalized")
				}
				metadata, err := os.ReadFile(path + ".version")
				var old Manifest
				if err != nil || json.Unmarshal(metadata, &old) != nil || old.Sequence != 1 {
					t.Fatal("rollback left mismatched metadata", err)
				}
				return
			}
			_, err := feed.Apply(t.Context(), path, activate)
			installed, _ := os.ReadFile(path)
			if tc == "pass" {
				if err != nil || string(installed) != string(artifact) || attempts != 1 {
					t.Fatal(err, attempts)
				}
				if _, err = feed.Apply(t.Context(), path, activate); err == nil {
					t.Fatal("replay")
				}
			} else {
				if err == nil || string(installed) != "original" {
					t.Fatal(err, string(installed))
				}
				if tc == "activation fails" && attempts != 2 || tc != "activation fails" && attempts != 0 {
					t.Fatal("incorrect activation count")
				}
			}
		})
	}
}

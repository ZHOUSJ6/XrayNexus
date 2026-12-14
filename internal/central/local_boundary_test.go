//go:build standalone

package central

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestStandalonePrivateState(t *testing.T) {
	for _, name := range []string{"nexus.db", "nexus.db-wal", "nexus.db-shm", "nexus.db-journal", "node-id"} {
		for _, hard := range []bool{false, true} {
			dir := t.TempDir()
			state := filepath.Join(dir, "private")
			original := filepath.Join(dir, "untouched")
			if err := os.Mkdir(state, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(original, nil, 0600); err != nil {
				t.Fatal(err)
			}
			link := os.Symlink
			if hard {
				link = os.Link
			}
			if err := link(original, filepath.Join(state, name)); err != nil {
				t.Fatal(err)
			}
			var key [32]byte
			rand.Read(key[:])
			opt := LocalServerOptions{
				State: state, Files: fstest.MapFS{}, Version: "test",
				AdminPassword: randomKey(), ConfigKey: hex.EncodeToString(key[:]),
				NodeToken: "nx_" + randomKey(), ControlToken: "nc_" + randomKey(),
			}
			srv, err := NewLocalServer(t.Context(), opt)
			if err == nil {
				srv.Close()
				t.Errorf("%s hard=%t accepted linked state", name, hard)
			}
			if st, err := os.Stat(original); err != nil || st.Size() != 0 {
				t.Fatal("modified unrelated file", name)
			}
		}
	}
}

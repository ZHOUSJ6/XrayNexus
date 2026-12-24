package supervisor

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xraynexus/internal/meter"
)

func TestDirectoryRefreshAndPolicy(t *testing.T) {
	m := &Manager{db: &stateStore{userKey: []byte(strings.Repeat("1", 64))}}
	m.settings.Directory = t.TempDir()
	m.saved.Active.Text = `{"inbounds":[{"protocol":"vless","tag":"in","settings":{"clients":[{"id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}]}}]}`
	path := filepath.Join(m.settings.Directory, "access.json")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	i := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i++
		var report Report
		if err := json.NewDecoder(r.Body).Decode(&report); err != nil {
			t.Error(err)
		}
		cached := i == 2 || i == 3
		if (len(report.Clients) == 0) != cached || (r.Header.Get("X-Nexus-Directory") == "cached") != cached {
			t.Errorf("report %d clients=%d", i, len(report.Clients))
		}
		if (r.Header.Get("X-Nexus-Policy") == (meter.Policy{}).Hash()) != (i < 4) {
			t.Error("policy persisted check", i)
		}
		if i == 3 {
			w.WriteHeader(409)
			return
		}
		w.Header().Set("X-Nexus-Directory", "stored")
		w.WriteHeader(204)
	}))
	defer server.Close()
	for step := 1; step <= 6; step++ {
		switch step {
		case 4:
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
		case 5:
			m.refreshDirectory = time.Now().Add(-time.Second)
		case 6:
			m.saved.Active.Text = strings.Replace(m.saved.Active.Text, `"in"`, `"changed"`, 1)
		}
		_, err := m.exchange(t.Context(), server.Client(), server.URL, "token")
		if (err != nil) != (step == 3) {
			t.Fatal(step, err)
		}
	}
}

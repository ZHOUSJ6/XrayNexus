//go:build standalone

package central

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
)

func TestStandaloneSession(t *testing.T) {
	state := t.TempDir()
	if err := os.Chmod(state, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	rand.Read(key[:])
	opt := LocalServerOptions{
		State: state,
		Files: fstest.MapFS{
			"index.html":                     {Data: []byte("fixture")},
			"mark.svg":                       {Data: []byte("<svg/>")},
			"assets/index-12345678.js":       {Data: []byte("login")},
			"assets/chunk-Workspace-1234.js": {Data: []byte("authed")},
		},
		Version:       "test",
		AdminPassword: "test-only-secret",
		ConfigKey:     hex.EncodeToString(key[:]),
		NodeToken:     "nx_" + randomKey(),
		ControlToken:  "nc_" + randomKey(),
	}
	server, err := NewLocalServer(t.Context(), opt)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	handler := server.Handler()
	getAsset := func(path string, session *http.Cookie, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "http://127.0.0.1"+path, nil)
		if session != nil {
			r.AddCookie(session)
		}
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(path, w.Code, want)
		}
	}
	getAsset("/", nil, 200)
	getAsset("/assets/index-12345678.js", nil, 200)
	getAsset("/assets/chunk-Workspace-1234.js", nil, 404)
	getAsset("/mark.svg", nil, 404)
	request := func(method, path, body string, session *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, "http://127.0.0.1/api/v1/"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Nexus-Request", "console")
		if session != nil {
			r.AddCookie(session)
		}
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(path, w.Code, want)
		}
		return w
	}
	request("GET", "overview", "", nil, 401)
	request("POST", "login", `{"password":"invalid"}`, nil, 401)
	w := request("POST", "login", `{"password":"test-only-secret"}`, nil, 200)
	cookie := w.Result().Cookies()[0]
	if !cookie.HttpOnly || cookie.SameSite != http.SameSiteStrictMode || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("unsafe local login")
	}
	getAsset("/assets/chunk-Workspace-1234.js", cookie, 200)
	getAsset("/mark.svg", cookie, 200)
	request("GET", "nodes/"+uuid.NewString()+"/configs", "", cookie, 404)
	request("GET", "nodes/"+server.node.String()+"/configs", "", cookie, 200)
	request("POST", "logout", "{}", cookie, 204)
	getAsset("/assets/chunk-Workspace-1234.js", cookie, 404)
	getAsset("/mark.svg", cookie, 404)
	request("GET", "overview", "", cookie, 401)
	for _, key := range []string{"node-id", "nexus.db"} {
		st, err := os.Lstat(filepath.Join(state, key))
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
			t.Fatal("unsafe local file", key, err)
		}
	}
	for _, item := range []struct {
		pragma string
		expect int
	}{{"synchronous", 2}, {"foreign_keys", 1}} {
		var value int
		if err := server.db.QueryRow("PRAGMA " + item.pragma).Scan(&value); err != nil || value != item.expect {
			t.Fatal(item.pragma, value, err)
		}
	}
}

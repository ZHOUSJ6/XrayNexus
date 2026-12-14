package central

import (
	"bytes"
	"github.com/google/uuid"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

func TestConsole(t *testing.T) {
	files := fstest.MapFS{
		"index.html":                     {Data: []byte("<title>登录</title>")},
		"mark.svg":                       {Data: []byte("<svg/>")},
		"assets/index-12345678.js":       {Data: []byte("console.log('login')")},
		"assets/chunk-Workspace-1234.js": {Data: []byte("console.log('authed')")},
	}
	h := Handler(nil, files, "test", "correct-password", true, nil, PanelAccess{}, nil, nil)
	get := func(path string, cookie *http.Cookie, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "https://test.invalid"+path, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("GET %s got %d want %d", path, w.Code, want)
		}
	}
	get("/", nil, 200)
	get("/assets/index-12345678.js", nil, 200)
	get("/assets/chunk-Workspace-1234.js", nil, 404)
	get("/mark.svg", nil, 404)
	do := func(path, body, origin string, cookie *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", "https://test.invalid/api/v1/"+path, bytes.NewBufferString(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Nexus-Request", "console")
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", path, w.Code, want)
		}
		return w
	}
	const login = `{"password":"correct-password"}`
	do("login", login, "https://other.invalid", nil, 403)
	do("login", login+"{}", "", nil, 400)
	do("login", `{"password":"wrong"}`, "", nil, 401)
	do("nodes", "{}", "", nil, 401)
	do("reports", "{}", "", nil, 401)
	w := do("login", login, "https://test.invalid", nil, 200)
	c := w.Result().Cookies()[0]
	if !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge <= 0 {
		t.Fatal("unsafe session cookie")
	}
	get("/assets/chunk-Workspace-1234.js", c, 200)
	get("/mark.svg", c, 200)
	do("nodes", `{"name":" "}`, "", c, 400)
	do("logout", "{}", "", c, 204)
	get("/assets/chunk-Workspace-1234.js", c, 404)
	get("/mark.svg", c, 404)
	do("nodes", "{}", "", c, 401)
	for i := 0; i < 8; i++ {
		do("login", `{"password":"no"}`, "", nil, 401)
	}
	do("login", login, "", nil, 429)
}

func TestReportValidation(t *testing.T) {
	id := uuid.New()
	for _, r := range []Report{{}, {ID: id, Up: -1}, {ID: id, Down: -1}, {ID: id, Active: -1}, {ID: id, Up: 1 << 51}, {ID: id, Active: 10000001}} {
		if r.valid() {
			t.Fatal("out-of-range report accepted")
		}
	}
	if !(Report{ID: id}).valid() {
		t.Fatal("empty heartbeat rejected")
	}
}

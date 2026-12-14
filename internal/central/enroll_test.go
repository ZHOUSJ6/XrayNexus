package central

import (
	"bytes"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestInstallOriginValidation(t *testing.T) {
	t.Setenv("NEXUS_INSTALL_REPO", "")
	t.Setenv("NEXUS_INSTALL_REF", "")
	if repo, ref := installOrigin(); repo != defaultInstallRepo || ref != defaultInstallRef {
		t.Fatalf("defaults got %q %q", repo, ref)
	}

	t.Setenv("NEXUS_INSTALL_REPO", "acme-org/xray_nexus.fork")
	t.Setenv("NEXUS_INSTALL_REF", "release/v1.2.0")
	if repo, ref := installOrigin(); repo != "acme-org/xray_nexus.fork" || ref != "release/v1.2.0" {
		t.Fatalf("valid env got %q %q", repo, ref)
	}

	for _, bad := range []string{"onlyone", "a/b/c", "a/b;rm -rf /", "a/'b", "/repo", "owner/"} {
		if validInstallRepo(bad) {
			t.Fatalf("accepted invalid repo %q", bad)
		}
	}
	for _, bad := range []string{"", "/main", "main/", "a..b", "main;id", "main'x"} {
		if validInstallRef(bad) {
			t.Fatalf("accepted invalid ref %q", bad)
		}
	}
}

func TestCleanNodeName(t *testing.T) {
	cases := []struct {
		in   string
		max  int
		want string
	}{
		{"  tokyo\t\n-01  ", 48, "tokyo-01"},
		{"  tokyo   01  ", 48, "tokyo 01"},
		{"节点\x00\x1b名称   A", 48, "节点名称 A"},
		{"一二三四五六", 4, "一二三四"},
		{"   \t\r\n  ", 48, ""},
	}
	for _, tc := range cases {
		if got := cleanNodeName(tc.in, tc.max); got != tc.want {
			t.Fatalf("cleanNodeName(%q, %d) = %q, want %q", tc.in, tc.max, got, tc.want)
		}
	}
}

func TestEnrollEndpointGuardsAndStealth(t *testing.T) {
	panel, err := NewPanelAccess("10.0.0.1/32", "")
	if err != nil {
		t.Fatal(err)
	}
	h := Handler(nil, fstest.MapFS{"index.html": {Data: []byte("<title>登录</title>")}}, "test", "secret-pass", true, nil, panel, nil, nil)

	// Panel management endpoint from non-allowlisted IP must be blocked (403).
	r := httptest.NewRequest("GET", "https://test.invalid/api/v1/enrollments", nil)
	r.RemoteAddr = "203.0.113.5:43210"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("GET /api/v1/enrollments outside allowlist got %d want 403", w.Code)
	}

	// Panel management endpoint from allowlisted IP without session must be 401.
	r = httptest.NewRequest("GET", "https://test.invalid/api/v1/enrollments", nil)
	r.RemoteAddr = "10.0.0.1:43210"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatalf("GET /api/v1/enrollments unauthenticated got %d want 401", w.Code)
	}

	// Machine endpoint POST /api/v2/enroll bypasses panel allowlist & CSRF header,
	// rejects invalid keys with stealth neutral wording, and enforces rate limit.
	for i := 0; i < 8; i++ {
		req := httptest.NewRequest("POST", "https://test.invalid/api/v2/enroll", bytes.NewBufferString(`{"hostname":"vps-01"}`))
		req.RemoteAddr = "203.0.113.9:51000"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer ne_invalid")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 401 {
			t.Fatalf("attempt %d got %d want 401", i+1, rec.Code)
		}
		body := strings.ToLower(rec.Body.String())
		for _, leak := range []string{"xray", "nexus", "代理", "节点", "enroll"} {
			if strings.Contains(body, leak) {
				t.Fatalf("stealth leak %q in %q", leak, body)
			}
		}
	}

	// 9th attempt from same IP hits 429 rate limit with neutral wording.
	req := httptest.NewRequest("POST", "https://test.invalid/api/v2/enroll", bytes.NewBufferString(`{"hostname":"vps-01"}`))
	req.RemoteAddr = "203.0.113.9:51000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer ne_invalid")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 429 {
		t.Fatalf("rate limit got %d want 429", rec.Code)
	}
}

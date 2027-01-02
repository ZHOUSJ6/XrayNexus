package central

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func TestMappedPrefixPolicy(t *testing.T) {
	// A mapped prefix can be rejected as invalid, or canonicalized to IPv4.
	p, err := NewPanelAccess("", "::ffff:192.0.2.0/120")
	if err == nil {
		if p.permits("192.0.2.1:1234") || p.permits("[::ffff:192.0.2.1]:1234") || !p.permits("192.0.3.1:1234") {
			t.Fatal("inconsistent IPv4 mapped policy")
		}
	}
}

func TestManagementRoutesRequireSession(t *testing.T) {
	h := Handler(nil, fstest.MapFS{}, "test", "unused-test-password", true, nil, PanelAccess{}, nil, nil)
	const node = "nodes/774bbd50-0391-46bb-96bf-c1891b8f32d0/"
	for _, endpoint := range []string{"users", "subscriptions", "overview", "analysis", "systems", "security", "classification", "geoip", "certificate", "alerts", "enrollments", "retention", "live", node + "configs", node + "subscriptions", node + "manager", node + "access"} {
		for _, verb := range []string{"GET", "HEAD"} {
			r := httptest.NewRequest(verb, "https://panel.test/api/v1/"+endpoint, nil)
			r.AddCookie(&http.Cookie{Name: "nexus_session", Value: "expired-fixture"})
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("X-Frame-Options") != "DENY" {
				t.Errorf("%s %s status %d or missing security headers", verb, endpoint, w.Code)
			}
		}
	}
	for _, endpoint := range []string{"users", "subscriptions", "keygen", "logout", "nodes", "security", "enrollments", "alerts", "certificate", "classification", "geoip", "retention", node + "configs", node + "subscriptions", node + "manager", node + "access", node + "disconnect", node + "plan", node + "fleet", node + "rotate", node + "revoke", node + "delete"} {
		for _, tc := range []struct {
			origin, header, mime string
			want                 int
		}{
			{"https://panel.test", "console", "application/json", 401},
			{"https://outside.test", "console", "application/json", 403},
			{"https://panel.test", "", "application/json", 403},
			{"https://panel.test", "console", "text/plain", 415},
		} {
			r := httptest.NewRequest("POST", "https://panel.test/api/v1/"+endpoint, strings.NewReader("{}"))
			r.Header.Set("Origin", tc.origin)
			r.Header.Set("Content-Type", tc.mime)
			r.Header.Set("X-Nexus-Request", tc.header)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("X-Frame-Options") != "DENY" || w.Header().Get("Content-Security-Policy") == "" {
				t.Errorf("POST %s got %d want %d", endpoint, w.Code, tc.want)
			}
		}
	}
}

func TestEnrollmentAndLoginLimitsAreSeparate(t *testing.T) {
	h := Handler(nil, fstest.MapFS{}, "test", "test-only-secret", false, nil, PanelAccess{}, nil, nil)
	for i := 0; i <= 8; i++ {
		req := httptest.NewRequest("POST", "http://panel.test/api/v2/enroll", strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if (i < 8 && w.Code != 401) || (i == 8 && w.Code != 429) {
			t.Fatal("unexpected enrollment limiter", w.Code)
		}
	}
	r := httptest.NewRequest("POST", "http://panel.test/api/v1/login", strings.NewReader(`{"password":"wrong"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Nexus-Request", "console")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("enrollment exhausted the login limit", w.Code)
	}
}

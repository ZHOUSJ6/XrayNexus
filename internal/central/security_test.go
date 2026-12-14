package central

import (
	"testing"
	"time"
)

func TestTimeSteps(t *testing.T) {
	key := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		code string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		now := time.Unix(v.unix, 0)
		step := validStep(key, v.code, -1, now)
		if step != v.unix/30 || validStep(key, v.code, step, now) != -1 || validStep(key, v.code, -1, now.Add(2*time.Minute)) != -1 {
			t.Fatal("TOTP window or replay", v.unix)
		}
	}
}
func TestPanelAccess(t *testing.T) {
	p, err := NewPanelAccess("192.0.2.0/24,2001:db8::1", "192.0.2.33")
	if err != nil {
		t.Fatal(err)
	}
	for ip, want := range map[string]bool{"192.0.2.1:8080": true, "[2001:db8::1]:123": true, "[::ffff:192.0.2.33]:123": false, "10.0.0.1:123": false, "unknown": false} {
		if p.permits(ip) != want {
			t.Fatal(ip)
		}
	}
	if _, err := NewPanelAccess("192.0.2.1,invalid", ""); err == nil {
		t.Fatal("bad config")
	}
}

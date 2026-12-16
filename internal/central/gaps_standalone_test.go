//go:build standalone

package central

import (
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
	"time"
)

func TestStandaloneAnalysisExcludesWriteErrorGaps(t *testing.T) {
	state := filepath.Join(t.TempDir(), "private")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	var key [32]byte
	_, _ = rand.Read(key[:])
	srv, err := NewLocalServer(t.Context(), LocalServerOptions{
		State: state, Files: fstest.MapFS{}, Version: "test",
		AdminPassword: randomKey(), ConfigKey: hex.EncodeToString(key[:]),
		NodeToken: "nx_" + randomKey(), ControlToken: "nc_" + randomKey(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	base := time.Now().UTC().Truncate(time.Minute).Add(-time.Hour)
	window := func(start, end time.Time) filter {
		t.Helper()
		f, err := parseFilter(url.Values{
			"period": {"custom"},
			"start":  {start.Format(time.RFC3339)},
			"end":    {end.Format(time.RFC3339)},
		}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	insertGap := func(at time.Time, reason string) {
		t.Helper()
		if _, err := srv.db.ExecContext(t.Context(),
			`INSERT INTO traffic_gaps(node_id,observed_ms,reason,affected) VALUES(?,?,?,?)`,
			srv.node.String(), at.UnixMilli(), reason, 1); err != nil {
			t.Fatal(err)
		}
	}
	insertGap(base.Add(time.Minute), "write_error")
	insertGap(base.Add(5*time.Minute), "interrupted")

	res, err := srv.analyzeLocal(t.Context(), window(base, base.Add(10*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Gaps != 1 {
		t.Fatalf("gaps = %d, want 1 (write_error excluded, interrupted counted)", res.Gaps)
	}

	// A window holding only the write_error row counts nothing.
	res, err = srv.analyzeLocal(t.Context(), window(base, base.Add(2*time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	if res.Gaps != 0 {
		t.Fatalf("gaps = %d, want 0 for write_error-only window", res.Gaps)
	}
}

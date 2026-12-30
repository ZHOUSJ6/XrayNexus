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

func TestStandaloneTimezones(t *testing.T) {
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

	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	// Pick an hour bucket inside today in Asia/Shanghai: local 01:00 today
	// (= previous UTC day 17:00Z). It must land in the last bucket of 7d for
	// Asia/Shanghai and show up under local day/hour labels in analysis.
	now := time.Now().UTC()
	todayLocal := localDayStart(now, loc)
	sampleAt := todayLocal.Add(time.Hour).UTC()
	if sampleAt.After(now) {
		sampleAt = todayLocal.UTC()
	}
	bucketMs := sampleAt.Truncate(time.Hour).UnixMilli()
	if _, err := srv.db.ExecContext(t.Context(),
		`INSERT INTO traffic_node_hour(node_id,bucket_ms,uplink,downlink) VALUES(?,?,?,?)`,
		srv.node.String(), bucketMs, 123, 456); err != nil {
		t.Fatal(err)
	}
	minMs := sampleAt.Truncate(time.Minute).UnixMilli()
	if _, err := srv.db.ExecContext(t.Context(),
		`INSERT INTO traffic_minute(node_id,bucket_ms,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain,uplink,downlink,starts,first_ms,last_ms,rule_id,source_geo,target_geo)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		srv.node.String(), minMs, "127.0.0.2", "", "example.test", "", "in", "direct", "tcp", "", "", "", 0, 0, 123, 456, 1, minMs, minMs, "", "{}", "{}"); err != nil {
		t.Fatal(err)
	}

	snap, err := srv.localSnapshot(t.Context(), "7d", nil, loc)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Series) != 7 {
		t.Fatalf("series len = %d, want 7", len(snap.Series))
	}
	last := snap.Series[6]
	if !last.At.Equal(todayLocal.UTC()) || !last.Reported || last.Up != 246 || last.Down != 912 {
		t.Fatalf("7d last bucket = %+v, want at=%s up=246 down=912", last, todayLocal.UTC())
	}

	wantHour := sampleAt.In(loc).Format("2006-01-02 15:00")
	f, err := parseFilter(url.Values{"group": {"hour"}, "period": {"today"}, "tz": {"Asia/Shanghai"}, "f.hour": {wantHour}}, now)
	if err != nil {
		t.Fatal(err)
	}
	res, err := srv.analyzeLocal(t.Context(), f)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Rows) != 1 || res.Rows[0].Keys[0] != wantHour || res.Up != 246 || res.Down != 912 {
		t.Fatalf("local analysis = %+v, want key %q 246/912", res, wantHour)
	}

	sys, err := srv.readLocalSystems(t.Context(), now, loc)
	if err != nil {
		t.Fatal(err)
	}
	if len(sys) != 1 || sys[0].Today != 1158 || sys[0].Month != 1158 {
		t.Fatalf("local systems = %+v, want today=1158 month=1158", sys)
	}
}

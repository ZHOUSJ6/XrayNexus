//go:build standalone

package central

import (
	"fmt"
	"net/url"
	"strconv"
	"testing"
	"time"
)

func TestStandaloneRankingPages(t *testing.T) {
	s := newLocalFixture(t)
	now := time.Now().UTC().Truncate(time.Minute)
	at := now.Add(-time.Minute).UnixMilli()
	for i := 1; i <= 5; i++ {
		for _, user := range []string{localSubject, ""} {
			s.exec(`INSERT INTO traffic_minute(node_id,bucket_ms,source_ip,user_id,domain,target_ip,inbound,outbound,network,category,service,rule_version,partial,grain,uplink,downlink,starts,first_ms,last_ms,rule_id,source_geo,target_geo)
			 VALUES(?,?,'192.0.2.1',?,?,'','in','direct','tcp','','','',0,0,?,?,1,?,?,'','{}','{}')`,
				s.node.String(), at, user, fmt.Sprintf("site%d.test", i), i, 6-i, at, at)
		}
	}
	for _, offset := range []int{0, 2, 4, 6, 1441} {
		f, err := parseFilter(url.Values{
			"group": {"hour,domain,user_id"}, "q": {"site"}, "tz": {"Asia/Shanghai"},
			"f.node": {s.node.String()}, "limit": {"2"}, "offset": {strconv.Itoa(offset)}, "sort": {"up"},
		}, now)
		if err != nil {
			t.Fatal(err)
		}
		report, err := s.analyzeLocal(t.Context(), f)
		if err != nil {
			t.Fatal(err)
		}
		if report.Up != 30 || report.Down != 30 || report.Starts != 10 {
			t.Fatalf("offset %d changed totals: %+v", offset, report)
		}
		remaining := max(0, 5-offset-2)
		seen := map[string]int{}
		for _, row := range report.Rows {
			seen[row.Kind]++
			switch row.Kind {
			case "known", "unknown":
				want := 6 - offset - seen[row.Kind]
				if row.Keys[1] != fmt.Sprintf("site%d.test", want) || (row.Keys[2] == "") != (row.Kind == "unknown") || row.Share != float64(want)/30 {
					t.Fatalf("offset %d: wrong item %+v", offset, row)
				}
			case "other", "unknown_remainder":
				if len(row.Keys) != 0 || row.Remaining != int64(remaining) {
					t.Fatalf("offset %d: wrong remainder %+v", offset, row)
				}
			default:
				t.Fatalf("unexpected row %+v", row)
			}
		}
		items := min(2, max(0, 5-offset))
		if seen["known"] != items || seen["unknown"] != items || seen["other"] != min(1, remaining) || seen["unknown_remainder"] != min(1, remaining) {
			t.Fatalf("offset %d: wrong page size %v", offset, seen)
		}
	}
}

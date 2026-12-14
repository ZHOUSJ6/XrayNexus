package central

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xraynexus/internal/classify"
)

// backfillTestSet compiles the default suffix rules against a tiny offline
// GeoIP database (US 8.8.8.0/24, CN 1.0.1.0/24) so applyBackfill has real
// Locate and Match behavior to exercise.
func backfillTestSet(t *testing.T) *classify.Set {
	t.Helper()
	dat := buildGeoIPDat(t, map[string][]string{
		"CN": {"1.0.1.0/24"},
		"US": {"8.8.8.0/24"},
	})
	set, err := classify.Compile(classify.Defaults(), nil, dat)
	if err != nil {
		t.Fatal(err)
	}
	return set
}

// TestApplyBackfillFillsMissingGeoAndCategory covers the main historical gap:
// empty geolocations plus an empty category are all filled in one pass from
// the current set, including rule_version moving to the set's version and a
// non-normalized historical domain being matched anyway.
func TestApplyBackfillFillsMissingGeoAndCategory(t *testing.T) {
	cur := backfillTestSet(t)
	newCat, newSvc, newRuleID, newRuleVer, newSrc, newDst, geoHit, catHit := applyBackfill(
		cur, "8.8.8.8", "GitHub.COM.", "1.0.1.55", "", "", "", "v0", classify.Location{}, classify.Location{})
	if !geoHit || !catHit {
		t.Fatalf("geoHit=%v catHit=%v, want both true", geoHit, catHit)
	}
	if newCat != "开发与云" || newSvc != "GitHub" {
		t.Errorf("category/service = %q/%q, want 开发与云/GitHub", newCat, newSvc)
	}
	if newRuleID != "github.com" {
		t.Errorf("rule id = %q, want github.com", newRuleID)
	}
	if newRuleVer != cur.Version {
		t.Errorf("rule version = %q, want current %q", newRuleVer, cur.Version)
	}
	if newSrc.Country != "US" {
		t.Errorf("source geo = %+v, want US", newSrc)
	}
	if newDst.Country != "CN" {
		t.Errorf("target geo = %+v, want CN", newDst)
	}
}

// TestApplyBackfillKeepsExistingCategory locks in the never-overwrite rule: a
// row with an explicit category keeps its own category/service/rule id/version
// byte for byte, and the backfill only fills the missing geolocation.
func TestApplyBackfillKeepsExistingCategory(t *testing.T) {
	cur := backfillTestSet(t)
	dst := classify.Location{Country: "JP", ISP: "NTT"}
	newCat, newSvc, newRuleID, newRuleVer, newSrc, newDst, geoHit, catHit := applyBackfill(
		cur, "8.8.8.8", "github.com", "8.8.4.4", "自定义", "自定服务", "custom", "v-old", classify.Location{}, dst)
	if !geoHit || catHit {
		t.Fatalf("geoHit=%v catHit=%v, want geoHit true catHit false", geoHit, catHit)
	}
	if newCat != "自定义" || newSvc != "自定服务" || newRuleID != "custom" || newRuleVer != "v-old" {
		t.Errorf("classification changed: cat=%q svc=%q id=%q ver=%q", newCat, newSvc, newRuleID, newRuleVer)
	}
	if newSrc.Country != "US" {
		t.Errorf("source geo = %+v, want US", newSrc)
	}
	if newDst != dst {
		t.Errorf("target geo rewritten to %+v, want kept %+v", newDst, dst)
	}
}

// TestApplyBackfillSkipsCompleteRows proves a row that already carries its
// classification and both geolocations reports no hit and returns its inputs
// unchanged, so the batch loop never rewrites it.
func TestApplyBackfillSkipsCompleteRows(t *testing.T) {
	cur := backfillTestSet(t)
	src := classify.Location{Country: "US", ISP: "Google"}
	dst := classify.Location{Country: "CN", ASN: "AS4134"}
	newCat, newSvc, newRuleID, newRuleVer, newSrc, newDst, geoHit, catHit := applyBackfill(
		cur, "8.8.8.8", "github.com", "1.0.1.55", "自定义", "自定服务", "custom", "v-old", src, dst)
	if geoHit || catHit {
		t.Fatalf("geoHit=%v catHit=%v, want both false", geoHit, catHit)
	}
	if newCat != "自定义" || newSvc != "自定服务" || newRuleID != "custom" || newRuleVer != "v-old" {
		t.Errorf("classification changed: cat=%q svc=%q id=%q ver=%q", newCat, newSvc, newRuleID, newRuleVer)
	}
	if newSrc != src || newDst != dst {
		t.Errorf("geolocations changed: %+v %+v", newSrc, newDst)
	}
}

// TestApplyBackfillSkipsUnmatchableRows proves unknown domains and unknown
// addresses produce no hit either: those rows stay skipped so repeated runs
// converge instead of rewriting dead rows forever. A fully empty row makes no
// lookups at all for the same reason.
func TestApplyBackfillSkipsUnmatchableRows(t *testing.T) {
	cur := backfillTestSet(t)
	newCat, newSvc, newRuleID, newRuleVer, newSrc, newDst, geoHit, catHit := applyBackfill(
		cur, "9.9.9.9", "no-such-host.invalid", "203.0.113.77", "", "", "", "", classify.Location{}, classify.Location{})
	if geoHit || catHit {
		t.Fatalf("geoHit=%v catHit=%v, want both false", geoHit, catHit)
	}
	if newCat != "" || newSvc != "" || newRuleID != "" || newRuleVer != "" || newSrc != (classify.Location{}) || newDst != (classify.Location{}) {
		t.Errorf("outputs changed: cat=%q svc=%q id=%q ver=%q src=%+v dst=%+v", newCat, newSvc, newRuleID, newRuleVer, newSrc, newDst)
	}
	if _, _, _, _, _, _, geoHit, catHit := applyBackfill(cur, "", "", "", "", "", "", "", classify.Location{}, classify.Location{}); geoHit || catHit {
		t.Fatal("fully empty row reported a hit")
	}
}

// TestGeoIPBackfillRequiresConfirm walks the request-level guards that need no
// database: backfill without confirm is refused (also under a local mount,
// proving backfill bypasses the mount interception that save and update keep),
// an in-flight rule update defers it, and the local mount still blocks
// managed updates.
func TestGeoIPBackfillRequiresConfirm(t *testing.T) {
	post := func(rules *Rules, body string) *httptest.ResponseRecorder {
		s := &Server{rules: rules}
		rec := httptest.NewRecorder()
		s.geoip(rec, httptest.NewRequest(http.MethodPost, "/api/v1/geoip", strings.NewReader(body)))
		return rec
	}

	rec := post(&Rules{}, `{"action":"backfill"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "请确认后再补全历史记录") {
		t.Errorf("backfill without confirm: code=%d body=%s, want 400 confirm guard", rec.Code, rec.Body.String())
	}

	local := &Rules{geo: "/tmp/geoip.dat", sites: "/tmp/geosite.dat"}
	rec = post(local, `{"action":"backfill"}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "请确认后再补全历史记录") {
		t.Errorf("backfill without confirm under local mount: code=%d body=%s, want 400 confirm guard, not the mount refusal", rec.Code, rec.Body.String())
	}
	for _, action := range []string{`{"action":"save","interval_hours":24}`, `{"action":"update"}`} {
		rec = post(local, action)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "已挂载本地规则库，不支持托管更新") {
			t.Errorf("%s under local mount: code=%d body=%s, want 400 mount refusal", action, rec.Code, rec.Body.String())
		}
	}

	busy := &Rules{}
	busy.updating.Store(true)
	rec = post(busy, `{"action":"backfill","confirm":true}`)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "规则库正在更新") {
		t.Errorf("backfill during rule update: code=%d body=%s, want 409 busy", rec.Code, rec.Body.String())
	}
}

// TestRunBackfillUnavailable checks the guard path: without a database the
// run fails immediately with a recorded, error-only result and never claims a
// finished timestamp.
func TestRunBackfillUnavailable(t *testing.T) {
	r := &Rules{}
	res := r.runBackfill(context.Background())
	if res.Error == "" || res.Scanned != 0 || res.Updated != 0 {
		t.Fatalf("runBackfill without db = %+v, want empty counts and an error", res)
	}
	if res.FinishedAt != nil {
		t.Errorf("failed run set FinishedAt=%v, want nil", res.FinishedAt)
	}
	r.mu.Lock()
	stored := r.lastBackfill
	r.mu.Unlock()
	if stored == nil || stored.Error != res.Error {
		t.Errorf("lastBackfill = %+v, want the same error recorded", stored)
	}
}

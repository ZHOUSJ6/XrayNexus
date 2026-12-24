package central

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"xraynexus/internal/meter"
)

// The runner creates a new empty database in a networkless disposable container.
// It never accepts a URL, host or original service database name.
func TestDisposableLedger(t *testing.T) {
	name := os.Getenv("NEXUS_FIXTURE_DB")
	if !regexp.MustCompile("^nx_fixture_[a-f0-9]{16}$").MatchString(name) {
		t.Skip("requires scripts/test-pipeline.sh")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	db, err := pgxpool.New(ctx, "postgres://postgres@127.0.0.1/"+name+"?sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var empty bool
	if err = db.QueryRow(ctx, "SELECT to_regnamespace('control') IS NULL AND to_regnamespace('traffic') IS NULL").Scan(&empty); err != nil || !empty {
		t.Fatal("expected a fresh database", err)
	}
	if err = Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	rules, err := LoadRules(ctx, db, "", "")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{db: db, rules: rules}
	id := uuid.New()
	token, err := s.changeNode(ctx, id, "rollback", "create")
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(token))
	at := time.Now().UTC().UnixMilli()
	flow := meter.Sample{Labels: meter.Labels{User: "0123456789abcdef0123456789abcdef", Source: "2001:db8::1", Network: "tcp"}, ID: 1, Started: at - 20, Up: 23, Down: 911}
	b := meter.Batch{Epoch: "1123456789abcdef0123456789abcdef", At: at, Seq: 1, Flows: []meter.Sample{flow}}
	exec := func(q string) {
		t.Helper()
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	// Fail after writing facts, cursor and high-water epoch, immediately before commit.
	exec("ALTER TABLE traffic.batch_receipts ADD CONSTRAINT fixture_write_failure CHECK(false)")
	if _, err := s.storeBatch(ctx, digest, b); err == nil {
		t.Fatal("write failure was acknowledged")
	}
	for _, table := range []string{"epochs", "cursors", "batch_receipts", "subjects", "node_hour", "minute", "gaps"} {
		var rows int
		if err := db.QueryRow(ctx, "SELECT count(*) FROM traffic."+table).Scan(&rows); err != nil || rows != 0 {
			t.Fatal("transaction leaked into", table, err)
		}
	}
	exec("ALTER TABLE traffic.batch_receipts DROP CONSTRAINT fixture_write_failure")
	for _, duplicate := range []bool{false, true} {
		got, err := s.storeBatch(ctx, digest, b)
		if err != nil || got != duplicate {
			t.Fatal("after recovery", got, err)
		}
	}
	b.Seq++
	b.At++
	b.Flows[0].Ended = at + 1
	b.Flows[0].Down++
	if _, err := s.storeBatch(ctx, digest, b); err != nil {
		t.Fatal(err)
	}
	snap, err := s.snapshot(ctx, "24h", &id)
	if err != nil || len(snap.Nodes) != 1 || snap.Nodes[0].Active != 0 || snap.Nodes[0].Up != 23 || snap.Nodes[0].Down != 912 {
		t.Fatal("bad recovered totals", err)
	}
	b.Flows[0].Down++
	if _, err = s.storeBatch(ctx, digest, b); !errors.Is(err, errConflict) {
		t.Fatal("unexpected replay acceptance", err)
	}
	t.Run("delta receipt recovery and byte conservation", func(t *testing.T) {
		// Reuse the now-empty cursor after seq 2, then close the new flow by delta.
		first := meter.Batch{Epoch: b.Epoch, Seq: 3, At: at + 2, Flows: []meter.Sample{flow}}
		first.Flows[0].ID = 2
		if _, err := s.storeBatch(ctx, digest, first); err != nil {
			t.Fatal(err)
		}
		next := first
		next.Seq++
		next.At++
		next.Flows = append([]meter.Sample(nil), first.Flows...)
		next.Flows[0].Ended = next.At
		next.Flows[0].Down += 1234
		d, ok := meter.Difference(first, next)
		if !ok {
			t.Fatal("no delta")
		}
		send := func(status int) {
			body, _ := json.Marshal(d)
			req := httptest.NewRequest("POST", "/api/v2/batches", strings.NewReader(string(gzipFrame(t, body)))).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set(meter.DeltaHeader, meter.DeltaV1)
			req.Header.Set("Content-Encoding", "gzip")
			rec := httptest.NewRecorder()
			s.receive(rec, req)
			if rec.Code != status {
				t.Fatalf("got %d, want %d: %s", rec.Code, status, rec.Body.String())
			}
		}
		d.Digest[0] ^= 1
		send(409)
		d.Digest[0] ^= 1
		send(200)
		send(409)
		if dup, err := s.storeBatch(ctx, digest, next); err != nil || !dup {
			t.Fatal("full replay", dup, err)
		}
		got, err := s.snapshot(ctx, "24h", &id)
		if err != nil || got.Nodes[0].Active != 0 || got.Nodes[0].Up != 46 || got.Nodes[0].Down != 912+911+1234 {
			t.Fatal("wrong totals", err)
		}
	})
	t.Run("enrollment expiry while locked", func(t *testing.T) {
		server := &Server{db: db, limits: make(map[string]attempts)}
		key := "ne_" + randomKey()
		hash := sha256.Sum256([]byte(key))
		grant := uuid.New()
		if _, err := db.Exec(ctx, "INSERT INTO control.enrollments(id,expires_at,token_sha) VALUES ($1,clock_timestamp()+interval '700 milliseconds',$2)", grant, hash[:]); err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err = tx.Exec(ctx, "SELECT id FROM control.enrollments WHERE id=$1 FOR UPDATE", grant); err != nil {
			t.Fatal(err)
		}
		response := make(chan int, 1)
		go func() {
			req := httptest.NewRequest("POST", "http://localhost/api/v2/enroll", strings.NewReader("{}")).WithContext(ctx)
			req.Header.Set("Authorization", "Bearer "+key)
			rec := httptest.NewRecorder()
			server.enroll(rec, req)
			response <- rec.Code
		}()
		var waiting bool
		for range 50 {
			if err := db.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE '%control.enrollments%' AND xact_start < (SELECT expires_at FROM control.enrollments WHERE id=$1))", grant).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !waiting {
			t.Fatal("fixture did not reach row lock before expiry")
		}
		if _, err := tx.Exec(ctx, "SELECT pg_sleep(0.75)"); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := <-response; got != http.StatusUnauthorized {
			t.Fatalf("expired grant returned %d", got)
		}
		var used int
		if err := db.QueryRow(ctx, "SELECT used FROM control.enrollments WHERE id=$1", grant).Scan(&used); err != nil || used != 0 {
			t.Fatal("expired grant consumed")
		}
	})
	t.Run("auth atomicity", func(t *testing.T) {
		vault, err := openCipher(strings.Repeat("ab", 32))
		if err != nil {
			t.Fatal(err)
		}
		const password = "fixture-password"
		secret := []byte("01234567890123456789")
		sealed := vault.Seal(nil, nil, secret, otpLabel)
		if _, err = db.Exec(ctx, "UPDATE control.auth SET otp=$1", sealed); err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		s := &Server{db: db, vault: vault, salt: secret, password: derive(password, secret),
			loginSlots: make(chan struct{}, 2), limits: make(map[string]attempts),
			sessions: map[string]time.Time{"fixture": now.Add(time.Hour)}, recoveryAt: map[string]time.Time{"fixture": now.Add(-time.Second)}}
		disable := func(code string, want int) {
			t.Helper()
			payload, _ := json.Marshal(map[string]string{"action": "disable_totp", "password": password, "code": code})
			r := httptest.NewRequest("POST", "http://localhost/api/v1/security", strings.NewReader(string(payload))).WithContext(ctx)
			r.AddCookie(&http.Cookie{Name: "nexus_session", Value: "fixture"})
			w := httptest.NewRecorder()
			s.auth(s.security)(w, r)
			if w.Code != want {
				t.Fatalf("disable: status %d want %d", w.Code, want)
			}
		}
		disable("", 400)
		exec("ALTER TABLE control.security_events ADD CONSTRAINT fixture_no_audit CHECK(false) NOT VALID")
		disable(totp(secret, time.Now().Unix()/30), 503)
		var enabled bool
		if err = db.QueryRow(ctx, "SELECT otp IS NOT NULL FROM control.auth").Scan(&enabled); err != nil || !enabled {
			t.Fatal("failed audit must leave TOTP enabled")
		}
		exec("ALTER TABLE control.security_events DROP CONSTRAINT fixture_no_audit")
		disable(totp(secret, time.Now().Unix()/30), 200)
	})
	t.Run("unified user accounting and delivery", func(t *testing.T) { testUserLedger(t, db) })
}

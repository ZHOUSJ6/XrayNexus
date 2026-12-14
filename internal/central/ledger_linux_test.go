package central

import (
	"context"
	"crypto/sha256"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"os"
	"regexp"
	"testing"
	"time"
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
}

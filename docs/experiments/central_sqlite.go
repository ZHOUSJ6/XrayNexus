//go:build ignore

// Run as a named file from a temporary Go module. See README.md for the pinned driver.
// This uses a disposable local database, with no connection to any running service.
package main

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"time"

	_ "modernc.org/sqlite"
)

const (
	day    = 1440
	rounds = 30
	slots  = 1000
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

var ctx = context.Background()

func exec(c *sql.Conn, s string, args ...any) {
	_, err := c.ExecContext(ctx, s, args...)
	check(err)
}

const seed = `
CREATE TABLE fact(
 minute INTEGER, node INTEGER, source INTEGER, user_id INTEGER, domain INTEGER,
 target_ip INTEGER, inbound INTEGER, outbound INTEGER, network INTEGER,
 category INTEGER, service INTEGER, geo INTEGER, ruleset INTEGER, quality INTEGER,
 up INTEGER NOT NULL, down INTEGER NOT NULL, starts INTEGER NOT NULL,
 PRIMARY KEY(minute,node,source,user_id,domain,target_ip,inbound,outbound,
 network,category,service,geo,ruleset,quality)
) WITHOUT ROWID;
CREATE TABLE cursor(node INTEGER PRIMARY KEY, seq INTEGER NOT NULL);
CREATE TABLE totals(hour INTEGER,node INTEGER,category INTEGER,bytes INTEGER NOT NULL,
 PRIMARY KEY(hour,node,category)) WITHOUT ROWID;

WITH RECURSIVE
 minutes(m) AS (VALUES(0) UNION ALL SELECT m+1 FROM minutes WHERE m+1<?),
 slots(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM slots WHERE i+1<?)
INSERT INTO fact
SELECT m,i%10+1,i%251+1,i%97+1,(i*37+m)%9973+1,(i*17+m)%1999+1,
 i%4+1,i%5+1,i%2+1,(i/10)%6+1,i%36+1,(i%251)%11+1,1,0,4096,1048576,1
FROM minutes CROSS JOIN slots;
`

const indexAndRollup = `
CREATE INDEX by_source ON fact(source,minute);
CREATE INDEX by_user ON fact(user_id,minute);
INSERT INTO totals SELECT minute/60,node,category,sum(up+down)
 FROM fact GROUP BY minute/60,node,category;
`

const upsert = `INSERT INTO fact VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,4096,1048576,?)
 ON CONFLICT DO UPDATE SET up=up+excluded.up, down=down+excluded.down, starts=starts+excluded.starts`
const raw = `SELECT category,sum(up+down) FROM fact WHERE minute>=0 AND minute<1440 GROUP BY category ORDER BY category`
const rollup = `SELECT category,sum(bytes) FROM totals WHERE hour>=0 AND hour<24 GROUP BY category ORDER BY category`
const source = `SELECT service,sum(up+down) FROM fact WHERE source=1 AND minute>=0 AND minute<1440 GROUP BY service ORDER BY service`

type row struct{ key, bytes int64 }

func read(c *sql.Conn, q string) []row {
	r, err := c.QueryContext(ctx, q)
	check(err)
	defer r.Close()
	var result []row
	for r.Next() {
		var v row
		check(r.Scan(&v.key, &v.bytes))
		result = append(result, v)
	}
	check(r.Err())
	return result
}

// Each pair of commits inserts, then updates, the same keys for one new minute.
// Keep the queried 24-hour interval immutable to compare two snapshots exactly.
func write(c *sql.Conn, n, seq int) {
	tx, err := c.BeginTx(ctx, nil)
	check(err)
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, upsert)
	check(err)
	defer stmt.Close()
	m := day + seq/2
	for i := 0; i < n; i++ {
		_, err = stmt.ExecContext(ctx, m, i%10+1, i%251+1, i%97+1, (i*37+m)%9973+1, (i*17+m)%1999+1, i%4+1, i%5+1, i%2+1, (i/10)%6+1, i%36+1, (i%251)%11+1, 1, 0, 1-seq%2)
		check(err)
	}
	for node := 1; node <= 10; node++ {
		_, err = tx.ExecContext(ctx, "INSERT INTO cursor VALUES (?,?) ON CONFLICT DO UPDATE SET seq=excluded.seq", node, seq)
		check(err)
	}
	check(tx.Commit())
}

func measure(f func()) float64 {
	start := time.Now()
	f()
	return float64(time.Since(start)) / 1e6
}

// Each round starts one write and two readers together, then waits for all three.
// This measures per-operation latency, not sustained throughput or queueing.
func run(w, r1, r2 *sql.Conn, n, offset int) {
	fmt.Printf("UPSERTs per transaction %d\n", n)
	var sample [4][]float64
	for i := 0; i < rounds; i++ {
		start := make(chan struct{})
		finished := make(chan struct{}, 2)
		var a, b, ip []row
		var ms [4]float64
		go func() {
			<-start
			ms[1] = measure(func() { a = read(r1, raw) })
			finished <- struct{}{}
		}()
		go func() {
			<-start
			ms[2] = measure(func() { b = read(r2, rollup) })
			ms[3] = measure(func() { ip = read(r2, source) })
			finished <- struct{}{}
		}()
		close(start)
		ms[0] = measure(func() { write(w, n, offset+i) })
		<-finished
		<-finished
		var sum int64
		for _, v := range ip {
			sum += v.bytes
		}
		// Four slots per minute have source=1 in this fixed synthetic distribution.
		if len(a) != 6 || !slices.Equal(a, b) || sum != day*4*(4096+1048576) {
			panic("unexpected aggregation")
		}
		for j, v := range ms {
			sample[j] = append(sample[j], v)
		}
	}
	for j, values := range sample {
		slices.Sort(values)
		fmt.Printf("%-15s p50=%8.3f ms  p95=%8.3f ms\n", []string{"write", "raw_category", "hour_category", "source_service"}[j], values[(rounds-1)/2], values[int(math.Ceil(.95*float64(rounds)))-1])
	}
}

func main() {
	dir, err := os.MkdirTemp("", "nexus-facts-")
	check(err)
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "test.db")
	db, err := sql.Open("sqlite", path)
	check(err)
	defer db.Close()
	db.SetMaxOpenConns(3)
	conn := func() *sql.Conn {
		c, err := db.Conn(ctx)
		check(err)
		exec(c, "PRAGMA busy_timeout=5000; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-32768; PRAGMA synchronous=FULL;")
		return c
	}
	w := conn()
	defer w.Close()
	var version, mode string
	check(w.QueryRowContext(ctx, "PRAGMA journal_mode=WAL").Scan(&mode))
	check(w.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version))
	if mode != "wal" {
		panic(mode)
	}
	fmt.Println("engine", version, "mode", mode)
	exec(w, seed, day, slots)
	exec(w, indexAndRollup)
	exec(w, "PRAGMA wal_checkpoint(TRUNCATE)")
	info, err := os.Stat(path)
	check(err)
	var count, summary int
	check(w.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM fact),(SELECT count(*) FROM totals)").Scan(&count, &summary))
	fmt.Println("history", count, "summary", summary, "database bytes", info.Size())
	if count != day*slots || summary != 24*10*6 {
		panic("history size")
	}
	r1, r2 := conn(), conn()
	defer r1.Close()
	defer r2.Close()
	read(r1, raw)
	read(r2, rollup)
	read(r2, source)
	run(w, r1, r2, 1000, 0)
	run(w, r1, r2, 10000, rounds)
	var starts, up, down int64
	check(w.QueryRowContext(ctx, "SELECT count(*),sum(starts),sum(up),sum(down) FROM fact WHERE minute>=?", day).Scan(&count, &starts, &up, &down))
	const added = rounds * (1000 + 10000) / 2
	if count != added || starts != added || up != 2*added*4096 || down != 2*added*1048576 {
		panic("inconsistent totals")
	}
	var cursors int
	check(w.QueryRowContext(ctx, "SELECT count(*) FROM cursor WHERE seq=?", 2*rounds-1).Scan(&cursors))
	if cursors != 10 {
		panic("cursor mismatch")
	}
	fmt.Println("PASS: new rows, starts, up, down", count, starts, up, down)
}

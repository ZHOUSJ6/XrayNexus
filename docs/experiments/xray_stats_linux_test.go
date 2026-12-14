// Run on an isolated Linux host with XRAY_BIN pointing at the upstream executable.
// Set XRAY_EXPECT_PROGRESS=1 for the experimental build.
package probe

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	t.Cleanup(func() { l.Close() })
	return l
}

func transfer(t *testing.T, from, to net.Conn, payload []byte) {
	t.Helper()
	_, err := io.Copy(from, bytes.NewReader(payload))
	check(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(to, got)
	check(t, err)
	if !bytes.Equal(payload, got) {
		t.Fatal("payload mismatch")
	}
}

// bulk measures only the continuous download window, excluding setup and API calls.
func bulk(t *testing.T, server, client net.Conn, mib int, window time.Duration) int64 {
	t.Helper()
	block := bytes.Repeat([]byte{2}, 256<<10)
	buffer := make([]byte, len(block))
	start := time.Now()
	var chunks int64
	for {
		done := make(chan error, 1)
		go func() {
			for i := 0; i < 4*mib; i++ {
				n, err := server.Write(block)
				if err == nil && n != len(block) {
					err = io.ErrShortWrite
				}
				if err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		for i := 0; i < 4*mib; i++ {
			_, err := io.ReadFull(client, buffer)
			check(t, err)
		}
		check(t, <-done)
		chunks += int64(mib)
		if time.Since(start) >= window {
			break
		}
	}
	t.Logf("bulk=%d MiB elapsed_ns=%d", chunks, time.Since(start).Nanoseconds())
	return chunks << 20
}

func TestUpstreamStats(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("run via scripts/test-splice.sh or supply the experimental XRAY_BIN")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("set XRAY_BIN to an absolute path")
	}
	modes := []string{"auto", "disable"}
	var mib int
	var window time.Duration
	if v := os.Getenv("XRAY_BULK_SECONDS"); v != "" {
		n, err := strconv.Atoi(v)
		check(t, err)
		if n < 1 || n > 300 {
			t.Fatal("bulk duration outside 1..300 seconds")
		}
		window = time.Duration(n) * time.Second
	}
	if arg := os.Getenv("XRAY_BULK_MIB"); arg != "" {
		n, err := strconv.Atoi(arg)
		check(t, err)
		if n < 1 || n > 2048 || os.Getenv("XRAY_TRACE_SPLICE") == "1" {
			t.Fatal("bulk mode requires 1..2048 MiB and a build without tracing")
		}
		mib, modes = n, []string{"auto"}
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			in, api, target := listen(t), listen(t), listen(t)
			inAddr, apiAddr := in.Addr().String(), api.Addr().String()
			config := fmt.Sprintf(`{
				"log":{"loglevel":"debug"},
				"api":{"tag":"api","listen":%q,"services":["StatsService"]},
				"stats":{},
				"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},
				"inbounds":[{"tag":"local","listen":"127.0.0.1","port":%d,"protocol":"socks",
					"settings":{"auth":"password","accounts":[{"user":"lab","pass":"lab"}]}}],
				"outbounds":[{"tag":"direct","protocol":"freedom"}]
			}`, apiAddr, in.Addr().(*net.TCPAddr).Port)
			check(t, os.WriteFile(filepath.Join(dir, "lab.json"), []byte(config), 0600))
			command := func(args ...string) *exec.Cmd {
				cmd := exec.Command(bin, args...)
				cmd.Dir = dir
				cmd.Env = []string{"XRAY_BUF_SPLICE=" + mode}
				if socket := os.Getenv("XRAY_METER_SOCKET"); socket != "" {
					cmd.Env = append(cmd.Env, "NEXUS_METER_SOCKET="+socket)
				}
				return cmd
			}
			// Keep both ports occupied to check what -test actually validates.
			if out, err := command("run", "-test", "-c", "lab.json").CombinedOutput(); err != nil {
				t.Fatalf("config test: %v %s", err, out)
			}
			t.Log("run -test passed while both ports were reserved")
			check(t, in.Close())
			check(t, api.Close())
			logFile, err := os.Create(filepath.Join(dir, "core.log"))
			check(t, err)
			defer logFile.Close()
			core := command("run", "-c", "lab.json")
			core.Stdout, core.Stderr = logFile, logFile
			check(t, core.Start())
			defer func() {
				core.Process.Kill()
				core.Wait()
				if t.Failed() {
					out, _ := os.ReadFile(logFile.Name())
					t.Log(string(out))
				}
			}()

			var client net.Conn
			for until := time.Now().Add(4 * time.Second); time.Now().Before(until); {
				client, err = net.DialTimeout("tcp4", inAddr, time.Second)
				if err == nil {
					break
				}
				time.Sleep(25 * time.Millisecond)
			}
			check(t, err)
			defer client.Close()
			deadline := time.Now().Add(30*time.Second + window)
			check(t, client.SetDeadline(deadline))
			check(t, target.SetDeadline(deadline))
			// SOCKS5 password negotiation, followed by CONNECT to the loopback fixture.
			exchange := func(request, prefix []byte, n int) {
				_, err := client.Write(request)
				check(t, err)
				reply := make([]byte, n)
				_, err = io.ReadFull(client, reply)
				check(t, err)
				if !bytes.HasPrefix(reply, prefix) {
					t.Fatalf("SOCKS reply %x", reply)
				}
			}
			exchange([]byte{5, 1, 2}, []byte{5, 2}, 2)
			exchange([]byte("\x01\x03lab\x03lab"), []byte{1, 0}, 2)
			port := target.Addr().(*net.TCPAddr).Port
			exchange([]byte{5, 1, 0, 1, 127, 0, 0, 1, byte(port >> 8), byte(port)}, []byte{5, 0, 0, 1}, 10)
			server, err := target.AcceptTCP()
			check(t, err)
			defer server.Close()
			check(t, server.SetDeadline(deadline))

			type counts struct{ Up, Down int64 }
			read := func() counts {
				raw, err := command("api", "statsquery", "--server="+apiAddr).Output()
				check(t, err)
				var result struct {
					Stat []struct {
						Name  string
						Value json.Number
					}
				}
				check(t, json.Unmarshal(raw, &result))
				values := make(map[string]int64)
				for _, stat := range result.Stat {
					var n int64
					if stat.Value != "" {
						value, err := stat.Value.Int64()
						check(t, err)
						n = value
					}
					values[stat.Name] = n
				}
				get := func(direction string) int64 {
					value, ok := values["user>>>lab>>>traffic>>>"+direction]
					if !ok {
						t.Fatalf("missing counter: %s", raw)
					}
					return value
				}
				return counts{get("uplink"), get("downlink")}
			}

			var want counts
			sizes := []int{1 << 20, 1 << 20, 17}
			if mib > 0 {
				transfer(t, client, server, bytes.Repeat([]byte{1}, 4096))
				n := bulk(t, server, client, mib, window)
				want = counts{4096, n}
				sizes = nil
			}
			for i, size := range sizes {
				if i < 2 {
					transfer(t, client, server, bytes.Repeat([]byte{1}, 4096))
					want.Up += 4096
				}
				for size > 0 {
					n := min(size, 32768)
					transfer(t, server, client, bytes.Repeat([]byte{2}, n))
					want.Down += int64(n)
					size -= n
				}
				time.Sleep(time.Second)
				got, expected := read(), want
				t.Logf("open %d: received=%+v stats=%+v", i+1, want, got)
				if mode == "auto" && os.Getenv("XRAY_EXPECT_PROGRESS") != "1" {
					expected.Down = 0
				}
				if got != expected {
					t.Errorf("unexpected open counters, expected %+v", expected)
				}
			}
			check(t, server.Close())
			check(t, client.Close())
			got := read()
			for until := time.Now().Add(2 * time.Second); got != want && time.Now().Before(until); {
				time.Sleep(50 * time.Millisecond)
				got = read()
			}
			out, err := os.ReadFile(logFile.Name())
			check(t, err)
			splice := bytes.Contains(out, []byte("CopyRawConn splice"))
			t.Logf("closed: stats=%+v splice branch=%t", got, splice)
			if got != want || splice != (mode == "auto") {
				t.Errorf("unexpected final counters or copy path")
			}
			if os.Getenv("XRAY_TRACE_SPLICE") == "1" {
				var moved int64
				for line := range strings.Lines(string(out)) {
					if s, ok := strings.CutPrefix(line, "LAB_SPLICE_OK "); ok {
						n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
						check(t, err)
						moved += n
					}
				}
				t.Logf("successful splice syscall bytes (both pipe ends)=%d", moved)
				if (mode == "auto" && moved != 2*want.Down) || (mode == "disable" && moved != 0) {
					t.Error("unexpected kernel splice byte sum")
				}
			}
		})
	}
}

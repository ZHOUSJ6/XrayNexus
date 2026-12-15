package supervisor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestLifecycle(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("run via scripts/test-pipeline.sh")
	}
	work := t.TempDir()
	settings := Settings{Directory: filepath.Join(work, "private"), Core: bin, Workdir: work, MeterSocket: filepath.Join(work, "absent.sock")}
	m, err := Open(settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	port := func() net.Listener {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return listener
	}
	l := port()
	addr := l.Addr().String()
	raw := func(p net.Listener) string {
		return fmt.Sprintf(`{
 // original file
 "inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":"test","pass":"never-persist-in-plaintext"}]}}],
 "outbounds":[{"protocol":"freedom"}]}`, p.Addr().(*net.TCPAddr).Port)
	}
	original := raw(l)
	l.Close()
	run := func(id int64, action, text, want string) {
		t.Helper()
		if err := m.Execute(Job{ID: id, Action: action, Text: text, Revision: id, Deadline: time.Now().Add(time.Minute).Unix()}); err != nil {
			t.Fatal(err)
		}
		if got := m.Report(); got.ID != id || got.Result != want {
			t.Fatalf("step %d: %+v", id, got)
		}
	}
	dial := func() {
		t.Helper()
		conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	run(1, "apply", original, "confirmed")
	dial()
	pid := m.cmd.Process.Pid
	run(2, "apply", `{"inbounds":[{"protocol":"nonexistent","port":12345}]}`, "invalid")
	if pid != m.cmd.Process.Pid {
		t.Fatal("invalid config touched running process")
	}
	conflict := port()
	defer conflict.Close()
	if !m.check(raw(conflict)) {
		t.Fatal("expected upstream -test to miss occupied port")
	}
	run(3, "apply", raw(conflict), "rolled_back")
	dial()
	if m.Report().Fingerprint != fingerprint(original) {
		t.Fatal("lost original")
	}
	data, err := os.ReadFile(filepath.Join(settings.Directory, "current.enc"))
	if err != nil || bytes.Contains(data, []byte("never-persist")) {
		t.Fatal("plaintext checkpoint")
	}
	m.cmd.Process.Kill()
	<-m.done
	m.Maintain()
	dial()
	run(4, "stop", "", "confirmed")
	m.Close()
	m, err = Open(settings)
	if err != nil {
		t.Fatal(err)
	}
	if m.Report().State != "stopped" {
		t.Fatal("unexpected startup")
	}
	run(5, "start", "", "confirmed")
	dial()
	interrupted := m.saved
	interrupted.Pending = 6
	if err = m.db.save(interrupted); err != nil {
		t.Fatal(err)
	}
	m.Close()
	m, err = Open(settings)
	if err != nil {
		t.Fatal(err)
	}
	if m.Report().Result != "interrupted" || m.Report().ID != 6 {
		t.Fatal("intent not recovered")
	}
	dial()
}

func TestGracefulSwitchKeepsOpenConnection(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("run via scripts/test-pipeline.sh")
	}
	work := t.TempDir()
	// Stub meter collector: ack every batch and record the distinct epochs.
	meterSock := filepath.Join(work, "meter.sock")
	epochs := map[string]bool{}
	var mu sync.Mutex
	sock, err := net.Listen("unix", meterSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" && r.URL.Path == "/v1/batch" {
			var batch struct {
				Epoch string `json:"epoch"`
			}
			if data, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)); err == nil && json.Unmarshal(data, &batch) == nil && batch.Epoch != "" {
				mu.Lock()
				epochs[batch.Epoch] = true
				mu.Unlock()
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go srv.Serve(sock)
	defer srv.Close()
	// Local echo server the proxied connections talk to.
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				io.Copy(conn, conn)
				conn.Close()
			}(conn)
		}
	}()
	echoAddr := echo.Addr().String()

	settings := Settings{Directory: filepath.Join(work, "private"), Core: bin, Workdir: work, MeterSocket: meterSock, DrainTimeout: 10 * time.Second}
	m, err := Open(settings)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { m.Close() }()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	config := func(user, pass string) string {
		return fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks","settings":{"auth":"password","accounts":[{"user":%q,"pass":%q}]}}],"outbounds":[{"protocol":"freedom"}]}`, port, user, pass)
	}
	apply := func(id int64, action, text string) {
		t.Helper()
		if err := m.Execute(Job{ID: id, Action: action, Text: text, Revision: id, Deadline: time.Now().Add(time.Minute).Unix()}); err != nil {
			t.Fatal(err)
		}
		if got := m.Report(); got.ID != id || got.Result != "confirmed" {
			t.Fatalf("step %d (%s): %+v", id, action, got)
		}
	}
	socksDial := func(user, pass string) net.Conn {
		t.Helper()
		conn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		defer conn.SetDeadline(time.Time{})
		if _, err = conn.Write([]byte{5, 1, 2}); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, 2)
		if _, err = io.ReadFull(conn, reply); err != nil {
			t.Fatal(err)
		}
		if reply[0] != 5 || reply[1] != 2 {
			conn.Close()
			t.Fatalf("unexpected socks greeting reply %v", reply)
		}
		auth := append([]byte{1, byte(len(user))}, user...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, pass...)
		if _, err = conn.Write(auth); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(conn, reply[:1]); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(conn, reply[:1]); err != nil {
			t.Fatal(err)
		}
		if reply[0] != 0 {
			conn.Close()
			t.Fatalf("socks auth rejected for %q", user)
		}
		host, portStr, _ := net.SplitHostPort(echoAddr)
		ip := net.ParseIP(host).To4()
		p, _ := strconv.Atoi(portStr)
		req := append([]byte{5, 1, 0, 1}, ip...)
		req = append(req, byte(p>>8), byte(p))
		if _, err = conn.Write(req); err != nil {
			t.Fatal(err)
		}
		head := make([]byte, 4)
		if _, err = io.ReadFull(conn, head); err != nil {
			t.Fatal(err)
		}
		if head[0] != 5 || head[1] != 0 {
			conn.Close()
			t.Fatalf("socks connect rejected: %v", head)
		}
		switch head[3] {
		case 1:
			_, err = io.ReadFull(conn, make([]byte, 6))
		case 4:
			_, err = io.ReadFull(conn, make([]byte, 18))
		case 3:
			_, err = io.ReadFull(conn, head[:1])
			if err == nil {
				_, err = io.ReadFull(conn, make([]byte, int(head[0])+2))
			}
		default:
			conn.Close()
			t.Fatalf("unexpected socks bind address type %d", head[3])
		}
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	exchange := func(conn net.Conn, msg string) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		defer conn.SetDeadline(time.Time{})
		if _, err := conn.Write([]byte(msg)); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		got := make([]byte, len(msg))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("echo %q: %v", msg, err)
		}
		if string(got) != msg {
			t.Fatalf("echo mismatch: sent %q got %q", msg, got)
		}
	}

	apply(1, "apply", config("v1user", "pass1"))
	pid1 := m.cmd.Process.Pid
	conn1 := socksDial("v1user", "pass1")
	defer conn1.Close()
	exchange(conn1, "before-switch")

	// Switch to v2 on the SAME port with different credentials. The old core
	// must keep conn1 alive while the new core serves new connections.
	apply(2, "apply", config("v2user", "pass2"))
	if m.cmd.Process.Pid == pid1 {
		t.Fatal("core process was not replaced")
	}
	if len(m.draining) != 1 {
		t.Fatalf("expected one draining core, got %d", len(m.draining))
	}
	exchange(conn1, "during-drain-1")
	conn2 := socksDial("v2user", "pass2")
	defer conn2.Close()
	exchange(conn2, "on-new-core")
	exchange(conn1, "during-drain-2")
	conn1.Close()
	conn2.Close()

	// The drained core must exit on its own once its last flow is acked, and
	// both cores must have reported to the collector.
	deadline := time.Now().Add(6 * time.Second)
	sawEpochs := func() int {
		mu.Lock()
		defer mu.Unlock()
		return len(epochs)
	}
	for (len(m.draining) > 0 || sawEpochs() < 2) && time.Now().Before(deadline) {
		m.Maintain()
		time.Sleep(100 * time.Millisecond)
	}
	if len(m.draining) != 0 {
		t.Fatal("drained core did not exit after its last flow closed")
	}
	if saw := sawEpochs(); saw < 2 {
		t.Fatalf("expected meter batches from both epochs, saw %d", saw)
	}

	// A stopped supervisor must not leave draining cores behind: the explicit
	// stop terminates the drained core too, closing its open connection.
	conn3 := socksDial("v2user", "pass2")
	defer conn3.Close()
	exchange(conn3, "before-stop")
	apply(3, "apply", config("v3user", "pass3"))
	if len(m.draining) != 1 {
		t.Fatalf("expected one draining core after v3, got %d", len(m.draining))
	}
	apply(4, "stop", "")
	if len(m.draining) != 0 {
		t.Fatalf("stop left draining cores: %d", len(m.draining))
	}
	conn3.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn3.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection survived the stop")
	}
}

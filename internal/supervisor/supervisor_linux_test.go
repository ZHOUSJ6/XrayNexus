package supervisor

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

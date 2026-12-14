package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"xraynexus/internal/xconfig"
)

type Settings struct {
	Directory, MeterSocket, Core, Workdir string
}
type Manager struct {
	settings Settings
	db       *stateStore
	saved    checkpoint
	cmd      *exec.Cmd
	done     chan struct{}
	start    time.Time
	retry    time.Time
	failures int
	version  string
}

func Open(settings Settings) (*Manager, error) {
	db, saved, err := openState(settings.Directory)
	if err != nil {
		return nil, err
	}
	m := &Manager{settings: settings, db: db, saved: saved}
	if saved.Pending != 0 {
		// The prior supervisor died before committing an application. The
		// checkpoint still names the last verified configuration.
		m.saved.Last = saved.Pending
		m.saved.Pending = 0
		m.saved.Outcome = "interrupted"
		if err = db.save(m.saved); err != nil {
			db.dir.Close()
			return nil, err
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, settings.Core, "version")
	probe.Env = []string{}
	buf, err := probe.Output()
	if err != nil {
		db.dir.Close()
		return nil, fmt.Errorf("core version check failed")
	}
	first, _, _ := strings.Cut(string(buf), "\n")
	fields := strings.Fields(first)
	if len(fields) < 2 || fields[0] != "Xray" {
		db.dir.Close()
		return nil, fmt.Errorf("unexpected core")
	}
	m.version = fields[1]
	m.Maintain()
	return m, nil
}

func (m *Manager) Close() { m.stop(); m.db.dir.Close() }

func (m *Manager) command(ctx context.Context, text string, test bool) *exec.Cmd {
	args := []string{"run", "-format", "json", "-c", "stdin:"}
	if test {
		args = append(args, "-test")
	}
	cmd := exec.CommandContext(ctx, m.settings.Core, args...)
	cmd.Dir = m.settings.Workdir
	cmd.Stdin = strings.NewReader(text)
	// Never pass node or management credentials to a child process. Raw Xray
	// diagnostics can include configuration data and never go to service logs.
	cmd.Env = []string{"XRAY_LOCATION_ASSET=" + m.settings.Workdir}
	if !test {
		cmd.Env = append(cmd.Env, "NEXUS_METER_SOCKET="+m.settings.MeterSocket,
			"NEXUS_USER_KEY_FILE="+filepath.Join(m.settings.Directory, "user.key"), "NEXUS_POLICY_FILE="+filepath.Join(m.settings.Directory, "access.json"))
	}
	bindChild(cmd)
	return cmd
}
func (m *Manager) check(text string) bool {
	doc, err := xconfig.Parse(text)
	if err != nil {
		return false
	}
	summary, err := doc.Check()
	if err != nil || summary.Inbounds == 0 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return m.command(ctx, text, true).Run() == nil
}

// Only inspect sockets owned by the new process. A successful dial to an
// unrelated process already on the same port would be a false positive.
func listenerReady(pid int, text string) bool {
	doc, err := xconfig.Parse(text)
	if err != nil {
		return false
	}
	var config struct {
		Inbounds []struct {
			Port     json.RawMessage
			Listen   string
			Protocol string
		}
	}
	if json.Unmarshal(doc.JSON, &config) != nil {
		return false
	}
	wanted := map[int]bool{}
	for _, in := range config.Inbounds {
		if strings.HasPrefix(in.Listen, "/") || strings.HasPrefix(in.Listen, "@") {
			continue
		}
		port, err := strconv.Atoi(strings.Trim(string(in.Port), "\""))
		if err == nil && port > 0 {
			wanted[port] = true
		}
	}
	if len(wanted) == 0 {
		return true
	}
	root := fmt.Sprintf("/proc/%d", pid)
	fds, err := os.ReadDir(root + "/fd")
	if err != nil {
		return false
	}
	sockets := map[string]bool{}
	for _, fd := range fds {
		link, _ := os.Readlink(root + "/fd/" + fd.Name())
		if strings.HasPrefix(link, "socket:[") {
			sockets[link] = true
		}
	}
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		data, err := os.ReadFile(root + "/net/" + name)
		if err != nil {
			continue
		}
		lines := bufio.NewScanner(bytes.NewReader(data))
		for lines.Scan() {
			f := strings.Fields(lines.Text())
			if len(f) < 10 || !sockets["socket:["+f[9]+"]"] {
				continue
			}
			if strings.HasPrefix(name, "tcp") && f[3] != "0A" {
				continue
			}
			_, raw, found := strings.Cut(f[1], ":")
			if found {
				port, err := strconv.ParseInt(raw, 16, 32)
				if err == nil {
					delete(wanted, int(port))
				}
			}
		}
	}
	return len(wanted) == 0
}

func (m *Manager) launch(text string) bool {
	if text == "" || m.cmd != nil {
		return false
	}
	cmd := m.command(context.Background(), text, false)
	if cmd.Start() != nil {
		return false
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	m.cmd = cmd
	m.done = done
	m.start = time.Now()
	// Xray -test does not bind listeners. Verify both survival and ownership.
	for i := 0; i < 20; i++ {
		select {
		case <-done:
			m.cmd = nil
			return false
		case <-time.After(150 * time.Millisecond):
			if i >= 3 && listenerReady(cmd.Process.Pid, text) {
				return true
			}
		}
	}
	m.stop()
	return false
}
func (m *Manager) stop() {
	if m.cmd == nil {
		return
	}
	_ = m.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-m.done:
	case <-time.After(4 * time.Second):
		m.cmd.Process.Kill()
		<-m.done
	}
	m.cmd = nil
}

// Maintain and Execute are called serially by the supervision loop.
func (m *Manager) Maintain() {
	if m.cmd != nil {
		select {
		case <-m.done:
			m.cmd = nil
		default:
			if time.Since(m.start) > time.Minute {
				m.failures = 0
			}
			return
		}
	}
	if !m.saved.Enabled || time.Now().Before(m.retry) {
		return
	}
	if !m.launch(m.saved.Active.Text) {
		m.failures = min(6, m.failures+1)
		m.retry = time.Now().Add(time.Second << m.failures)
	}
}

func (m *Manager) Report() Report {
	r := Report{ID: m.saved.Last, Result: m.saved.Outcome, State: "stopped", Version: m.version, Fingerprint: fingerprint(m.saved.Active.Text)}
	if m.saved.Enabled {
		r.State = "recovering"
	}
	if m.cmd != nil {
		r.State = "running"
		r.Uptime = int64(time.Since(m.start) / time.Second)
	}
	return r
}

func (m *Manager) Execute(job Job) error {
	if job.ID <= m.saved.Last || job.Deadline < time.Now().Unix() {
		return nil
	}
	old := m.saved
	next := old
	next.Last = job.ID
	commit := func(outcome string) error {
		next.Pending = 0
		next.Outcome = outcome
		if err := m.db.save(next); err != nil {
			return err
		}
		m.saved = next
		return nil
	}
	switch job.Action {
	case "apply":
		if job.Revision < 1 || !m.check(job.Text) {
			return commit("invalid")
		}
		next.Previous = old.Active
		next.Active = snapshot{Text: job.Text, Revision: job.Revision}
		next.Enabled = true
	case "start", "restart":
		if old.Active.Text == "" {
			return commit("invalid")
		}
		if job.Action == "start" && m.cmd != nil {
			return commit("confirmed")
		}
		next.Enabled = true
	case "stop":
		next.Enabled = false
	default:
		return commit("invalid")
	}
	if time.Now().Unix() > job.Deadline {
		return commit("expired")
	}
	intent := old
	intent.Pending = job.ID
	if err := m.db.save(intent); err != nil {
		return err
	}
	m.stop()
	if next.Enabled && !m.launch(next.Active.Text) {
		next = old
		next.Last = job.ID
		if old.Enabled {
			if !m.launch(old.Active.Text) {
				return commit("rollback_failed")
			}
			return commit("rolled_back")
		}
		return commit("start_failed")
	}
	if err := commit("confirmed"); err != nil {
		m.stop()
		if old.Enabled {
			m.launch(old.Active.Text)
		}
		return err
	}
	m.retry = time.Time{}
	m.failures = 0
	return nil
}

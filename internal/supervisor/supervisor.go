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

	"xraynexus/internal/hoststats"
	"xraynexus/internal/xconfig"
)

const (
	defaultDrainTimeout = 5 * time.Minute
	maxDraining         = 4
)

type Settings struct {
	Directory, MeterSocket, Core, Workdir string
	DrainTimeout                          time.Duration
}
type drainingProc struct {
	cmd      *exec.Cmd
	done     chan struct{}
	deadline time.Time
	signaled bool
	killAt   time.Time
}
type Manager struct {
	publicIP hoststats.PublicIPCache
	settings Settings
	db       *stateStore
	saved    checkpoint
	cmd      *exec.Cmd
	done     chan struct{}
	start    time.Time
	retry    time.Time
	failures int
	version  string
	draining []*drainingProc
	// Pseudonymous client bindings for the active configuration, cached by
	// its fingerprint. Report runs on the same serial supervision goroutine
	// as Execute, so the cache needs no lock.
	clientFP    string
	clientCache []ClientBinding
	// Reuse a directory only after the receiving server confirms storing it.
	sentDirectory    string
	refreshDirectory time.Time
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

func (m *Manager) Close() { m.stop(); m.stopDraining(); m.db.dir.Close() }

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

func configuredPorts(text string) (map[int]bool, bool) {
	doc, err := xconfig.Parse(text)
	if err != nil {
		return nil, false
	}
	var config struct {
		Inbounds []struct {
			Port     json.RawMessage
			Listen   string
			Protocol string
		}
	}
	if json.Unmarshal(doc.JSON, &config) != nil {
		return nil, false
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
	return wanted, true
}

func listeningPorts(pid int) (map[int]bool, bool) {
	root := fmt.Sprintf("/proc/%d", pid)
	fds, err := os.ReadDir(root + "/fd")
	if err != nil {
		return nil, false
	}
	sockets := map[string]bool{}
	for _, fd := range fds {
		link, _ := os.Readlink(root + "/fd/" + fd.Name())
		if strings.HasPrefix(link, "socket:[") {
			sockets[link] = true
		}
	}
	bound := map[int]bool{}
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
					bound[int(port)] = true
				}
			}
		}
	}
	return bound, true
}

// Only inspect sockets owned by the new process. A successful dial to an
// unrelated process already on the same port would be a false positive.
func listenerReady(pid int, text string) bool {
	wanted, ok := configuredPorts(text)
	if !ok {
		return false
	}
	if len(wanted) == 0 {
		return true
	}
	bound, ok := listeningPorts(pid)
	if !ok {
		return false
	}
	for port := range wanted {
		if !bound[port] {
			return false
		}
	}
	return true
}

// waitListenersClosed briefly waits for a draining core to drop its listening
// sockets after SIGUSR2 so immediate new connections never race onto the old
// SO_REUSEPORT listener.
func waitListenersClosed(pid int, done <-chan struct{}, text string, timeout time.Duration) {
	wanted, ok := configuredPorts(text)
	if !ok || len(wanted) == 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for {
		select {
		case <-done:
			return
		default:
		}
		bound, ok := listeningPorts(pid)
		if !ok {
			return
		}
		stillListening := false
		for port := range wanted {
			if bound[port] {
				stillListening = true
				break
			}
		}
		if !stillListening || !time.Now().Before(deadline) {
			return
		}
		select {
		case <-done:
			return
		case <-time.After(15 * time.Millisecond):
		}
	}
}

// usesUnixSocket reports whether any inbound listens on a filesystem or
// abstract socket. Such listeners cannot be shared by two live cores, so
// switching them falls back to the classic stop-and-start handover.
func usesUnixSocket(text string) bool {
	if text == "" {
		return false
	}
	doc, err := xconfig.Parse(text)
	if err != nil {
		return false
	}
	var config struct {
		Inbounds []struct {
			Listen string
		}
	}
	if json.Unmarshal(doc.JSON, &config) != nil {
		return false
	}
	for _, in := range config.Inbounds {
		if strings.HasPrefix(in.Listen, "/") || strings.HasPrefix(in.Listen, "@") {
			return true
		}
	}
	return false
}

func stopProcess(cmd *exec.Cmd, done <-chan struct{}) {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
}

func (m *Manager) startProcess(text string) (*exec.Cmd, chan struct{}, bool) {
	cmd := m.command(context.Background(), text, false)
	if cmd.Start() != nil {
		return nil, nil, false
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	// Xray -test does not bind listeners. Verify both survival and ownership.
	for i := 0; i < 20; i++ {
		select {
		case <-done:
			return nil, nil, false
		case <-time.After(150 * time.Millisecond):
			if i >= 3 && listenerReady(cmd.Process.Pid, text) {
				return cmd, done, true
			}
		}
	}
	stopProcess(cmd, done)
	return nil, nil, false
}

func (m *Manager) launch(text string) bool {
	if text == "" || m.cmd != nil {
		return false
	}
	cmd, done, ok := m.startProcess(text)
	if !ok {
		return false
	}
	m.cmd = cmd
	m.done = done
	m.start = time.Now()
	return true
}
func (m *Manager) stop() {
	if m.cmd == nil {
		return
	}
	stopProcess(m.cmd, m.done)
	m.cmd = nil
}

func (m *Manager) drainTimeout() time.Duration {
	if m.settings.DrainTimeout > 0 {
		return m.settings.DrainTimeout
	}
	return defaultDrainTimeout
}

// drain signals a superseded core to finish its flows and exit on its own,
// keeping it bounded alongside at most maxDraining predecessors.
func (m *Manager) drain(cmd *exec.Cmd, done chan struct{}, text string) {
	m.reapDraining()
	select {
	case <-done:
		return
	default:
	}
	if drainChild(cmd.Process) != nil {
		stopProcess(cmd, done)
		return
	}
	waitListenersClosed(cmd.Process.Pid, done, text, 500*time.Millisecond)
	select {
	case <-done:
		return
	default:
	}
	m.draining = append(m.draining, &drainingProc{cmd: cmd, done: done, deadline: time.Now().Add(m.drainTimeout())})
	for len(m.draining) > maxDraining {
		oldest := m.draining[0]
		m.draining = m.draining[1:]
		stopProcess(oldest.cmd, oldest.done)
	}
}

// reapDraining drops finished procs and force-stops those past their deadline,
// first with SIGTERM then, after four more seconds, with SIGKILL.
func (m *Manager) reapDraining() {
	now := time.Now()
	kept := m.draining[:0]
	for _, p := range m.draining {
		select {
		case <-p.done:
			continue
		default:
		}
		if now.After(p.deadline) {
			if !p.signaled {
				_ = p.cmd.Process.Signal(syscall.SIGTERM)
				p.signaled = true
				p.killAt = now.Add(4 * time.Second)
			} else if now.After(p.killAt) {
				_ = p.cmd.Process.Kill()
				<-p.done
				continue
			}
		}
		kept = append(kept, p)
	}
	m.draining = kept
}

// stopDraining synchronously terminates every leftover draining core.
func (m *Manager) stopDraining() {
	if len(m.draining) == 0 {
		return
	}
	for _, p := range m.draining {
		select {
		case <-p.done:
		default:
			_ = p.cmd.Process.Signal(syscall.SIGTERM)
		}
	}
	deadline := time.Now().Add(4 * time.Second)
	for _, p := range m.draining {
		select {
		case <-p.done:
			continue
		default:
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			_ = p.cmd.Process.Kill()
			<-p.done
			continue
		}
		select {
		case <-p.done:
		case <-time.After(rem):
			_ = p.cmd.Process.Kill()
			<-p.done
		}
	}
	m.draining = nil
}

// Maintain and Execute are called serially by the supervision loop.
func (m *Manager) Maintain() {
	// Reap draining procs even while the active core is healthy.
	m.reapDraining()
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
	r.Clients = m.clientBindings()
	return r
}

// clientBindings lists the active configuration's clients as pseudonyms,
// cached by fingerprint so the two-second heartbeat never reparses unchanged
// JSONC.
func (m *Manager) clientBindings() []ClientBinding {
	fp := fingerprint(m.saved.Active.Text)
	if m.clientFP != fp {
		m.clientFP = fp
		m.clientCache = extractClientBindings(m.saved.Active.Text, m.db.userKey)
	}
	return m.clientCache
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
	if m.cmd != nil {
		select {
		case <-m.done:
			m.cmd = nil
		default:
		}
	}
	if m.cmd != nil && next.Enabled && !usesUnixSocket(old.Active.Text) && !usesUnixSocket(next.Active.Text) {
		// Zero-drop handover: the new core shares the old core's ports via
		// SO_REUSEPORT, so it accepts new flows before the old one exits.
		newCmd, newDone, ok := m.startProcess(next.Active.Text)
		if !ok {
			next = old
			next.Last = job.ID
			select {
			case <-m.done:
				m.cmd = nil
			default:
			}
			if m.cmd != nil {
				return commit("rolled_back")
			}
			if old.Enabled {
				if !m.launch(old.Active.Text) {
					return commit("rollback_failed")
				}
				return commit("rolled_back")
			}
			return commit("start_failed")
		}
		if err := commit("confirmed"); err != nil {
			stopProcess(newCmd, newDone)
			return err
		}
		oldCmd, oldDone := m.cmd, m.done
		m.cmd = newCmd
		m.done = newDone
		m.start = time.Now()
		m.retry = time.Time{}
		m.failures = 0
		m.drain(oldCmd, oldDone, old.Active.Text)
		return nil
	}
	m.stop()
	if !next.Enabled {
		m.stopDraining()
	}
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

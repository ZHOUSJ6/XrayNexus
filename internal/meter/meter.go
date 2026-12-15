// Package meter is also compiled inside the isolated proxy process. Keep it
// standard-library only. It never handles credentials for the central service.
package meter

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const MaxFlows = 4096
const MaxBody = 8 << 20

type Labels struct {
	Source     string `json:"source_ip"`
	SourcePort uint16 `json:"source_port"`
	User       string `json:"user_id"`
	Inbound    string `json:"inbound"`
	Outbound   string `json:"outbound"`
	Domain     string `json:"domain"`
	Target     string `json:"target_ip"`
	TargetPort uint16 `json:"target_port"`
	Network    string `json:"network"`
	Carrier    int64  `json:"carrier,omitempty"`
}

type Disconnect struct {
	Epoch   string `json:"epoch"`
	ID      int64  `json:"id"`
	Expires int64  `json:"expires_ms"`
}
type Sample struct {
	Labels
	ID            int64 `json:"id"`
	Started       int64 `json:"started_ms"`
	Ended         int64 `json:"ended_ms,omitempty"`
	Up            int64 `json:"uplink"`
	Down          int64 `json:"downlink"`
	CanDisconnect bool  `json:"can_disconnect,omitempty"`
	Cancelled     bool  `json:"cancelled,omitempty"`
	Partial       bool  `json:"partial,omitempty"`
}

type Batch struct {
	Policy  string   `json:"policy,omitempty"`
	Epoch   string   `json:"epoch"`
	Seq     int64    `json:"seq"`
	At      int64    `json:"observed_ms"`
	Skipped int64    `json:"skipped"`
	Flows   []Sample `json:"flows"`
}

// Each logical stream gets its own counters. No locks, allocation or I/O in
// the per-buffer callbacks. Capture only scalar metadata, never Xray contexts.
type Flow struct {
	sample          Sample
	up, down, ended atomic.Int64
	partial         atomic.Bool
	handle          atomic.Pointer[context.CancelFunc]
	cancelled       atomic.Bool
}

func (f *Flow) Upload(n int64)   { f.up.Add(n) }
func (f *Flow) Download(n int64) { f.down.Add(n) }
func (f *Flow) Uncertain()       { f.partial.Store(true) }
func (f *Flow) End() {
	if h := f.handle.Swap(nil); h != nil {
		(*h)()
	}
	f.ended.CompareAndSwap(0, time.Now().UnixMilli())
}

func (f *Flow) Control(ctx context.Context) context.Context {
	child, cancel := context.WithCancel(ctx)
	f.handle.Store(&cancel)
	return child
}

func (r *Registry) disconnect(cmd Disconnect) {
	if cmd.Epoch != r.epoch || cmd.Expires <= time.Now().UnixMilli() {
		return
	}
	r.mu.Lock()
	f := r.active[cmd.ID]
	r.mu.Unlock()
	if f != nil {
		if h := f.handle.Swap(nil); h != nil {
			f.cancelled.Store(true)
			(*h)()
		}
	}
}

type Registry struct {
	gate          gate
	mu            sync.Mutex
	key           []byte
	epoch         string
	active        map[int64]*Flow
	next, skipped int64
	capacity      int
	// Only the single delivery goroutine accesses the pending batch.
	seq     int64
	pending []byte
	retire  []int64
}

func New(key []byte, capacity int) *Registry {
	var epoch [16]byte
	rand.Read(epoch[:])
	return &Registry{epoch: hex.EncodeToString(epoch[:]), key: key, active: make(map[int64]*Flow), capacity: min(capacity, MaxFlows)}
}

// Stable pseudonyms use a node-local key. Never forward login names, raw
// UUIDs or passwords. Without a key or authenticated label user stays unknown.
func (r *Registry) User(label string) string {
	if label == "" || len(r.key) < 32 {
		return ""
	}
	h := hmac.New(sha256.New, r.key)
	h.Write([]byte(label))
	return hex.EncodeToString(h.Sum(nil)[:16])
}
func (r *Registry) Start(l Labels) *Flow {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.active) >= r.capacity {
		r.skipped++
		return nil
	}
	r.next++
	f := &Flow{sample: Sample{ID: r.next, Labels: l, Started: time.Now().UnixMilli()}}
	r.active[r.next] = f
	return f
}

// ActiveCount reports flows still open or awaiting final batch acknowledgement.
func (r *Registry) ActiveCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.active)
}

func (r *Registry) capture() Batch {
	r.mu.Lock()
	flows := make([]*Flow, 0, len(r.active))
	for _, f := range r.active {
		flows = append(flows, f)
	}
	skipped := r.skipped
	r.mu.Unlock()
	b := Batch{Policy: r.gate.hash(), Epoch: r.epoch, Seq: r.seq + 1, Skipped: skipped, Flows: make([]Sample, 0, len(flows))}
	for _, f := range flows {
		s := f.sample
		// Final flag is published after the last counter update.
		s.Ended = f.ended.Load()
		s.Up = f.up.Load()
		s.Down = f.down.Load()
		s.Partial = f.partial.Load()
		s.CanDisconnect = f.handle.Load() != nil && s.Ended == 0
		s.Cancelled = f.cancelled.Load()
		b.Flows = append(b.Flows, s)
		if s.Ended != 0 {
			r.retire = append(r.retire, s.ID)
		}
	}
	b.At = time.Now().UnixMilli()
	sort.Slice(b.Flows, func(i, j int) bool { return b.Flows[i].ID < b.Flows[j].ID })
	return b
}

func (r *Registry) deliver(ctx context.Context, client *http.Client) error {
	if r.pending == nil {
		batch := r.capture()
		// Frames keep label bytes verbatim: Marshal's HTML escaping turns
		// every & into & and can push a full batch past MaxBody, so the
		// collector would never acknowledge it. Receivers decode either form
		// into the same strings.
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(batch); err != nil {
			return err
		}
		// Encode appends one newline; trim it so retries replay the exact
		// bytes captured here.
		r.pending = bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://local/v1/batch", bytes.NewReader(r.pending))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		return errors.New("collector did not acknowledge batch")
	}
	if raw := res.Header.Get("X-Nexus-Disconnect"); raw != "" && len(raw) <= 4096 {
		var commands []Disconnect
		if json.Unmarshal([]byte(raw), &commands) == nil {
			for _, cmd := range commands {
				r.disconnect(cmd)
			}
		}
	}
	r.mu.Lock()
	for _, id := range r.retire {
		delete(r.active, id)
	}
	r.mu.Unlock()
	r.retire = r.retire[:0]
	r.pending = nil
	r.seq++
	return nil
}

func LocalClient(socket string) *http.Client {
	return &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}}}
}

func (r *Registry) run(socket string, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	client := LocalClient(socket)
	defer client.CloseIdleConnections()
	file := os.Getenv("NEXUS_POLICY_FILE")
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			r.gate.reload(file)
			_ = r.deliver(context.Background(), client)
		case <-stop:
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			retry := r.pending != nil
			if r.deliver(ctx, client) == nil && retry {
				_ = r.deliver(ctx, client)
			}
			return
		}
	}
}

var current atomic.Pointer[Registry]

func Current() *Registry { return current.Load() }

// Enable only for a managed instance. A missing agent must never prevent
// proxy startup. Stop is called after the proxy server has shut down.
func Enable() func() {
	socket := os.Getenv("NEXUS_METER_SOCKET")
	if socket == "" {
		return func() {}
	}
	var key []byte
	if file, err := os.Open(os.Getenv("NEXUS_USER_KEY_FILE")); err == nil {
		content, err := io.ReadAll(io.LimitReader(file, 257))
		file.Close()
		if err == nil && len(content) <= 256 {
			key = []byte(strings.TrimSpace(string(content)))
		}
	}
	r := New(key, MaxFlows)
	r.gate.reload(os.Getenv("NEXUS_POLICY_FILE"))
	current.Store(r)
	stop, done := make(chan struct{}), make(chan struct{})
	go r.run(socket, stop, done)
	return func() {
		current.Store(nil)
		close(stop)
		select {
		case <-done:
		case <-time.After(1300 * time.Millisecond):
		}
	}
}

type carrierKey struct{}

var carriers atomic.Int64

func WithCarrier(ctx context.Context) context.Context {
	if Current() == nil {
		return ctx
	}
	return context.WithValue(ctx, carrierKey{}, carriers.Add(1))
}
func Carrier(ctx context.Context) int64 {
	id, _ := ctx.Value(carrierKey{}).(int64)
	return id
}

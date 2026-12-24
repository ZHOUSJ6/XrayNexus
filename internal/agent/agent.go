package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"xraynexus/internal/hoststats"
	"xraynexus/internal/meter"
)

type Agent struct {
	publicIP        hoststats.PublicIPCache
	sender          batchSender
	commands        atomic.Pointer[[]meter.Disconnect]
	queue           *Queue
	merger          *merger
	client          *http.Client
	endpoint, token string
	wake            chan struct{}
}

func New(q *Queue, server, token string) (*Agent, error) {
	u, err := url.Parse(server)
	if err != nil || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Path != "" && u.Path != "/" {
		return nil, errors.New("expected central server origin")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return nil, errors.New("central URL requires HTTPS outside loopback")
	}
	if !strings.HasPrefix(token, "nx_") || len(token) != 46 || strings.ContainsAny(token, " \t\n\r") {
		return nil, errors.New("invalid node token")
	}
	m, err := openMerger(q.dir)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Agent{queue: q, merger: m, client: client, endpoint: strings.TrimSuffix(server, "/") + "/api/v2/batches", token: token, wake: make(chan struct{}, 1)}, nil
}

func (a *Agent) accept(w http.ResponseWriter, r *http.Request) {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, meter.MaxBody))
	var batch meter.Batch
	if err != nil || json.Unmarshal(data, &batch) != nil || batch.Validate(time.Now()) != nil {
		http.Error(w, "invalid batch", 400)
		return
	}
	err = a.merger.ingest(batch, a.queue.Push)
	if errors.Is(err, errBadBatch) {
		http.Error(w, "invalid batch", 400)
		return
	}
	if err != nil {
		log.Print("local storage unavailable or full, withholding acknowledgement")
		http.Error(w, "queue unavailable", 503)
		return
	}
	select {
	case a.wake <- struct{}{}:
	default:
	}
	if commands := a.commands.Load(); commands != nil && len(*commands) > 0 {
		if translated := a.merger.translateDisconnects(batch.Epoch, *commands); len(translated) > 0 {
			if raw, err := json.Marshal(translated); err == nil && len(raw) <= 4096 {
				w.Header().Set("X-Nexus-Disconnect", string(raw))
			}
		}
	}
	w.WriteHeader(204)
}

func (a *Agent) send(ctx context.Context) error {
	name, data, err := a.queue.front()
	if err != nil {
		return err
	}
	var b meter.Batch
	if json.Unmarshal(data, &b) != nil || b.Epoch == "" || b.Seq < 1 {
		return errors.New("invalid queued batch")
	}
	f := a.sender.encode(data, b)
	err = a.post(ctx, b, f)
	if errors.Is(err, errNeedFull) && (f.delta || f.compressed) {
		// Includes lost ACK, receiver rollback, and a stale receiver cursor.
		// Never drop/renumber a rejected snapshot or replace it with a newer one.
		a.sender.base = meter.Batch{}
		f = frame{body: data}
		err = a.post(ctx, b, f)
	}
	if err != nil {
		return err
	}
	a.sender.acknowledged(len(data), f)
	return a.queue.pop(name, len(data))
}

var errNeedFull = errors.New("receiver requested full batch")

func (a *Agent) post(ctx context.Context, b meter.Batch, f frame) error {
	req, err := http.NewRequestWithContext(ctx, "POST", a.endpoint, bytes.NewReader(f.body))
	if err != nil {
		return errors.New("invalid central request")
	}
	iface := os.Getenv("NEXUS_INTERFACE")
	if iface == "off" {
		iface = ""
	}
	if ip := a.publicIP.Get(iface); ip != "" {
		req.Header.Set(hoststats.PublicIPHeader, ip)
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	if f.delta {
		req.Header.Set(meter.DeltaHeader, meter.DeltaV1)
	}
	if f.compressed {
		req.Header.Set("Content-Encoding", "gzip")
	}
	res, err := a.client.Do(req)
	if err != nil {
		return errors.New("central server unavailable")
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 8192))
		if f.delta || f.compressed {
			switch res.StatusCode {
			case 400, 409, 413, 415:
				return errNeedFull
			}
		}
		return fmt.Errorf("server returned HTTP %d", res.StatusCode)
	}
	var ack struct {
		Epoch      string
		Seq        int64
		Disconnect []meter.Disconnect
	}
	if json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&ack) != nil || ack.Epoch != b.Epoch || ack.Seq != b.Seq {
		return errors.New("unmatched acknowledgement")
	}
	a.commands.Store(&ack.Disconnect)
	a.sender.base = meter.Batch{}
	if res.Header.Get(meter.DeltaHeader) == meter.DeltaV1 {
		a.sender.base = b
	}
	return nil
}

func (a *Agent) forward(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		err := a.send(ctx)
		if err == nil {
			backoff = time.Second
			continue
		}
		if errors.Is(err, io.EOF) {
			select {
			case <-ctx.Done():
				return
			case <-a.wake:
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		log.Printf("retained batch (%v), retrying in %v", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(30*time.Second, 2*backoff)
	}
}

func (a *Agent) Serve(parent context.Context) error {
	socket := a.queue.path("meter.sock")
	if info, err := os.Lstat(socket); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return errors.New("meter.sock is not a socket")
		}
		// This directory is exclusively locked by the queue.
		if err = os.Remove(socket); err != nil {
			return err
		}
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(socket, 0600); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/batch", a.accept)
	server := http.Server{Handler: mux, ReadTimeout: 4 * time.Second, WriteTimeout: 4 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
	ctx, cancel := context.WithCancel(parent)
	metricsDone := make(chan struct{})
	go func() { defer close(metricsDone); a.metrics(ctx) }()
	done := make(chan struct{})
	go func() { defer close(done); a.forward(ctx) }()
	result := make(chan error, 1)
	go func() { result <- server.Serve(listener) }()
	select {
	case <-ctx.Done():
	case err = <-result:
	}
	cancel()
	shutdown, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if e := server.Shutdown(shutdown); e != nil {
		server.Close()
		err = e
	}
	<-done
	<-metricsDone
	a.client.CloseIdleConnections()
	return err
}

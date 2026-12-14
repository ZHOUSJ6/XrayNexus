package meter

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdmission(t *testing.T) {
	r := New(nil, 3)
	p := filepath.Join(t.TempDir(), "policy")
	if err := os.WriteFile(p, []byte(`{"users":{"user":{"max_ips":1,"max_connections":3}},"blocked":{"127.0.0.7":true}}`), 0600); err != nil {
		t.Fatal(err)
	}
	r.gate.reload(p)
	applied := r.gate.hash()
	if err := os.WriteFile(p, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	r.gate.reload(p)
	r.gate.reload("")
	if applied == "" || applied != r.gate.hash() {
		t.Fatal("lost last valid policy")
	}
	user := Labels{User: "user", Source: "127.0.0.2"}
	var count atomic.Int32
	var wg sync.WaitGroup
	var admitted sync.WaitGroup
	admitted.Add(32)
	releaseAll := make(chan struct{})
	for range 32 {
		wg.Go(func() {
			release, ok := r.Reserve(user, true)
			if ok {
				count.Add(1)
			}
			admitted.Done()
			<-releaseAll
			if ok {
				release()
				release()
			}
		})
	}
	admitted.Wait()
	close(releaseAll)
	wg.Wait()
	if count.Load() != 3 {
		t.Fatal("concurrent admission", count.Load())
	}
	user.Source = "127.0.0.7"
	if _, ok := r.Reserve(user, true); ok {
		t.Fatal("blocked source")
	}
	release, ok := r.Reserve(user, false)
	if !ok {
		t.Fatal("blocked unverified address")
	}
	release()
	if len(r.gate.entries) != 0 {
		t.Fatal("leaked references")
	}
}

func TestCancelIsEpochScoped(t *testing.T) {
	r := New(nil, 2)
	flow := r.Start(Labels{})
	ctx := flow.Control(t.Context())
	command := Disconnect{Epoch: r.epoch, ID: 1, Expires: time.Now().Add(time.Minute).UnixMilli()}
	expired := command
	expired.Expires = 1
	other := command
	other.Epoch = "different"
	r.disconnect(expired)
	r.disconnect(other)
	if ctx.Err() != nil {
		t.Fatal("unexpected cancellation")
	}
	r.disconnect(command)
	if ctx.Err() == nil {
		t.Fatal("expected cancellation")
	}
}

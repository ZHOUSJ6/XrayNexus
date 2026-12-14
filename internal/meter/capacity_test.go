package meter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type dispatchFunc func(*http.Request) (*http.Response, error)

func (fn dispatchFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

// A frame accepted by the registry must always fit through the agent. A
// permanent 413 would make this and every subsequent delivery retry forever.
func TestAllValidLabelsFitReceiver(t *testing.T) {
	for _, char := range []string{"&", "\"", "\u2028"} {
		name := strings.Repeat(char, 253/len(char))
		reg := New([]byte(strings.Repeat("a", 32)), MaxFlows)
		labels := Labels{Network: "tcp", Inbound: name, Outbound: name, Domain: name, Source: "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff", Target: "2001:db8:aaaa:bbbb:cccc:dddd:eeee:fffe", User: reg.User("test"), SourcePort: 65535, TargetPort: 65535, Carrier: 1 << 55}
		for range MaxFlows {
			f := reg.Start(labels)
			if f == nil {
				t.Fatal("failed to reserve slot")
			}
			f.Download(1 << 55)
			f.Upload(1 << 55)
			f.Uncertain()
			f.End()
		}
		var pending []byte
		client := &http.Client{Transport: dispatchFunc(func(r *http.Request) (*http.Response, error) {
			defer r.Body.Close()
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Fatal(err)
			}
			res := httptest.NewRecorder()
			if pending == nil {
				pending = data
				res.WriteHeader(503)
				return res.Result(), nil
			}
			if !bytes.Equal(pending, data) {
				t.Fatal("delivery changed between attempts")
			}
			var b Batch
			if json.Unmarshal(data, &b) != nil || b.Validate(time.Now()) != nil || len(b.Flows) != MaxFlows || b.Flows[0].Labels != labels {
				t.Fatal("invalid frame")
			}
			for i, flow := range b.Flows {
				if flow.Labels != labels || flow.ID != int64(i+1) || flow.Ended == 0 || flow.Up != 1<<55 || flow.Down != 1<<55 || !flow.Partial {
					t.Fatal("lost labels, ordering, final counters or error status", i)
				}
			}
			if len(data) > MaxBody {
				t.Errorf("%q creates %d bytes, over %d limit", char, len(data), MaxBody)
			}
			t.Logf("%q: %d flows, %d bytes / %d allowed", char, len(b.Flows), len(data), MaxBody)
			res.WriteHeader(204)
			return res.Result(), nil
		})}
		if err := reg.deliver(context.Background(), client); err == nil || len(reg.active) != MaxFlows || reg.seq != 0 {
			t.Fatal("failed send prematurely retired flows")
		}
		if err := reg.deliver(context.Background(), client); err != nil {
			t.Fatal(err)
		}
		if len(reg.active) != 0 {
			t.Fatal("terminal slots not released")
		}
	}
}

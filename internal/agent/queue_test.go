package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func openTestQueue(t *testing.T, dir string, limit int64) *Queue {
	t.Helper()
	q, err := Open(dir, limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { q.Close() })
	return q
}
func TestQueueRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	q := openTestQueue(t, dir, 8)
	if other, err := Open(dir, 8); err == nil {
		other.Close()
		t.Fatal("competing agent")
	}
	for _, payload := range []string{"aaaa", "aaaa", "bbbb"} {
		if err := q.Push([]byte(payload)); err != nil {
			t.Fatal(err)
		}
	}
	if !errors.Is(q.Push([]byte("c")), errFull) {
		t.Fatal("limit not enforced")
	}
	if err := q.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".staging-dead"), []byte("partial"), 0600); err != nil {
		t.Fatal(err)
	}
	q = openTestQueue(t, dir, 8)
	for _, want := range []string{"aaaa", "bbbb"} {
		name, data, err := q.front()
		if err != nil || string(data) != want {
			t.Fatal(string(data), err)
		}
		info, err := os.Stat(q.path(name))
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("unsafe permissions")
		}
		if err := q.pop(name, len(data)); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := q.front(); !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}
func TestSenderChecksReceipt(t *testing.T) {
	q := openTestQueue(t, filepath.Join(t.TempDir(), "q"), 8192)
	token := "nx_" + strings.Repeat("a", 43)
	for _, bad := range []string{"http://example.com", "http://localhost:8080", "https://user:secret@test", "file:///tmp", "http://127.0.0.1@host"} {
		if _, err := New(q, bad, token); err == nil {
			t.Fatal("allowed", bad)
		}
	}
	requests := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("authorization")
		}
		body, _ := io.ReadAll(r.Body)
		requests <- string(body)
		switch len(requests) {
		case 1:
			http.Redirect(w, r, "/redirect", 307)
		case 2:
			json.NewEncoder(w).Encode(map[string]any{"epoch": "A", "seq": 2})
		case 3:
			w.Write(body)
		}
	}))
	defer server.Close()
	a, err := New(q, server.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	frame := []byte(`{"epoch":"A","seq":1}`)
	if err := q.Push(frame); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		err := a.send(context.Background())
		if (i == 3) != (err == nil) {
			t.Fatal(i, err)
		}
	}
	if len(requests) != 3 || q.size != 0 {
		t.Fatal("premature removal")
	}
	for range 3 {
		if <-requests != string(frame) {
			t.Fatal("mutated retry")
		}
	}
}

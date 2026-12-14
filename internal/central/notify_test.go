package central

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type notificationTransport func(*http.Request) (*http.Response, error)

func (fn notificationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestNotificationDelivery(t *testing.T) {
	// Intercept the HTTP client in memory, including Telegram's fixed hostname.
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	count, status := 0, 200
	http.DefaultTransport = notificationTransport(func(r *http.Request) (*http.Response, error) {
		count++
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatal("expected JSON POST")
		}
		var fields map[string]string
		if json.NewDecoder(r.Body).Decode(&fields) != nil || fields["text"] != "测试" {
			t.Fatal("bad notification payload")
		}
		if r.URL.Host == "api.telegram.org" {
			if r.URL.Path != "/botfixture/sendMessage" || fields["chat_id"] != "123" {
				t.Fatal("telegram payload")
			}
		} else if r.URL.Host != "127.0.0.1" {
			t.Fatal("unexpected destination")
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Location": []string{"https://other.example/"}}, Body: io.NopCloser(strings.NewReader("{}"))}, nil
	})
	n := notifiers{webhook: "http://127.0.0.1/receive", bot: "fixture", chat: "123"}
	for _, channel := range n.channels() {
		status = 200
		if err := n.send(t.Context(), channel, "测试"); err != nil {
			t.Fatal(err)
		}
		for _, code := range []int{302, 429, 503} {
			status = code
			if err := n.send(t.Context(), channel, "测试"); err == nil {
				t.Fatal("expected HTTP rejection", code)
			}
		}
	}
	n.webhook = "http://untrusted.example/receive"
	n.bot = "fake/path"
	if n.send(t.Context(), "webhook", "测试") == nil || n.send(t.Context(), "telegram", "测试") == nil || count != 8 {
		t.Fatal("invalid endpoint or follow redirect", count)
	}
}

func TestPrivateSMTP(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("separate test trust store in Linux fixture")
	}
	if addr := os.Getenv("NEXUS_SMTP_SINK_TEST"); addr != "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			t.Fatal("only a local fixture is allowed")
		}
		n := notifiers{smtp: addr, from: "from@example.invalid", to: "to@example.invalid", username: "fixture", password: "fixture"}
		err = n.send(t.Context(), "email", "测试通知")
		if (err == nil) != (os.Getenv("NEXUS_SMTP_REJECT_TEST") == "") {
			t.Fatal("unexpected mail result", err)
		}
		return
	}
	cert := httptest.NewTLSServer(nil)
	defer cert.Close()
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	for _, reject := range []string{"", "deny"} {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		listener.SetDeadline(time.Now().Add(10 * time.Second))
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPrivateSMTP$")
		cmd.Env = []string{"SSL_CERT_FILE=" + path, "NEXUS_SMTP_SINK_TEST=" + listener.Addr().String(), "NEXUS_SMTP_REJECT_TEST=" + reject}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		conn, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(6 * time.Second))
		reader := bufio.NewReader(conn)
		respond := func(expect, reply string) {
			t.Helper()
			if expect != "" {
				line, err := reader.ReadString('\n')
				if err != nil || !strings.HasPrefix(line, expect) {
					t.Fatal("missing SMTP command", expect, err)
				}
			}
			if _, err := fmt.Fprintf(conn, "%s\r\n", reply); err != nil {
				t.Fatal(err)
			}
		}
		respond("", "220 local test")
		respond("EHLO ", "250-test\r\n250 STARTTLS")
		if reject != "" {
			respond("STARTTLS", "454 TLS unavailable")
			if line, _ := reader.ReadString('\n'); line != "" {
				t.Fatal("sent data over plaintext connection")
			}
		} else {
			respond("STARTTLS", "220 negotiate")
			conn = tls.Server(conn, cert.TLS.Clone())
			reader = bufio.NewReader(conn)
			respond("EHLO ", "250-test\r\n250 AUTH PLAIN")
			respond("AUTH PLAIN ", "235 ok")
			respond("MAIL FROM:<from@example.invalid>", "250 ok")
			respond("RCPT TO:<to@example.invalid>", "250 ok")
			respond("DATA", "354 send")
			var body strings.Builder
			for body.Len() < 2048 {
				line, err := reader.ReadString('\n')
				if err != nil {
					t.Fatal(err)
				}
				if line == ".\r\n" {
					break
				}
				body.WriteString(line)
			}
			if !strings.Contains(body.String(), "测试通知") {
				t.Fatal("missing body")
			}
			respond("", "250 delivered")
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
}

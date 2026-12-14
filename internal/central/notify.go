package central

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"
)

type notifiers struct {
	webhook, bot, chat, smtp, username, password, from, to string
}

func (n notifiers) channels() []string {
	var result = []string{}
	if n.webhook != "" {
		result = append(result, "webhook")
	}
	if n.bot != "" && n.chat != "" {
		result = append(result, "telegram")
	}
	if n.smtp != "" && n.to != "" && n.from != "" {
		result = append(result, "email")
	}
	return result
}
func envNotifications() notifiers {
	return notifiers{os.Getenv("NEXUS_WEBHOOK"), os.Getenv("NEXUS_TELEGRAM_TOKEN"), os.Getenv("NEXUS_TELEGRAM_CHAT"), os.Getenv("NEXUS_SMTP"), os.Getenv("NEXUS_SMTP_USER"), os.Getenv("NEXUS_SMTP_PASSWORD"), os.Getenv("NEXUS_SMTP_FROM"), os.Getenv("NEXUS_SMTP_TO")}
}
func (n notifiers) send(ctx context.Context, channel, text string) error {
	switch channel {
	case "email":
		return n.mail(ctx, text)
	case "webhook":
		return notifyHTTP(ctx, n.webhook, map[string]string{"text": text})
	case "telegram":
		if strings.ContainsAny(n.bot, "/?#@") {
			return errors.New("invalid bot")
		}
		return notifyHTTP(ctx, "https://api.telegram.org/bot"+n.bot+"/sendMessage", map[string]string{"chat_id": n.chat, "text": text})
	}
	return errors.New("unknown channel")
}
func notifyHTTP(ctx context.Context, endpoint string, payload map[string]string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil {
		return errors.New("invalid notification endpoint")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && ip.IsLoopback()) {
		return errors.New("https required")
	}
	body, _ := json.Marshal(payload)
	request, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	client := &http.Client{Timeout: 6 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(request)
	if err != nil {
		return errors.New("notification failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return errors.New("notification rejected")
	}
	return nil
}
func (n notifiers) mail(ctx context.Context, text string) error {
	host, _, err := net.SplitHostPort(n.smtp)
	if err != nil || strings.ContainsAny(n.from+n.to, "\r\n") {
		return errors.New("invalid mail settings")
	}
	conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", n.smtp)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(8 * time.Second))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
		return err
	}
	if n.username != "" {
		if err := client.Auth(smtp.PlainAuth("", n.username, n.password, host)); err != nil {
			return err
		}
	}
	if err := client.Mail(n.from); err != nil {
		return err
	}
	if err := client.Rcpt(n.to); err != nil {
		return err
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err = io.WriteString(writer, fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: Xray Nexus alert\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", n.from, n.to, text)); err != nil {
		return err
	}
	return writer.Close()
}

// Command update is an operator-invoked host tool. It cannot be called
// remotely by a panel or node token and never reads a shell command from a feed.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"xraynexus/internal/release"
)

func run() error {
	feedURL := flag.String("feed", "", "signed HTTPS manifest URL")
	keyFile := flag.String("key", "", "trusted base64 Ed25519 public key file")
	component := flag.String("component", "node", "node, core, central, geosite, locations")
	channel := flag.String("channel", "stable", "stable or preview")
	target := flag.String("target", "", "existing artifact path")
	service := flag.String("service", "", "local systemd unit to restart and check")
	health := flag.String("health", "", "optional local health URL")
	apply := flag.Bool("apply", false, "install after verification, default check only")
	flag.Parse()
	b, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return errors.New("invalid trusted key")
	}
	f := release.Feed{URL: *feedURL, Key: key, Component: *component, Channel: *channel}
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Minute)
	defer stop()
	var m release.Manifest
	if !*apply {
		m, err = f.Check(ctx)
		interrupted, phase, pendingErr := release.Recovery(*target)
		switch {
		case pendingErr != nil:
			fmt.Fprintln(os.Stderr, "pending update:", pendingErr)
		case interrupted.Sequence > 0:
			fmt.Printf("pending %s %s %s phase=%s sha256=%s\n", interrupted.Channel, interrupted.Component, interrupted.Version, phase, interrupted.Digest)
		}
	} else {
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]*\.service$`).MatchString(*service) {
			return errors.New("explicit systemd service required")
		}
		if *health != "" {
			u, e := url.Parse(*health)
			if e != nil {
				return errors.New("invalid health endpoint")
			}
			ip, _ := netip.ParseAddr(u.Hostname())
			if !ip.IsLoopback() || u.User != nil || u.Scheme != "http" && u.Scheme != "https" {
				return errors.New("expected loopback health endpoint")
			}
		}
		m, err = f.Apply(ctx, *target, func() error {
			work, cancel := context.WithTimeout(context.Background(), 75*time.Second)
			defer cancel()
			if err := exec.CommandContext(work, "systemctl", "restart", *service).Run(); err != nil {
				return err
			}
			client := http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			consecutive := 0
			for range 15 {
				time.Sleep(time.Second)
				ok := exec.CommandContext(work, "systemctl", "is-active", "--quiet", *service).Run() == nil
				if ok && *health != "" {
					res, err := client.Get(*health)
					ok = err == nil
					if ok {
						res.Body.Close()
						ok = res.StatusCode == 200
					}
				}
				if ok {
					consecutive++
				} else {
					consecutive = 0
				}
				if consecutive == 5 {
					return nil
				}
			}
			return errors.New("service health check failed")
		})
	}
	if err != nil {
		return err
	}
	fmt.Printf("%s %s %s sha256=%s applied=%t\n", m.Channel, m.Component, m.Version, m.Digest, *apply)
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

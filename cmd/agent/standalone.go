//go:build standalone

package main

import (
	"context"
	"embed"
	"errors"
	"io/fs"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"xraynexus/internal/central"
)

//go:embed static
var console embed.FS

var version = "dev"

// panelSecret reads a required credential from NAME_FILE. The central
// deployment keeps secrets in files; the standalone panel does the same and
// never prints or logs their contents.
func panelSecret(name string) (string, error) {
	file := os.Getenv(name + "_FILE")
	if file == "" {
		return "", errors.New("set " + name + "_FILE")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", errors.New("cannot read " + name + "_FILE")
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// panelToken reads a node or control credential whose format matches the
// central server: a 46-character nx_ or nc_ bearer token.
func panelToken(name, prefix string) (string, error) {
	file := os.Getenv(name)
	if file == "" {
		return "", errors.New("set " + name)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", errors.New("cannot read " + name)
	}
	token := strings.TrimSpace(string(b))
	if len(token) != 46 || !strings.HasPrefix(token, prefix) {
		return "", errors.New(name + " must hold a " + prefix + " credential")
	}
	return token, nil
}

func runPanel(ctx context.Context, state string) error {
	if info, err := os.Lstat(state); err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("NEXUS_STATE must be a private directory")
	}
	web, err := fs.Sub(console, "static")
	if err != nil {
		return err
	}
	if _, err = fs.Stat(web, "index.html"); err != nil {
		return errors.New("missing web console: rebuild with scripts/build-standalone.sh")
	}
	listen := os.Getenv("NEXUS_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || !addr.Addr().IsLoopback() {
		return errors.New("NEXUS_LISTEN must be a numeric loopback address")
	}
	password, err := panelSecret("NEXUS_ADMIN_PASSWORD")
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(password)) < 12 || len(password) > 256 {
		return errors.New("NEXUS_ADMIN_PASSWORD must have 12 to 256 bytes")
	}
	configKey, err := panelSecret("NEXUS_CONFIG_KEY")
	if err != nil {
		return err
	}
	nodeToken, err := panelToken("NEXUS_NODE_TOKEN_FILE", "nx_")
	if err != nil {
		return err
	}
	controlToken, err := panelToken("NEXUS_CONTROL_TOKEN_FILE", "nc_")
	if err != nil {
		return err
	}
	secure := os.Getenv("NEXUS_SECURE_COOKIE")
	if secure != "" && secure != "true" && secure != "false" {
		return errors.New("NEXUS_SECURE_COOKIE must be true or false")
	}
	srv, err := central.NewLocalServer(ctx, central.LocalServerOptions{
		State:         state,
		Files:         web,
		Version:       version,
		AdminPassword: password,
		ConfigKey:     strings.TrimSpace(configKey),
		NodeToken:     nodeToken,
		ControlToken:  controlToken,
		Secure:        secure == "true",
		Geosite:       os.Getenv("NEXUS_GEOSITE"),
		Locations:     os.Getenv("NEXUS_LOCATIONS"),
	})
	if err != nil {
		return err
	}
	defer srv.Close()
	server := http.Server{Addr: listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	stopped := make(chan error, 1)
	log.Printf("Xray Nexus %s standalone panel listening on %s", version, listen)
	go func() {
		stopped <- server.ListenAndServe()
	}()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
		shutdown, finish := context.WithTimeout(context.Background(), 12*time.Second)
		defer finish()
		return server.Shutdown(shutdown)
	}
}

package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/deploy"
	"xraynexus/internal/archive"
	"xraynexus/internal/central"
)

//go:embed static
var console embed.FS
var version = "dev"

func secret(name string) (string, error) {
	v, file := os.Getenv(name), os.Getenv(name+"_FILE")
	if file == "" {
		return v, nil
	}
	if v != "" {
		return "", fmt.Errorf("set either %s or %s_FILE", name, name)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("cannot read %s_FILE", name)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

func run() error {
	listen := os.Getenv("NEXUS_LISTEN")
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "backup":
			if len(os.Args) != 3 {
				return errors.New("usage: nexus backup keygen|seal|open")
			}
			var key string
			switch os.Args[2] {
			case "keygen":
				if info, err := os.Stdout.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
					return errors.New("redirect key output to a private file")
				}
			case "seal":
				key = os.Getenv("NEXUS_BACKUP_RECIPIENT")
			case "open":
				file := os.Getenv("NEXUS_BACKUP_IDENTITY_FILE")
				secret, err := os.ReadFile(file)
				if err != nil {
					return errors.New("cannot read backup identity")
				}
				key = string(secret)
			}
			return archive.Run(os.Args[2], key, os.Stdin, os.Stdout)
		case "compose":
			fmt.Print(deploy.Compose)
			return nil
		case "init-env":
			for _, name := range []string{"POSTGRES_PASSWORD", "NEXUS_DB_PASSWORD", "NEXUS_ADMIN_PASSWORD", "NEXUS_CONFIG_KEY"} {
				b := make([]byte, 32)
				rand.Read(b)
				fmt.Printf("%s=%s\n", name, hex.EncodeToString(b))
			}
			return nil
		case "version":
			fmt.Println("Xray Nexus", version)
			return nil
		case "healthcheck":
			host, port, err := net.SplitHostPort(listen)
			if err != nil {
				return errors.New("invalid NEXUS_LISTEN")
			}
			if host == "" || host == "0.0.0.0" || host == "::" {
				host = "127.0.0.1"
			}
			scheme := "http://"
			transport := &http.Transport{}
			if mode := os.Getenv("NEXUS_TLS_MODE"); mode != "" && mode != "off" {
				scheme = "https://"
				tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: os.Getenv("NEXUS_TLS_DOMAIN")}
				if ca := os.Getenv("NEXUS_TLS_CA_FILE"); ca != "" {
					data, err := os.ReadFile(ca)
					roots := x509.NewCertPool()
					if err != nil || !roots.AppendCertsFromPEM(data) {
						return errors.New("invalid healthcheck TLS CA")
					}
					tlsConfig.RootCAs = roots
				}
				transport.TLSClientConfig = tlsConfig
			}
			client := http.Client{Timeout: 5 * time.Second, Transport: transport}
			res, err := client.Get(scheme + net.JoinHostPort(host, port) + "/healthz")
			if err != nil {
				return errors.New("central server unavailable")
			}
			defer res.Body.Close()
			if res.StatusCode != 200 {
				return errors.New("central server not ready")
			}
			return nil
		case "server":
		default:
			return errors.New("usage: nexus [server|version|healthcheck|compose|init-env|backup]")
		}
	}
	web, err := fs.Sub(console, "static")
	if err != nil {
		return err
	}
	if _, err = fs.Stat(web, "index.html"); err != nil {
		return errors.New("missing web console: run npm --prefix web run build before go build")
	}
	password, err := secret("NEXUS_ADMIN_PASSWORD")
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(password)) < 12 || len(password) > 256 {
		return errors.New("NEXUS_ADMIN_PASSWORD must have 12 to 256 bytes")
	}
	dsn, err := secret("DATABASE_URL")
	if err != nil {
		return err
	}
	if dsn == "" && os.Getenv("PGHOST") == "" {
		return errors.New("configure DATABASE_URL or PGHOST and PostgreSQL connection settings")
	}
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return errors.New("invalid database configuration")
	}
	if os.Getenv("PGPASSWORD_FILE") != "" {
		cfg.ConnConfig.Password, err = secret("PGPASSWORD")
		if err != nil {
			return err
		}
	}
	cfg.MaxConns = 8
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	cfg.ConnConfig.RuntimeParams["timezone"] = "UTC"
	cfg.ConnConfig.RuntimeParams["application_name"] = "xray-nexus"
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	db, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return errors.New("cannot create database pool")
	}
	defer db.Close()
	boot, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for db.Ping(boot) != nil {
		select {
		case <-boot.Done():
			return errors.New("PostgreSQL not ready: check database host, credentials and TLS")
		case <-time.After(2 * time.Second):
		}
	}
	if err = central.Migrate(boot, db); err != nil {
		return errors.New("database migration failed: check schema version and permissions")
	}
	configKey, err := secret("NEXUS_CONFIG_KEY")
	if err != nil {
		return err
	}
	geoAuto := os.Getenv("NEXUS_GEOIP_AUTO")
	if geoAuto != "" && geoAuto != "true" && geoAuto != "false" {
		return errors.New("NEXUS_GEOIP_AUTO must be true or false")
	}
	rules, err := central.LoadRulesWithRegion(boot, db, os.Getenv("NEXUS_GEOSITE"), os.Getenv("NEXUS_LOCATIONS"), os.Getenv("NEXUS_IP2REGION"))
	if err != nil {
		return err
	}
	if err = rules.ConfigureGeoIP(boot, geoAuto == "false", os.Getenv("NEXUS_GEOIP_URL"), os.Getenv("NEXUS_GEOSITE_URL")); err != nil {
		return err
	}
	if err = rules.ConfigureRegionURL(boot, os.Getenv("NEXUS_REGION_URL")); err != nil {
		return err
	}
	vault, err := central.OpenVault(boot, db, configKey)
	if err != nil {
		return err
	}
	certificates, err := central.NewTLS(boot, db, vault, os.Getenv("NEXUS_TLS_MODE"), os.Getenv("NEXUS_TLS_DOMAIN"), os.Getenv("NEXUS_ACME_EMAIL"), os.Getenv("NEXUS_ACME_ACCEPT_TOS") == "true")
	cancel()
	if err != nil {
		return err
	}
	secure := os.Getenv("NEXUS_SECURE_COOKIE")
	if secure != "" && secure != "true" && secure != "false" {
		return errors.New("NEXUS_SECURE_COOKIE must be true or false")
	}
	panel, err := central.NewPanelAccess(os.Getenv("NEXUS_ADMIN_ALLOW"), os.Getenv("NEXUS_ADMIN_DENY"))
	if err != nil {
		return err
	}
	server := http.Server{Addr: listen, TLSConfig: certificates.Config, Handler: central.Handler(db, web, version, password, secure == "true" || certificates.Config != nil, vault, panel, rules, certificates), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	go central.RunMaintenance(ctx, db)
	go central.RunAlerts(ctx, db, certificates)
	go rules.RunGeoIPUpdater(ctx, db)
	stopped := make(chan error, 1)
	log.Printf("Xray Nexus %s central server listening on %s", version, listen)
	go func() {
		if server.TLSConfig != nil {
			stopped <- server.ListenAndServeTLS("", "")
			return
		}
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

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

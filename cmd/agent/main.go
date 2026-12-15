package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"xraynexus/internal/agent"
	"xraynexus/internal/supervisor"
)

func run() error {
	state := os.Getenv("NEXUS_STATE")
	if !filepath.IsAbs(state) {
		return errors.New("set NEXUS_STATE to an absolute private directory")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) > 1 && os.Args[1] == "supervise" {
		token, err := os.ReadFile(os.Getenv("NEXUS_CONTROL_TOKEN_FILE"))
		if err != nil {
			return errors.New("cannot read NEXUS_CONTROL_TOKEN_FILE")
		}
		dir := filepath.Join(state, "core")
		core, err := coreExecutable(dir)
		if err != nil {
			return err
		}
		work := os.Getenv("NEXUS_WORKDIR")
		if work == "" {
			work = dir
		}
		if !filepath.IsAbs(work) {
			return errors.New("use an absolute NEXUS_WORKDIR")
		}
		var drainTimeout time.Duration
		if value := os.Getenv("NEXUS_DRAIN_TIMEOUT"); value != "" {
			d, err := time.ParseDuration(value)
			if err != nil || d < 5*time.Second || d > 30*time.Minute {
				return errors.New("NEXUS_DRAIN_TIMEOUT must be 5s to 30m")
			}
			drainTimeout = d
		}
		m, err := supervisor.Open(supervisor.Settings{Core: core, Directory: dir, Workdir: work, MeterSocket: filepath.Join(state, "meter.sock"), DrainTimeout: drainTimeout})
		if err != nil {
			return err
		}
		defer m.Close()
		return m.Run(ctx, os.Getenv("NEXUS_CENTRAL"), strings.TrimSpace(string(token)))
	}
	if len(os.Args) > 1 && os.Args[1] == "panel" {
		return runPanel(ctx, state)
	}
	if len(os.Args) > 1 && os.Args[1] != "agent" {
		return errors.New("usage: nexus-node agent|supervise|panel")
	}
	limit := 64
	if value := os.Getenv("NEXUS_QUEUE_MIB"); value != "" {
		var err error
		limit, err = strconv.Atoi(value)
		if err != nil || limit < 8 || limit > 4096 {
			return errors.New("NEXUS_QUEUE_MIB must be 8 to 4096")
		}
	}
	token, err := os.ReadFile(os.Getenv("NEXUS_NODE_TOKEN_FILE"))
	if err != nil {
		return errors.New("cannot read NEXUS_NODE_TOKEN_FILE")
	}
	q, err := agent.Open(state, int64(limit)<<20)
	if err != nil {
		return err
	}
	defer q.Close()
	a, err := agent.New(q, os.Getenv("NEXUS_CENTRAL"), strings.TrimSpace(string(token)))
	if err != nil {
		return err
	}
	return a.Serve(ctx)
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

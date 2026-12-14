package migration

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidationEnvironment(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "fixture")
	if err := os.WriteFile(file, []byte(`#!/bin/sh
test -z "${NEXUS_ADMIN_PASSWORD:-}" && test -z "${NEXUS_CONFIG_KEY:-}" && test -z "${PGPASSWORD:-}" && test -z "${DATABASE_URL:-}" && test -z "${NEXUS_CONTROL_TOKEN_FILE:-}"
`), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateCore(file); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"NEXUS_ADMIN_PASSWORD", "NEXUS_CONFIG_KEY", "PGPASSWORD", "DATABASE_URL", "NEXUS_CONTROL_TOKEN_FILE"} {
		t.Setenv(key, "fixture-only")
	}
	if result := TestConfig(t.Context(), file, dir, []byte("{}")); !result.OK {
		t.Fatal("preflight must isolate environment", result.ExitCode)
	}
	link := filepath.Join(dir, "pointer")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateCore(link); err == nil {
		t.Error("symbolic link accepted")
	}
	if err := os.Chmod(file, 0777); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateCore(file); err == nil {
		t.Error("writable file accepted")
	}
}

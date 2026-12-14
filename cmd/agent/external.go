//go:build !bundled

package main

import (
	"errors"
	"os"
	"path/filepath"
)

func coreExecutable(_ string) (string, error) {
	path := os.Getenv("NEXUS_XRAY")
	if !filepath.IsAbs(path) {
		return "", errors.New("unbundled builds require absolute NEXUS_XRAY")
	}
	return path, nil
}

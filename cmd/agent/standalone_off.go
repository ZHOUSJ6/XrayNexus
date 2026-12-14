//go:build !standalone

package main

import (
	"context"
	"errors"
)

// runPanel exists only in standalone builds. The split deployment keeps the
// agent and supervisor binary free of the panel, its storage and its driver.
func runPanel(context.Context, string) error {
	return errors.New("panel requires the standalone build")
}

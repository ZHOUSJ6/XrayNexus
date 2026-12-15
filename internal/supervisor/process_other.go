//go:build !linux

package supervisor

import (
	"os"
	"os/exec"
	"syscall"
)

func bindChild(c *exec.Cmd) {}

func drainChild(p *os.Process) error { return p.Signal(syscall.SIGTERM) }

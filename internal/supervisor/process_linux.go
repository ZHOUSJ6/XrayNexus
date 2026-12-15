//go:build linux

package supervisor

import (
	"os"
	"os/exec"
	"syscall"
)

func bindChild(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} }

func drainChild(p *os.Process) error { return p.Signal(syscall.SIGUSR2) }

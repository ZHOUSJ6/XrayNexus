//go:build linux

package supervisor

import (
	"os/exec"
	"syscall"
)

func bindChild(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL} }

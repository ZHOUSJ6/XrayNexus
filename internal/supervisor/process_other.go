//go:build !linux

package supervisor

import "os/exec"

func bindChild(c *exec.Cmd) {}

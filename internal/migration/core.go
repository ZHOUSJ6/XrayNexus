package migration

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const coreTestTimeout = 90 * time.Second

// CoreResult records only the verdict of a core validation run. The
// subprocess may print addresses, UUIDs or keys, so neither stdout nor
// stderr is captured or echoed anywhere.
type CoreResult struct {
	Ran      bool
	OK       bool
	ExitCode int
	Timeout  bool
	Err      string
}

// ValidateCore checks that the operator-supplied core path is an absolute,
// executable regular file. "Trusted" means the operator chose it; this tool
// adds only the basic sanity gates above, no signature or hash pinning.
func ValidateCore(path string) (string, error) {
	if path == "" {
		return "", errors.New("需显式提供本机核心可执行文件路径（-core）")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("核心路径需为绝对路径，收到 %q", path)
	}
	resolved := filepath.Clean(path)
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("核心文件不可读: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("核心路径 %s 不是常规文件", resolved)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("核心文件 %s 没有可执行权限", resolved)
	}
	return resolved, nil
}

// TestConfig runs `core run -test -format json -c stdin:` with the config on
// stdin and the original working directory, so relative asset and cert paths
// resolve exactly as they do for the running service. Output is discarded;
// only exit status and the verdict are reported.
func TestConfig(ctx context.Context, core, workDir string, config []byte) CoreResult {
	res := CoreResult{}
	run, stop := context.WithTimeout(ctx, coreTestTimeout)
	defer stop()
	cmd := exec.CommandContext(run, core, "run", "-test", "-format", "json", "-c", "stdin:")
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Stdin = bytes.NewReader(config)
	// Both streams are dropped: config details must not reach the terminal
	// or any log through the core's own output.
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.Env = os.Environ()
	res.Ran = true
	err := cmd.Run()
	var exit *exec.ExitError
	switch {
	case err == nil:
		res.OK = true
	case errors.As(err, &exit):
		res.ExitCode = exit.ExitCode()
		res.Err = fmt.Sprintf("核心校验未通过（退出码 %d，输出已忽略）", exit.ExitCode())
	case errors.Is(err, context.DeadlineExceeded):
		res.Timeout = true
		res.Err = "核心校验超时，已终止子进程"
	default:
		res.Err = "核心进程无法启动: " + err.Error()
	}
	return res
}

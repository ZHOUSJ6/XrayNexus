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
	"syscall"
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
// executable regular file under the running user's control: not a symbolic
// link, not writable by group or others, and owned by the running user or by
// root (a system-installed core). Anything another local account could edit
// or redirect is refused. "Trusted" still means the operator chose it; this
// tool adds only the sanity gates above, no signature or hash pinning.
func ValidateCore(path string) (string, error) {
	if path == "" {
		return "", errors.New("需显式提供本机核心可执行文件路径（-core）")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("核心路径需为绝对路径，收到 %q", path)
	}
	resolved := filepath.Clean(path)
	// Lstat, never Stat: a symbolic link would let another local account
	// redirect execution to a file the operator never chose.
	info, err := os.Lstat(resolved)
	if err != nil {
		return "", fmt.Errorf("核心文件不可读: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("核心路径 %s 是符号链接", resolved)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("核心路径 %s 不是常规文件", resolved)
	}
	if info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("核心文件 %s 没有可执行权限", resolved)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return "", fmt.Errorf("核心文件 %s 不能被同组或其他用户写入", resolved)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || (st.Uid != uint32(os.Geteuid()) && st.Uid != 0) {
		return "", fmt.Errorf("核心文件 %s 的所有者必须是当前用户或 root", resolved)
	}
	return resolved, nil
}

// coreTestEnvWhitelist is the complete environment of the core test run: the
// variables Xray uses to locate its local asset files (with the $HOME-based
// default root) and to resolve the system certificate pool. Management
// variables never cross the boundary — the subprocess's environment must not
// expose the config key, passwords or tokens — and no inherited variable can
// redirect how the core resolves files relative to the original working
// directory.
var coreTestEnvWhitelist = []string{
	"XRAY_LOCATION_ASSET", "XRAY_LOCATION_CONFIG",
	"V2RAY_LOCATION_ASSET", "V2RAY_LOCATION_CONFIG",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
	"HOME",
}

func coreTestEnviron() []string {
	env := make([]string, 0, len(coreTestEnvWhitelist))
	for _, name := range coreTestEnvWhitelist {
		if v, ok := os.LookupEnv(name); ok {
			env = append(env, name+"="+v)
		}
	}
	return env
}

// TestConfig runs `core run -test -format json -c stdin:` with the config on
// stdin and the original working directory, so relative asset and cert paths
// resolve exactly as they do for the running service. The subprocess
// environment is the fixed whitelist from coreTestEnvWhitelist, never
// os.Environ(). Output is discarded; only exit status and the verdict are
// reported.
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
	cmd.Env = coreTestEnviron()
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

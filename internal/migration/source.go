package migration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ProcSource describes where a running core loads its configuration from.
// It is derived from /proc only; nothing here talks to the core process.
type ProcSource struct {
	Cmdline  []string
	CWD      string
	Config   string // resolved absolute path of the single config file
	Implicit bool   // no -c/-config argument; default config.json in cwd
}

// ErrAmbiguous marks configuration sources this tool refuses to guess.
// Multi-file merges, confdir and implicit defaults that cannot be pinned to
// exactly one file all land here on purpose: migrating the wrong source is
// worse than refusing.
var ErrAmbiguous = errors.New("配置来源不明确")

// procCmdline returns the NUL-split argv of a process on Linux.
func procCmdline(pid int) ([]string, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("MainPID 无效（%d）", pid)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return nil, fmt.Errorf("无法读取进程 %d 命令行: %w", pid, err)
	}
	var args []string
	for _, a := range strings.Split(string(raw), "\x00") {
		if a != "" {
			args = append(args, a)
		}
	}
	if len(args) == 0 {
		return nil, fmt.Errorf("进程 %d 命令行为空", pid)
	}
	return args, nil
}

// procCWD resolves the working directory a process was started in. Relative
// config and asset paths in the unit refer to this directory.
func procCWD(pid int) (string, error) {
	if pid <= 0 {
		return "", fmt.Errorf("MainPID 无效（%d）", pid)
	}
	cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil {
		return "", fmt.Errorf("无法读取进程 %d 工作目录: %w", pid, err)
	}
	if cwd == "" || !filepath.IsAbs(cwd) {
		return "", fmt.Errorf("进程 %d 工作目录不是绝对路径", pid)
	}
	return filepath.Clean(cwd), nil
}

// flagValue extracts the value of a `-name value` or `-name=value` argument.
// It returns the flag kind so confdir can be rejected even when ignored.
func scanConfigArgs(args []string) (configs []string, confdir bool, err error) {
	for i := 1; i < len(args); i++ {
		arg := args[i]
		name, inline, hasInline := strings.Cut(arg, "=")
		name = strings.TrimLeft(name, "-")
		switch name {
		case "confdir":
			confdir = true
			if !hasInline {
				i++
			}
		case "c", "config":
			var value string
			if hasInline {
				value = inline
			} else {
				if i+1 >= len(args) {
					return nil, false, fmt.Errorf("%w: %s 参数缺少取值", ErrAmbiguous, arg)
				}
				i++
				value = args[i]
				if strings.HasPrefix(value, "-") {
					return nil, false, fmt.Errorf("%w: %s 的取值形如参数", ErrAmbiguous, arg)
				}
			}
			if value == "" || value == "stdin:" || strings.HasPrefix(value, "-") {
				return nil, false, fmt.Errorf("%w: 配置参数取值 %q 不是磁盘文件", ErrAmbiguous, value)
			}
			configs = append(configs, value)
		}
	}
	return configs, confdir, nil
}

// ResolveProcSource reconstructs the single configuration file a running
// core was started with. The unit may launch the binary with either the
// classic `xray -c …` form or `xray run -c …`; both scan the same way.
func ResolveProcSource(pid int) (ProcSource, error) {
	args, err := procCmdline(pid)
	if err != nil {
		return ProcSource{}, err
	}
	cwd, err := procCWD(pid)
	if err != nil {
		return ProcSource{}, err
	}
	src := ProcSource{Cmdline: args, CWD: cwd}

	configs, confdir, err := scanConfigArgs(args)
	if err != nil {
		return ProcSource{}, err
	}
	if confdir {
		return ProcSource{}, fmt.Errorf("%w: 不支持 confdir 目录形式，仅迁移单一配置文件", ErrAmbiguous)
	}
	switch len(configs) {
	case 0:
		candidate := filepath.Join(cwd, "config.json")
		info, statErr := os.Stat(candidate)
		if statErr != nil || !info.Mode().IsRegular() {
			return ProcSource{}, fmt.Errorf("%w: 未发现 -c/-config 参数，且 %s 下没有 config.json 常规文件", ErrAmbiguous, cwd)
		}
		src.Config = candidate
		src.Implicit = true
	case 1:
		resolved := configs[0]
		if !filepath.IsAbs(resolved) {
			resolved = filepath.Join(cwd, resolved)
		}
		resolved = filepath.Clean(resolved)
		info, statErr := os.Stat(resolved)
		if statErr != nil {
			return ProcSource{}, fmt.Errorf("进程参数指向的配置文件不可读: %w", statErr)
		}
		if !info.Mode().IsRegular() {
			return ProcSource{}, fmt.Errorf("%w: 配置路径 %s 不是常规文件（目录形式不支持）", ErrAmbiguous, resolved)
		}
		src.Config = resolved
	default:
		return ProcSource{}, fmt.Errorf("%w: 进程参数包含 %d 个配置文件，多文件合并不受支持", ErrAmbiguous, len(configs))
	}
	return src, nil
}

// ResolveExplicitConfig validates an operator-supplied -config path. It is
// allowed to override the discovered source, and the caller must say so.
func ResolveExplicitConfig(path string) (string, error) {
	if path == "" {
		return "", errors.New("配置路径为空")
	}
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("配置路径需为绝对路径，收到 %q", path)
	}
	resolved := filepath.Clean(path)
	info, err := os.Stat(resolved)
	if err != nil {
		return "", fmt.Errorf("配置文件不可读: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("配置路径 %s 不是常规文件", resolved)
	}
	return resolved, nil
}

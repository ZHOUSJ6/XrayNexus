// Package migration performs a read-only preflight inspection of an existing
// single-file Xray systemd service and a guarded, reversible handover to a
// panel-managed service on the same host. The package never deletes or
// disables a unit, never changes enablement, never runs a shell, and never
// echoes configuration content or subprocess output: both can contain
// credentials.
package migration

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Version stamps stage state files so a later switch or restore can refuse a
// stage written by an incompatible layout instead of guessing.
const Version = "0.1.0"

var unitNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.@-]*\.service$`)

// CheckUnit accepts only plain systemd service names. Every unit string that
// reaches systemctl passes through here, so it can always be handed over as a
// single argv entry with no shell quoting involved.
func CheckUnit(name string) error {
	if name == "" {
		return errors.New("需显式提供 systemd 服务名")
	}
	if !unitNamePattern.MatchString(name) {
		return fmt.Errorf("服务名需为不含空白与路径分隔符的 .service 单元名，收到 %q", name)
	}
	return nil
}

const systemctlTimeout = 20 * time.Second

// UnitStatus carries exactly the unit fields the preflight and the handover
// guards need. All of them are operational metadata; none include secrets.
type UnitStatus struct {
	Name          string
	MainPID       int
	ActiveState   string
	UnitFileState string
	FragmentPath  string
}

// ShowUnit asks systemd for the properties this tool acts on and nothing
// else. Unknown units surface as an error from systemctl itself.
func ShowUnit(ctx context.Context, name string) (UnitStatus, error) {
	if err := CheckUnit(name); err != nil {
		return UnitStatus{}, err
	}
	run, stop := context.WithTimeout(ctx, systemctlTimeout)
	defer stop()
	out, err := exec.CommandContext(run, "systemctl", "show", name,
		"--property=MainPID",
		"--property=ActiveState",
		"--property=UnitFileState",
		"--property=FragmentPath",
		"--no-pager",
	).Output()
	if err != nil {
		return UnitStatus{}, fmt.Errorf("查询 systemd 单元 %s 失败: %w", name, err)
	}
	var st UnitStatus
	st.Name = name
	for _, line := range strings.Split(string(out), "\n") {
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		value = strings.TrimSpace(value)
		switch key {
		case "MainPID":
			if pid, perr := strconv.Atoi(value); perr == nil {
				st.MainPID = pid
			}
		case "ActiveState":
			st.ActiveState = value
		case "UnitFileState":
			st.UnitFileState = value
		case "FragmentPath":
			st.FragmentPath = value
		}
	}
	if st.ActiveState == "" {
		return UnitStatus{}, fmt.Errorf("systemctl 未返回单元 %s 的 ActiveState", name)
	}
	return st, nil
}

// IsActive reports whether systemd considers the unit active. An error means
// the question could not be answered; handover code must treat that as
// unknown and refuse to act, never as "not active".
func IsActive(ctx context.Context, name string) (bool, error) {
	if err := CheckUnit(name); err != nil {
		return false, err
	}
	run, stop := context.WithTimeout(ctx, systemctlTimeout)
	defer stop()
	err := exec.CommandContext(run, "systemctl", "is-active", "--quiet", name).Run()
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch code := exit.ExitCode(); code {
		case 0:
			return true, nil
		case 3: // systemd's defined "inactive" answer
			return false, nil
		default:
			return false, fmt.Errorf("无法确认单元 %s 状态（退出码 %d）", name, code)
		}
	}
	if err != nil {
		return false, fmt.Errorf("查询单元 %s 状态失败: %w", name, err)
	}
	return true, nil
}

// StartUnit brings a unit up. Enablement state is deliberately out of reach:
// this package has no code path to enable, disable, mask or uninstall.
func StartUnit(ctx context.Context, name string) error {
	return controlUnit(ctx, "start", name)
}

// StopUnit brings a unit down without touching its enablement state.
func StopUnit(ctx context.Context, name string) error {
	return controlUnit(ctx, "stop", name)
}

func controlUnit(ctx context.Context, action, name string) error {
	if err := CheckUnit(name); err != nil {
		return err
	}
	run, stop := context.WithTimeout(ctx, systemctlTimeout)
	defer stop()
	if err := exec.CommandContext(run, "systemctl", action, name).Run(); err != nil {
		// The wrapped error can only carry the exit status; combined output
		// is never captured, so nothing from systemd's stderr is echoed.
		return fmt.Errorf("systemctl %s %s 失败: %w", action, name, err)
	}
	return nil
}

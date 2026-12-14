package migration

import (
	"context"
	"errors"
	"fmt"
	"time"
)

const handoverWait = 30 * time.Second

// Result tells the operator what the handover ended in. ManualSteps holds
// systemctl commands to type by hand when the tool could not finish or
// verify automatically; they are rendered verbatim and contain no secrets.
type Result struct {
	Action      string
	RolledBack  bool
	ManualSteps []string
}

// Handover guards shared by switch and restore. Both refuse to run without
// -confirm, with unnamed or identical units, or against a stage whose
// fingerprint no longer matches its state record.
type Handover struct {
	From    string // original service, e.g. xray.service
	To      string // target panel service
	Stage   string // stage directory written by inspect
	Confirm bool
}

func preflight(ctx context.Context, h Handover) (*State, error) {
	if !h.Confirm {
		return nil, errors.New("缺少 -confirm，拒绝执行任何变更操作")
	}
	if err := CheckUnit(h.From); err != nil {
		return nil, err
	}
	if err := CheckUnit(h.To); err != nil {
		return nil, err
	}
	if h.From == h.To {
		return nil, errors.New("原服务与目标服务不能是同一单元")
	}
	if h.Stage == "" {
		return nil, errors.New("需显式提供 inspect 生成的 stage 目录（-stage）")
	}
	st, err := VerifyStage(h.Stage)
	if err != nil {
		return nil, err
	}
	if st.Mode != "live" || st.Unit == "" {
		return nil, errors.New("stage 来自离线预检或缺少原服务记录，无法作为切换依据")
	}
	if !st.CompleteOK {
		return nil, fmt.Errorf("stage 预检未完全通过（静态检查或核心校验存在失败），拒绝自动切换")
	}
	if err := CheckUnit(st.Unit); err != nil || st.Unit != h.From {
		return nil, fmt.Errorf("stage 记录的原服务是 %q，与 -from %q 不一致", st.Unit, h.From)
	}
	// The unit the stage was built from must still be the same unit file; a
	// renamed or replaced unit invalidates the recorded recovery path.
	cur, err := ShowUnit(ctx, st.Unit)
	if err != nil {
		return nil, err
	}
	if st.FragmentPath != "" && cur.FragmentPath != st.FragmentPath {
		return nil, fmt.Errorf("单元 %s 的 FragmentPath 已从 %s 变为 %s，检查记录失效，拒绝继续", st.Unit, st.FragmentPath, cur.FragmentPath)
	}
	return st, nil
}

// Switch performs the guarded cutover. Preconditions are checked, then the
// original service is stopped and the target service started. If the target
// does not come up, the target is stopped again and the original service is
// restored to its recorded state. Application-layer health probing stays
// with the panel: this tool only verifies that systemd reports the target
// active, and says so in its output.
func Switch(ctx context.Context, h Handover) (*Result, error) {
	st, err := preflight(ctx, h)
	if err != nil {
		return nil, err
	}
	res := &Result{Action: "switch"}

	cur, err := ShowUnit(ctx, h.From)
	if err != nil {
		return res, err
	}
	if cur.ActiveState != st.ActiveState {
		return res, fmt.Errorf("原服务 %s 当前状态 %s 与检查记录 %s 不一致，拒绝自动切换", h.From, cur.ActiveState, st.ActiveState)
	}
	target, err := ShowUnit(ctx, h.To)
	if err != nil {
		return res, err
	}
	if target.ActiveState != "inactive" {
		return res, fmt.Errorf("目标服务 %s 当前状态为 %s，需先停止后才能切换", h.To, target.ActiveState)
	}

	if err := StopUnit(ctx, h.From); err != nil {
		res.ManualSteps = manualSteps(h)
		return res, fmt.Errorf("停止原服务失败，未做任何进一步变更: %w", err)
	}
	if err := StartUnit(ctx, h.To); err != nil {
		return res, rollback(ctx, h, st, res, fmt.Errorf("启动目标服务失败: %w", err))
	}
	if !awaitActive(ctx, h.To) {
		return res, rollback(ctx, h, st, res, fmt.Errorf("目标服务 %s 在 %s 内未进入 active 状态", h.To, handoverWait))
	}
	return res, nil
}

// Restore returns the host to the state recorded at inspection time: the
// target service is stopped and the original service is brought back to its
// recorded active state. Enablement is never touched.
func Restore(ctx context.Context, h Handover) (*Result, error) {
	st, err := preflight(ctx, h)
	if err != nil {
		return nil, err
	}
	res := &Result{Action: "restore"}

	target, err := ShowUnit(ctx, h.To)
	if err != nil {
		return res, err
	}
	if target.ActiveState != "inactive" {
		if err := StopUnit(ctx, h.To); err != nil {
			res.ManualSteps = manualSteps(h)
			return res, fmt.Errorf("停止目标服务失败: %w", err)
		}
	}
	if st.ActiveState != "active" {
		// The original service was not running at inspection time; restoring
		// means leaving it stopped and nothing else.
		return res, nil
	}
	if err := StartUnit(ctx, h.From); err != nil {
		res.ManualSteps = manualSteps(h)
		return res, fmt.Errorf("启动原服务失败: %w", err)
	}
	if !awaitActive(ctx, h.From) {
		res.ManualSteps = manualSteps(h)
		return res, fmt.Errorf("原服务 %s 未进入 active 状态，请按手动步骤核查", h.From)
	}
	return res, nil
}

// rollback stops the target again and brings the original service back. A
// rollback that cannot be verified produces explicit manual steps; it never
// silently claims success.
func rollback(ctx context.Context, h Handover, st *State, res *Result, cause error) error {
	res.ManualSteps = manualSteps(h)
	stopErr := StopUnit(ctx, h.To)
	if stopErr != nil {
		return fmt.Errorf("%w；回滚时停止目标服务也失败", cause)
	}
	if st.ActiveState != "active" {
		res.RolledBack = true
		res.ManualSteps = nil
		return fmt.Errorf("%w；目标服务已停止，原服务保持检查时（未运行）状态", cause)
	}
	if err := StartUnit(ctx, h.From); err != nil {
		return fmt.Errorf("%w；回滚启动原服务失败", cause)
	}
	if !awaitActive(ctx, h.From) {
		return fmt.Errorf("%w；原服务已启动但未确认 active，请立即人工核查", cause)
	}
	res.RolledBack = true
	res.ManualSteps = nil
	return fmt.Errorf("%w；已回滚，原服务 %s 恢复运行", cause, h.From)
}

func manualSteps(h Handover) []string {
	return []string{
		"systemctl stop " + h.To,
		"systemctl start " + h.From,
		"systemctl is-active " + h.From,
	}
}

// awaitActive polls systemctl until the unit is active or the window closes.
// An unanswerable query counts as not active; the caller then rolls back.
func awaitActive(ctx context.Context, name string) bool {
	deadline := time.Now().Add(handoverWait)
	for {
		active, err := IsActive(ctx, name)
		if err == nil && active {
			return true
		}
		if ctx.Err() != nil || time.Now().After(deadline) {
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

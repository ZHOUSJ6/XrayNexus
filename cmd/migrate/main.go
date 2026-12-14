// Command migrate is the operator-side tool for migrating an existing
// single-file Xray systemd service to a panel-managed service on the same
// Linux host. inspect is read-only and writes a private stage directory;
// switch and restore only start and stop explicitly named units, never
// delete, disable or change enablement. It takes no shell, prints no
// configuration content and no subprocess output.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"xraynexus/internal/migration"
)

const usageText = `用法:
  nexus-migrate inspect -unit xray.service -core /abs/xray -stage /abs/private-new [-config /abs/config.json]
  nexus-migrate inspect -config /abs/config.json [-core /abs/xray] -stage /abs/private-new   # 离线预检，不带 -unit
  nexus-migrate switch  -confirm -from xray.service -to xray-nexus.service -stage /abs/private-new
  nexus-migrate restore -confirm -from xray.service -to xray-nexus.service -stage /abs/private-new

inspect 只读预检并新建 0700 stage 目录；switch/restore 需显式 -confirm，
且要求 stage 指纹、原服务与目标服务状态全部匹配才执行。`

func inspectCmd(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, usageText) }
	unit := fs.String("unit", "", "现有 Xray 的 systemd 服务名（离线预检时留空）")
	core := fs.String("core", "", "本机可信核心可执行文件的绝对路径")
	stage := fs.String("stage", "", "要新建的 0700 stage 目录绝对路径")
	config := fs.String("config", "", "显式配置文件绝对路径；在线时覆盖进程参数发现，离线时必填")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *stage == "" {
		return errors.New("需提供 -stage 绝对路径；工具不会覆盖已存在的目录")
	}
	if *unit == "" && *config == "" {
		return errors.New("需提供 -unit（在线预检）或 -config（离线预检）其一")
	}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Minute)
	defer stop()
	rep, err := migration.Inspect(ctx, migration.Options{
		Unit:   *unit,
		Core:   *core,
		Stage:  *stage,
		Config: *config,
	})
	if rep != nil && rep.OverrideNotice != "" {
		fmt.Println("提示:", rep.OverrideNotice)
	}
	if rep != nil && rep.ImplicitSource {
		fmt.Println("提示: 进程未带 -c/-config 参数，配置来源为工作目录下的默认 config.json")
	}
	if err != nil {
		return err
	}
	printReport(rep)
	if !rep.State.CompleteOK {
		return errors.New("预检存在未通过项，详见上方输出；stage 已保留现场证据")
	}
	return nil
}

func printReport(rep *migration.Report) {
	st := rep.State
	fmt.Println("== Xray 迁移预检 ==")
	fmt.Println("模式:", map[string]string{"live": "在线（systemd + /proc）", "offline": "离线（仅配置文件）"}[rep.Mode])
	if st.Unit != "" {
		fmt.Printf("单元: %s  ActiveState=%s  UnitFileState=%s  MainPID=%d\n", st.Unit, st.ActiveState, st.UnitFileState, st.MainPID)
		if st.FragmentPath != "" {
			fmt.Println("单元文件:", st.FragmentPath)
		}
	}
	fmt.Println("配置文件:", st.ConfigPath, "（覆盖发现来源:", yesNo(st.ConfigOverride), "）")
	if st.WorkDir != "" {
		fmt.Println("校验工作目录:", st.WorkDir)
	}
	fmt.Printf("指纹: %s  大小: %d 字节\n", short(st.Fingerprint), st.ConfigBytes)
	fmt.Printf("静态摘要: 入站=%d 出站=%d 路由=%d 用户=%d\n",
		st.Summary.Inbounds, st.Summary.Outbounds, st.Summary.Rules, st.Summary.Clients)
	if st.CheckErr != "" {
		fmt.Println("静态检查: 未通过 —", st.CheckErr)
	} else {
		fmt.Println("静态检查: 通过")
	}
	if len(st.Paths) > 0 {
		fmt.Println("引用文件:")
		for _, p := range st.Paths {
			fmt.Printf("  [%s] %s  %s\n", p.Kind, p.Path, present(p.Exists))
		}
	}
	if st.GeoRules {
		if len(st.GeoStored) > 0 {
			fmt.Println("地理规则库:", strings.Join(st.GeoStored, ", "))
		} else {
			fmt.Println("地理规则库: 配置引用了 geoip/geosite，但常见目录未找到 .dat 文件，核心校验或运行期可能失败")
		}
	}
	switch {
	case !st.CoreTest.Ran:
		fmt.Println("核心校验: 未执行（离线预检未提供 -core）")
	case st.CoreTest.OK:
		fmt.Println("核心校验: 通过（run -test，子进程输出已忽略）")
	case st.CoreTest.Timeout:
		fmt.Println("核心校验: 超时终止")
	default:
		fmt.Println("核心校验:", st.CoreTest.Err)
	}
	if st.CompleteOK {
		fmt.Println("结论: 预检通过，stage 已就绪")
	} else {
		fmt.Println("结论: 存在未通过项")
	}
	fmt.Printf("stage: %s（0700 目录，内含 config.json 字节级副本、state.json 脱敏记录、RESTORE.md 恢复指引）\n", rep.Stage)
	if rep.Mode == "live" && st.Unit != "" {
		fmt.Printf("后续切换（先在新面板保存同版候选并确认启动）:\n  nexus-migrate switch -confirm -from %s -to <目标服务> -stage %s\n", st.Unit, rep.Stage)
	}
}

func switchCmd(args []string, restore bool) error {
	name := "switch"
	if restore {
		name = "restore"
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, usageText) }
	confirm := fs.Bool("confirm", false, "显式确认执行变更操作")
	from := fs.String("from", "", "原 Xray systemd 服务名")
	to := fs.String("to", "", "新面板 systemd 服务名")
	stage := fs.String("stage", "", "inspect 生成的 stage 目录绝对路径")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Minute)
	defer stop()
	h := migration.Handover{From: *from, To: *to, Stage: *stage, Confirm: *confirm}
	var res *migration.Result
	var err error
	if restore {
		res, err = migration.Restore(ctx, h)
	} else {
		res, err = migration.Switch(ctx, h)
	}
	if res != nil {
		for _, step := range res.ManualSteps {
			fmt.Println("手动恢复步骤:", step)
		}
	}
	if err != nil {
		if res != nil && res.RolledBack {
			fmt.Println("已自动回滚，原服务恢复运行；未删除、未禁用任何单元，自启状态未改动")
		}
		return err
	}
	if res.Action == "switch" {
		fmt.Println("切换完成: 原服务已停止，目标服务已确认 active。")
		fmt.Println("应用层探活由新面板执行；若面板健康检查未通过，请执行:")
		fmt.Printf("  nexus-migrate restore -confirm -from %s -to %s -stage %s\n", h.From, h.To, h.Stage)
	} else {
		fmt.Printf("恢复完成: 目标服务已停止，原服务 %s 已按检查记录恢复。\n", h.From)
	}
	fmt.Println("本工具未删除或禁用任何单元，也未改动任何单元的自启状态。")
	return nil
}

func run() error {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usageText)
		return errors.New("缺少子命令")
	}
	switch os.Args[1] {
	case "inspect":
		return inspectCmd(os.Args[2:])
	case "switch":
		return switchCmd(os.Args[2:], false)
	case "restore":
		return switchCmd(os.Args[2:], true)
	default:
		fmt.Fprintln(os.Stderr, usageText)
		return fmt.Errorf("未知子命令 %q", os.Args[1])
	}
}

func yesNo(b bool) string {
	if b {
		return "是"
	}
	return "否"
}

func present(b bool) string {
	if b {
		return "存在"
	}
	return "缺失"
}

func short(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

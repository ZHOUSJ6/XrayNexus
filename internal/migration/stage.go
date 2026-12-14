package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"xraynexus/internal/xconfig"
)

// Stage layout, all files 0600 inside a 0700 directory:
//
//	config.json  byte-exact copy of the original configuration file
//	state.json   redacted inspection record; fingerprint, unit facts,
//	             check verdicts. No configuration content, no credentials.
//	RESTORE.md   manual recovery guide for the recorded unit
const (
	configFileName = "config.json"
	stateFileName  = "state.json"
	restoreGuide   = "RESTORE.md"
)

// PathCheck records that a referenced file was looked at. Only the path and
// existence verdict are stored — never the file content.
type PathCheck struct {
	Kind   string `json:"kind"` // cert, key, log, geoip, geosite
	Path   string `json:"path"`
	Exists bool   `json:"exists"`
}

// State is the durable, redacted record an inspect run leaves behind. A
// switch or restore later replays its guards against this file.
type State struct {
	ToolVersion string `json:"tool_version"`
	CreatedUTC  string `json:"created_utc"`
	Mode        string `json:"mode"` // live or offline

	// Live inspection facts.
	Unit          string `json:"unit,omitempty"`
	MainPID       int    `json:"main_pid,omitempty"`
	ActiveState   string `json:"active_state,omitempty"`
	UnitFileState string `json:"unit_file_state,omitempty"`
	FragmentPath  string `json:"fragment_path,omitempty"`
	WorkDir       string `json:"work_dir,omitempty"`

	ConfigPath     string `json:"config_path"`
	ConfigOverride bool   `json:"config_override"`
	ImplicitSource bool   `json:"implicit_source"`
	ConfigBytes    int    `json:"config_bytes"`
	Fingerprint    string `json:"fingerprint"`

	Summary   xconfig.Summary `json:"summary"`
	CheckOK   bool            `json:"check_ok"`
	CheckErr  string          `json:"check_err,omitempty"`
	Paths     []PathCheck     `json:"paths,omitempty"`
	GeoRules  bool            `json:"geo_rules"`
	GeoStored []string        `json:"geo_stored,omitempty"`

	CorePath   string     `json:"core_path,omitempty"`
	CoreTest   CoreResult `json:"core_test"`
	CompleteOK bool       `json:"complete_ok"`
}

// LoadState reads a stage's state file.
func LoadState(stage string) (*State, error) {
	raw, err := os.ReadFile(filepath.Join(stage, stateFileName))
	if err != nil {
		return nil, fmt.Errorf("stage 缺少 %s，不是本工具生成的目录: %w", stateFileName, err)
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("stage 状态文件损坏: %w", err)
	}
	if st.ToolVersion != Version {
		return nil, fmt.Errorf("stage 由迁移工具 %s 生成，当前版本 %s 不同，拒绝继续", st.ToolVersion, Version)
	}
	return &st, nil
}

// VerifyStage re-fingerprints the archived config and compares it with the
// recorded value. A mismatch means the stage was edited after inspection and
// every handover guard built on it is void.
func VerifyStage(stage string) (*State, error) {
	st, err := LoadState(stage)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(filepath.Join(stage, configFileName))
	if err != nil {
		return nil, fmt.Errorf("stage 缺少原始配置副本: %w", err)
	}
	got := Fingerprint(raw)
	if got != st.Fingerprint {
		return nil, fmt.Errorf("stage 配置指纹不匹配（记录 %s，实际 %s），stage 已被改动，拒绝继续", short(st.Fingerprint), short(got))
	}
	if len(raw) != st.ConfigBytes {
		return nil, fmt.Errorf("stage 配置大小与记录不一致，拒绝继续")
	}
	return st, nil
}

// Fingerprint is the sha256 of the exact original bytes.
func Fingerprint(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func short(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}

// CreateStage makes a brand-new 0700 directory. An existing path is never
// overwritten: the operator must choose a fresh directory instead.
func CreateStage(path string) error {
	if path == "" {
		return errors.New("需显式提供 stage 目录路径（-stage）")
	}
	if !filepath.IsAbs(path) {
		return fmt.Errorf("stage 路径需为绝对路径，收到 %q", path)
	}
	resolved := filepath.Clean(path)
	if _, err := os.Stat(resolved); err == nil {
		return fmt.Errorf("stage 目录已存在，为防覆盖拒绝写入: %s", resolved)
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stage 路径不可用: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(resolved), 0o700); err != nil {
		return fmt.Errorf("stage 父目录创建失败: %w", err)
	}
	if err := os.Mkdir(resolved, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("stage 目录已存在，为防覆盖拒绝写入: %s", resolved)
		}
		return fmt.Errorf("stage 目录创建失败: %w", err)
	}
	return nil
}

// SaveStage writes the config copy, redacted state and recovery guide into a
// freshly created stage directory.
func SaveStage(stage string, st *State, raw []byte) error {
	if err := os.WriteFile(filepath.Join(stage, configFileName), raw, 0o600); err != nil {
		return fmt.Errorf("stage 配置副本写入失败: %w", err)
	}
	record, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("stage 状态序列化失败: %w", err)
	}
	if err := os.WriteFile(filepath.Join(stage, stateFileName), record, 0o600); err != nil {
		return fmt.Errorf("stage 状态写入失败: %w", err)
	}
	guide := restoreGuideText(st, stage)
	if err := os.WriteFile(filepath.Join(stage, restoreGuide), guide, 0o600); err != nil {
		return fmt.Errorf("stage 恢复指引写入失败: %w", err)
	}
	return nil
}

func restoreGuideText(st *State, stage string) []byte {
	var b []byte
	line := func(format string, args ...any) {
		b = append(b, fmt.Sprintf(format, args...)+"\n"...)
	}
	line("# Xray 迁移恢复指引")
	line("")
	line("生成时间: %s（UTC）  工具版本: %s  模式: %s", st.CreatedUTC, st.ToolVersion, st.Mode)
	line("原配置指纹: %s  大小: %d 字节", st.Fingerprint, st.ConfigBytes)
	line("")
	if st.Mode == "live" && st.Unit != "" {
		line("检查时单元 %s 状态: ActiveState=%s UnitFileState=%s MainPID=%d",
			st.Unit, st.ActiveState, st.UnitFileState, st.MainPID)
		if st.FragmentPath != "" {
			line("单元文件: %s", st.FragmentPath)
		}
		if st.WorkDir != "" {
			line("原工作目录: %s", st.WorkDir)
		}
		line("")
		line("## 恢复原服务（本工具未删除、未禁用任何单元）")
		line("")
		line("    systemctl start %s   # 原服务恢复运行", st.Unit)
		line("    systemctl is-active %s", st.Unit)
		if st.UnitFileState == "enabled" {
			line("")
			line("原单元自启状态为 enabled，本工具从不改动自启状态；如需核对：")
			line("    systemctl is-enabled %s", st.Unit)
		}
		line("")
		line("## 回退新面板服务")
		line("")
		line("    nexus-migrate restore -confirm -from %s -to <目标服务> -stage %s", st.Unit, stage)
		line("")
		line("restore 只停止目标服务并恢复原服务到检查时状态。")
	}
	line("")
	line("## 手动核对清单")
	line("")
	if st.ConfigPath != "" {
		line("- 原配置文件仍在原位: %s（stage 内 %s 为字节级副本）", st.ConfigPath, configFileName)
	}
	line("- 核对指纹: sha256sum %s", filepath.Join(stage, configFileName))
	line("- 端口由原服务与新服务谁在监听: ss -lntpp（自行核对，本工具不做端口探测）")
	line("- 本工具不会输出配置内容；排查凭据问题时请自行以编辑器查看原文件")
	return b
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

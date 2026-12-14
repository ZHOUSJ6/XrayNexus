package migration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"xraynexus/internal/xconfig"
)

// Options selects what one inspect run looks at. Exactly one source wins:
// Unit selects live inspection through systemd and /proc; without Unit,
// Config must point at a file for offline inspection.
type Options struct {
	Unit   string
	Core   string
	Stage  string
	Config string // optional live override, required offline
}

// Report is what the CLI renders. It carries verdicts and paths only; the
// configuration content itself never leaves the stage directory.
type Report struct {
	Mode           string
	Stage          string
	ConfigPath     string
	OverrideNotice string // set when -config replaced the discovered source
	ImplicitSource bool
	State          *State
}

// Inspect runs the read-only preflight and writes a fresh stage directory.
// It never starts, stops or reloads anything.
func Inspect(ctx context.Context, o Options) (*Report, error) {
	if err := CheckUnit(o.Unit); o.Unit != "" && err != nil {
		return nil, err
	}
	mode := "offline"
	if o.Unit != "" {
		mode = "live"
	}

	var corePath string
	var coreRan bool
	if o.Core != "" {
		p, err := ValidateCore(o.Core)
		if err != nil {
			return nil, err
		}
		corePath = p
		coreRan = true
	} else if mode == "live" {
		return nil, errors.New("在线预检需提供本机核心路径（-core）以执行 run -test 校验")
	}

	// Resolve which file the configuration comes from.
	var (
		configPath string
		baseDir    string
		override   bool
		implicit   bool
		unit       UnitStatus
	)
	if mode == "live" {
		st, err := ShowUnit(ctx, o.Unit)
		if err != nil {
			return nil, err
		}
		unit = st
		running := st.ActiveState == "active" && st.MainPID > 0
		if o.Config != "" {
			var err error
			configPath, err = ResolveExplicitConfig(o.Config)
			if err != nil {
				return nil, err
			}
			override = true
			baseDir = filepath.Dir(configPath)
		} else {
			if !running {
				return nil, fmt.Errorf("单元 %s 不在运行（ActiveState=%s），无法从进程推导配置来源；请显式提供 -config", o.Unit, st.ActiveState)
			}
			src, err := ResolveProcSource(st.MainPID)
			if err != nil {
				return nil, err
			}
			configPath = src.Config
			implicit = src.Implicit
			baseDir = src.CWD
		}
	} else {
		if o.Config == "" {
			return nil, errors.New("离线预检需提供配置文件路径（-config）且不带 -unit")
		}
		var err error
		configPath, err = ResolveExplicitConfig(o.Config)
		if err != nil {
			return nil, err
		}
		baseDir = filepath.Dir(configPath)
	}

	raw, err := readConfigFile(configPath)
	if err != nil {
		return nil, err
	}

	st := &State{
		ToolVersion:    Version,
		CreatedUTC:     nowUTC(),
		Mode:           mode,
		Unit:           unit.Name,
		MainPID:        unit.MainPID,
		ActiveState:    unit.ActiveState,
		UnitFileState:  unit.UnitFileState,
		FragmentPath:   unit.FragmentPath,
		WorkDir:        baseDir,
		ConfigPath:     configPath,
		ConfigOverride: override,
		ImplicitSource: implicit,
		ConfigBytes:    len(raw),
		Fingerprint:    Fingerprint(raw),
		CorePath:       corePath,
	}

	analyzeConfig(st, raw, baseDir, corePath)

	if coreRan {
		st.CoreTest = TestConfig(ctx, corePath, baseDir, jsonBytes(st, raw))
	}

	st.CompleteOK = st.CheckOK && certsPresent(st) && (!coreRan || st.CoreTest.OK)

	if err := CreateStage(o.Stage); err != nil {
		return nil, err
	}
	if err := SaveStage(o.Stage, st, raw); err != nil {
		return nil, err
	}
	rep := &Report{
		Mode:           mode,
		Stage:          o.Stage,
		ConfigPath:     configPath,
		OverrideNotice: overrideNotice(unit, configPath, override),
		ImplicitSource: implicit,
		State:          st,
	}
	return rep, nil
}

func overrideNotice(unit UnitStatus, configPath string, override bool) string {
	if !override {
		return ""
	}
	if unit.Name != "" {
		return fmt.Sprintf("已按 -config 参数使用 %s，覆盖从单元 %s 进程参数发现的配置来源", configPath, unit.Name)
	}
	return fmt.Sprintf("已按 -config 参数使用 %s", configPath)
}

// readConfigFile enforces the same size limit xconfig.Parse applies before
// reading anything into memory.
func readConfigFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("配置文件不可读: %w", err)
	}
	if info.Size() > xconfig.MaxBytes {
		return nil, fmt.Errorf("配置超过 %d 字节上限，拒绝读取", xconfig.MaxBytes)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("配置文件读取失败: %w", err)
	}
	if len(raw) != int(info.Size()) {
		return nil, errors.New("配置文件在读取期间发生变化，请重试")
	}
	return raw, nil
}

// analyzeConfig parses the configuration, runs static reference checks and
// records every verdict into the state. Parse and Check failures are
// findings, not aborts: the stage keeps the evidence for the operator.
func analyzeConfig(st *State, raw []byte, baseDir, corePath string) {
	doc, err := xconfig.Parse(string(raw))
	if err != nil {
		st.CheckErr = "配置解析失败: " + err.Error()
		return
	}
	summary, err := doc.Check()
	st.Summary = summary
	if err != nil {
		st.CheckErr = "静态引用检查失败: " + err.Error()
		return
	}
	st.CheckOK = true

	var root map[string]any
	if err := json.Unmarshal(doc.JSON, &root); err != nil {
		st.CheckErr = "配置结构遍历失败: " + err.Error()
		st.CheckOK = false
		return
	}
	st.Paths = collectPaths(root, baseDir)
	if st.CheckErr != "" {
		st.CheckOK = false
	}

	geo := referencedGeo(root)
	st.GeoRules = len(geo) > 0
	if st.GeoRules {
		st.GeoStored = locateGeoAssets(geo, baseDir, corePath)
	}
}

// collectPaths walks the parsed JSON for keys that name files on disk:
// TLS certificate/key files, log destinations and nothing else. Relative
// paths resolve against the original working directory.
func collectPaths(root map[string]any, baseDir string) []PathCheck {
	var out []PathCheck
	var walk func(node any, parent string)
	check := func(kind, value string) {
		if value == "" || value == "none" || strings.HasPrefix(value, "~") {
			return
		}
		p := value
		if !filepath.IsAbs(p) {
			p = filepath.Join(baseDir, p)
		}
		_, err := os.Stat(filepath.Clean(p))
		out = append(out, PathCheck{Kind: kind, Path: filepath.Clean(p), Exists: err == nil})
	}
	walk = func(node any, parent string) {
		switch v := node.(type) {
		case map[string]any:
			for k, child := range v {
				switch k {
				case "certificateFile":
					check("cert", asString(child))
					continue
				case "keyFile":
					check("key", asString(child))
					continue
				case "access", "error":
					if parent == "log" {
						check("log", asString(child))
						continue
					}
				}
				walk(child, k)
			}
		case []any:
			for _, child := range v {
				walk(child, parent)
			}
		}
	}
	walk(root, "")
	return out
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// referencedGeo reports which geo rule kinds the routing config mentions,
// so the operator knows the geo asset files matter for this deployment.
func referencedGeo(root map[string]any) map[string]bool {
	found := map[string]bool{}
	var walk func(node any)
	walk = func(node any) {
		switch v := node.(type) {
		case map[string]any:
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, child := range v {
				walk(child)
			}
		case string:
			if rest, ok := strings.CutPrefix(v, "geoip:"); ok && rest != "" {
				found["geoip"] = true
			}
			if rest, ok := strings.CutPrefix(v, "geosite:"); ok && rest != "" {
				found["geosite"] = true
			}
		}
	}
	walk(root)
	return found
}

// locateGeoAssets reports where geoip.dat/geosite.dat could be found among
// the plausible asset locations: the original working directory and, when
// known, the directory next to the core binary.
func locateGeoAssets(geo map[string]bool, baseDir, corePath string) []string {
	var dirs []string
	if baseDir != "" {
		dirs = append(dirs, baseDir)
	}
	if corePath != "" {
		d := filepath.Dir(corePath)
		if d != baseDir {
			dirs = append(dirs, d)
		}
	}
	var stored []string
	for kind := range geo {
		name := kind + ".dat"
		for _, dir := range dirs {
			if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
				stored = append(stored, filepath.Join(dir, name))
				break
			}
		}
	}
	return stored
}

func certsPresent(st *State) bool {
	for _, p := range st.Paths {
		if (p.Kind == "cert" || p.Kind == "key") && !p.Exists {
			return false
		}
	}
	return true
}

// jsonBytes prefers the comment-masked JSON form so the core never has to
// cope with JSONC syntax during validation.
func jsonBytes(st *State, raw []byte) []byte {
	doc, err := xconfig.Parse(string(raw))
	if err != nil {
		return raw
	}
	return doc.JSON
}

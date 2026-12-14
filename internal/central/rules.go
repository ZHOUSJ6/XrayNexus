package central

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sync"
	"sync/atomic"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/internal/classify"
)

type Rules struct {
	current    atomic.Pointer[classify.Set]
	mu         sync.Mutex
	sites, geo string
}

func (r *Rules) compile(input []classify.Rule) (*classify.Set, error) {
	read := func(name string) ([]byte, error) {
		if name == "" {
			return nil, nil
		}
		f, err := os.Open(name)
		if err != nil {
			return nil, errors.New("无法读取本地规则库")
		}
		defer f.Close()
		data, err := io.ReadAll(io.LimitReader(f, 128<<20+1))
		if err != nil || len(data) > 128<<20 {
			return nil, errors.New("规则库读取失败或超过 128 MiB")
		}
		return data, nil
	}
	sites, err := read(r.sites)
	if err != nil {
		return nil, err
	}
	geo, err := read(r.geo)
	if err != nil {
		return nil, err
	}
	return classify.Compile(input, sites, geo)
}

func LoadRules(ctx context.Context, db *pgxpool.Pool, sites, geo string) (*Rules, error) {
	r := &Rules{sites: sites, geo: geo}
	rules := classify.Defaults()
	err := db.QueryRow(ctx, "SELECT rules FROM control.rule_sets ORDER BY id DESC LIMIT 1").Scan(&rules)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("cannot read classification settings")
	}
	set, err := r.compile(rules)
	if err != nil {
		return nil, err
	}
	r.current.Store(set)
	return r, nil
}

func (s *Server) classification(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		cur := s.rules.current.Load()
		reply(w, 200, map[string]any{"version": cur.Version, "rules": cur.Rules, "geosite": s.rules.sites != "", "geo": s.rules.geo != ""})
		return
	}
	var input struct {
		Version string          `json:"version"`
		Rules   []classify.Rule `json:"rules"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF || input.Rules == nil {
		fail(w, 400, "请输入分类规则数组")
		return
	}
	if !s.rules.mu.TryLock() {
		fail(w, 409, "规则正在更新")
		return
	}
	defer s.rules.mu.Unlock()
	if s.rules.current.Load().Version != input.Version {
		fail(w, 409, "规则版本已变更，请重新加载")
		return
	}
	set, err := s.rules.compile(input.Rules)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err = s.db.Exec(r.Context(), "INSERT INTO control.rule_sets(version,rules) VALUES($1,$2)", set.Version, input.Rules); err != nil {
		fail(w, 503, "分类规则保存失败")
		return
	}
	s.rules.current.Store(set)
	reply(w, 200, map[string]string{"version": set.Version})
}

package central

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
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
	// db is the central pool; nil in the standalone build.
	db *pgxpool.Pool
	// geoSHA is the checksum of the managed GeoIP copy currently serving
	// (when no local file is mounted). Raw bytes live in control.geoip.data
	// and are read on demand only at boot or rule edits so we do not pin a
	// second 16 MiB copy on the Go heap.
	geoSHA string
	// geoPrevVersion remembers the pre-GeoIP-refresh version while rules
	// themselves have not changed, so a background GeoIP refresh never causes
	// a spurious 409 when an admin saves classification rules.
	geoPrevVersion string
	// envDisabled mirrors NEXUS_GEOIP_AUTO=false: the background scheduler
	// stays off, manual updates keep working.
	envDisabled bool
	// updating guards single-flight GeoIP updates.
	updating atomic.Bool
	// serviceCtx is the long-lived background context injected by
	// RunGeoIPUpdater; HTTP-triggered updates fall back to context.Background
	// so a 10-second request timeout never truncates a large download.
	serviceCtx context.Context
	// httpClient and allowTestLoopback are unexported unit-test hooks.
	httpClient        *http.Client
	allowTestLoopback bool
}

// readLibrary loads a local rule library file with a 128 MiB cap.
func readLibrary(name string) ([]byte, error) {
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

// geoSource resolves the GeoIP bytes for a compile: the local file wins over
// the managed database cache. Callers hold mu or run before publication.
func (r *Rules) geoSource(ctx context.Context) ([]byte, error) {
	if r.geo != "" {
		return readLibrary(r.geo)
	}
	if r.db == nil || r.geoSHA == "" {
		return nil, nil
	}
	var data []byte
	err := r.db.QueryRow(ctx, "SELECT data FROM control.geoip WHERE singleton").Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("无法读取已缓存的 GeoIP 数据库")
	}
	return data, nil
}

func (r *Rules) compile(input []classify.Rule) (*classify.Set, error) {
	return r.compileContext(context.Background(), input)
}

func (r *Rules) compileContext(ctx context.Context, input []classify.Rule) (*classify.Set, error) {
	sites, err := readLibrary(r.sites)
	if err != nil {
		return nil, err
	}
	geo, err := r.geoSource(ctx)
	if err != nil {
		return nil, err
	}
	return classify.Compile(input, sites, geo)
}

func LoadRules(ctx context.Context, db *pgxpool.Pool, sites, geo string) (*Rules, error) {
	r := &Rules{sites: sites, geo: geo, db: db}
	rules := classify.Defaults()
	err := db.QueryRow(ctx, "SELECT rules FROM control.rule_sets ORDER BY id DESC LIMIT 1").Scan(&rules)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("cannot read classification settings")
	}
	var cached []byte
	if geo == "" && db != nil {
		var sha string
		err := db.QueryRow(ctx, "SELECT data,sha256 FROM control.geoip WHERE singleton").Scan(&cached, &sha)
		switch {
		case err == nil && len(cached) > 0:
			r.geoSHA = sha
		case err != nil && !errors.Is(err, pgx.ErrNoRows):
			return nil, errors.New("cannot read the managed GeoIP cache")
		}
	}
	sitesBytes, err := readLibrary(r.sites)
	if err != nil {
		return nil, err
	}
	var geoBytes []byte
	if geo != "" {
		geoBytes, err = readLibrary(geo)
		if err != nil {
			return nil, err
		}
	} else {
		geoBytes = cached
	}
	set, err := classify.Compile(rules, sitesBytes, geoBytes)
	if err != nil && len(cached) > 0 {
		// A corrupted stored cache must not keep the panel from starting.
		log.Print("geoip: the stored database failed to compile, starting without location data")
		r.geoSHA = ""
		set, err = classify.Compile(rules, sitesBytes, nil)
	}
	if err != nil {
		return nil, err
	}
	r.current.Store(set)
	return r, nil
}

// ConfigureGeoIP applies the environment's managed GeoIP choices after
// LoadRules: autoDisabled turns the background scheduler off, and a non-empty
// defaultURL is validated and persisted as the managed source so restarts
// keep the operator's override.
func (r *Rules) ConfigureGeoIP(ctx context.Context, autoDisabled bool, defaultURL string) error {
	r.envDisabled = autoDisabled
	if defaultURL == "" || r.geo != "" || r.db == nil {
		return nil
	}
	sourceURL, err := validateGeoIPURL(defaultURL, false)
	if err != nil {
		return errors.New("NEXUS_GEOIP_URL must be a valid HTTPS .dat URL")
	}
	if _, err := r.db.Exec(ctx, "UPDATE control.geoip SET source_url=$1 WHERE singleton", sourceURL); err != nil {
		return errors.New("cannot persist NEXUS_GEOIP_URL")
	}
	return nil
}

func (s *Server) classification(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		cur := s.rules.current.Load()
		reply(w, 200, map[string]any{"version": cur.Version, "rules": cur.Rules, "geosite": s.rules.sites != "", "geo": cur.LocationCount() > 0})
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
	cur := s.rules.current.Load()
	if cur.Version != input.Version && (s.rules.geoPrevVersion == "" || s.rules.geoPrevVersion != input.Version) {
		fail(w, 409, "规则版本已变更，请重新加载")
		return
	}
	set, err := s.rules.compileContext(r.Context(), input.Rules)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	if _, err = s.db.Exec(r.Context(), "INSERT INTO control.rule_sets(version,rules) VALUES($1,$2)", set.Version, input.Rules); err != nil {
		fail(w, 503, "分类规则保存失败")
		return
	}
	s.rules.geoPrevVersion = ""
	s.rules.current.Store(set)
	reply(w, 200, map[string]string{"version": set.Version})
}

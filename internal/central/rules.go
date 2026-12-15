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
	// sitesSHA is the geosite counterpart of geoSHA: the checksum of the
	// managed geosite.dat copy currently serving. Raw bytes stay in
	// control.geoip.geosite_data and are read on demand only.
	sitesSHA string
	// region is the local ip2region .xdb file mounted over the managed copy,
	// and regionSHA/regionETag mirror that managed copy's checksum and the
	// ETag the source published, enabling If-None-Match conditional fetches.
	region string
	// regionSHA is the ip2region counterpart of geoSHA. Raw bytes stay in
	// control.geoip.region_data and are read on demand only.
	regionSHA string
	// regionETag is the last ETag the ip2region source returned for the
	// managed copy currently serving.
	regionETag string
	// geoPrevVersion remembers the pre-GeoIP-refresh version while rules
	// themselves have not changed, so a background GeoIP refresh never causes
	// a spurious 409 when an admin saves classification rules.
	geoPrevVersion string
	// envDisabled mirrors NEXUS_GEOIP_AUTO=false: the background scheduler
	// stays off, manual updates keep working.
	envDisabled bool
	// updating guards single-flight GeoIP updates.
	updating atomic.Bool
	// backfilling guards single-flight historical GeoIP/category backfills.
	backfilling atomic.Bool
	// lastBackfill remembers the outcome of the most recent historical
	// backfill; guarded by mu like the SHA fields.
	lastBackfill *BackfillResult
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

// sitesSource resolves the geosite bytes for a compile: the local file wins
// over the managed database cache. Callers hold mu or run before publication.
func (r *Rules) sitesSource(ctx context.Context) ([]byte, error) {
	if r.sites != "" {
		return readLibrary(r.sites)
	}
	if r.db == nil || r.sitesSHA == "" {
		return nil, nil
	}
	var data []byte
	err := r.db.QueryRow(ctx, "SELECT geosite_data FROM control.geoip WHERE singleton").Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("无法读取已缓存的 geosite 数据")
	}
	return data, nil
}

// regionSource resolves the ip2region bytes for a compile: the local file
// wins over the managed database cache. Callers hold mu or run before
// publication.
func (r *Rules) regionSource(ctx context.Context) ([]byte, error) {
	if r.region != "" {
		return readLibrary(r.region)
	}
	if r.db == nil || r.regionSHA == "" {
		return nil, nil
	}
	var data []byte
	err := r.db.QueryRow(ctx, "SELECT region_data FROM control.geoip WHERE singleton").Scan(&data)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("无法读取已缓存的 ip2region 数据")
	}
	return data, nil
}

func (r *Rules) compile(input []classify.Rule) (*classify.Set, error) {
	return r.compileContext(context.Background(), input)
}

func (r *Rules) compileContext(ctx context.Context, input []classify.Rule) (*classify.Set, error) {
	sites, err := r.sitesSource(ctx)
	if err != nil {
		return nil, err
	}
	geo, err := r.geoSource(ctx)
	if err != nil {
		return nil, err
	}
	region, err := r.regionSource(ctx)
	if err != nil {
		return nil, err
	}
	return classify.CompileWithRegion(input, sites, geo, region)
}

func LoadRules(ctx context.Context, db *pgxpool.Pool, sites, geo string) (*Rules, error) {
	return LoadRulesWithRegion(ctx, db, sites, geo, "")
}

func LoadRulesWithRegion(ctx context.Context, db *pgxpool.Pool, sites, geo, region string) (*Rules, error) {
	r := &Rules{sites: sites, geo: geo, region: region, db: db}
	rules := classify.Defaults()
	err := db.QueryRow(ctx, "SELECT rules FROM control.rule_sets ORDER BY id DESC LIMIT 1").Scan(&rules)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("cannot read classification settings")
	}
	var cached, cachedSites, cachedRegion []byte
	if db != nil && (geo == "" || sites == "" || region == "") {
		var sha, sitesSHA, regionSHA, regionETag string
		err := db.QueryRow(ctx, "SELECT data,sha256,geosite_data,geosite_sha256,region_data,region_sha256,region_etag FROM control.geoip WHERE singleton").Scan(&cached, &sha, &cachedSites, &sitesSHA, &cachedRegion, &regionSHA, &regionETag)
		switch {
		case err == nil:
			if geo == "" && len(cached) > 0 {
				r.geoSHA = sha
			}
			if sites == "" && len(cachedSites) > 0 {
				r.sitesSHA = sitesSHA
			}
			if region == "" && len(cachedRegion) > 0 {
				r.regionSHA = regionSHA
				r.regionETag = regionETag
			}
		case errors.Is(err, pgx.ErrNoRows):
			cached, cachedSites, cachedRegion = nil, nil, nil
		default:
			return nil, errors.New("cannot read the managed GeoIP cache")
		}
	}
	// A mounted local file always wins over the managed cache on its side.
	sitesBytes := cachedSites
	if sites != "" {
		if sitesBytes, err = readLibrary(sites); err != nil {
			return nil, err
		}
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
	var regionBytes []byte
	if region != "" {
		regionBytes, err = readLibrary(region)
		if err != nil {
			return nil, err
		}
	} else {
		regionBytes = cachedRegion
	}
	set, err := classify.CompileWithRegion(rules, sitesBytes, geoBytes, regionBytes)
	if err != nil && (geo == "" && len(cached) > 0 || sites == "" && len(cachedSites) > 0 || region == "" && len(cachedRegion) > 0) {
		// A corrupted stored cache must not keep the panel from starting:
		// test each managed copy alone, keep only the sides that compile and
		// let the background updater refetch what was dropped. Rules that
		// need geosite categories still fail loudly when no usable copy
		// remains — the same as a deleted local library file.
		badSites := false
		if sites == "" && len(cachedSites) > 0 {
			_, e := classify.CompileWithRegion(rules, sitesBytes, nil, nil)
			badSites = e != nil
		}
		badGeo := false
		if geo == "" && len(cached) > 0 {
			_, e := classify.CompileWithRegion(rules, nil, geoBytes, nil)
			badGeo = e != nil
		}
		badRegion := false
		if region == "" && len(cachedRegion) > 0 {
			_, e := classify.CompileWithRegion(rules, nil, nil, regionBytes)
			badRegion = e != nil
		}
		if badSites || badGeo || badRegion {
			log.Print("geoip: a stored cache failed to compile, starting without the bad copy")
			if badSites {
				r.sitesSHA, sitesBytes = "", nil
			}
			if badGeo {
				r.geoSHA, geoBytes = "", nil
			}
			if badRegion {
				r.regionSHA, r.regionETag, regionBytes = "", "", nil
			}
			set, err = classify.CompileWithRegion(rules, sitesBytes, geoBytes, regionBytes)
		}
	}
	if err != nil {
		return nil, err
	}
	r.current.Store(set)
	return r, nil
}

// ConfigureGeoIP applies the environment's managed GeoIP choices after
// LoadRules: autoDisabled turns the background scheduler off, and non-empty
// URLs are validated and persisted as the managed sources so restarts keep
// the operator's overrides.
func (r *Rules) ConfigureGeoIP(ctx context.Context, autoDisabled bool, geoURL, geositeURL string) error {
	r.envDisabled = autoDisabled
	if r.db == nil {
		return nil
	}
	if geoURL != "" && r.geo == "" {
		sourceURL, err := validateGeoIPURL(geoURL, false)
		if err != nil {
			return errors.New("NEXUS_GEOIP_URL must be a valid HTTPS .dat URL")
		}
		if _, err := r.db.Exec(ctx, "UPDATE control.geoip SET source_url=$1 WHERE singleton", sourceURL); err != nil {
			return errors.New("cannot persist NEXUS_GEOIP_URL")
		}
	}
	if geositeURL != "" && r.sites == "" {
		siteURL, err := validateGeoIPURL(geositeURL, false)
		if err != nil {
			return errors.New("NEXUS_GEOSITE_URL must be a valid HTTPS .dat URL")
		}
		if _, err := r.db.Exec(ctx, "UPDATE control.geoip SET geosite_url=$1 WHERE singleton", siteURL); err != nil {
			return errors.New("cannot persist NEXUS_GEOSITE_URL")
		}
	}
	return nil
}

// ConfigureRegionURL persists the environment's ip2region source override the
// same way ConfigureGeoIP persists the .dat sources: validated once at boot so
// restarts keep the operator's choice. A local .xdb mount keeps it ignored.
func (r *Rules) ConfigureRegionURL(ctx context.Context, regionURL string) error {
	if r.db == nil {
		return nil
	}
	if regionURL != "" && r.region == "" {
		sourceURL, err := validateRegionURL(regionURL, false)
		if err != nil {
			return errors.New("NEXUS_REGION_URL must be a valid HTTPS .xdb URL")
		}
		if _, err := r.db.Exec(ctx, "UPDATE control.geoip SET region_url=$1 WHERE singleton", sourceURL); err != nil {
			return errors.New("cannot persist NEXUS_REGION_URL")
		}
	}
	return nil
}

func (s *Server) classification(w http.ResponseWriter, r *http.Request) {
	if r.Method == "GET" {
		cur := s.rules.current.Load()
		reply(w, 200, map[string]any{"version": cur.Version, "rules": cur.Rules, "geosite": s.rules.sites != "" || cur.SiteCount() > 0, "geo": cur.HasLocations()})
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

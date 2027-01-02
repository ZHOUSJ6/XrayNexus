package central

import (
	"crypto/sha256"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The one-click install command points at a repository and ref so a fork can
// hand out its own script. Invalid environment values fall back to the
// defaults instead of failing startup or emitting a malformed command.
const (
	defaultInstallRepo = "zhousj6/XrayNexus"
	defaultInstallRef  = "main"
)

func installOrigin() (string, string) {
	repo := defaultInstallRepo
	if validInstallRepo(os.Getenv("NEXUS_INSTALL_REPO")) {
		repo = os.Getenv("NEXUS_INSTALL_REPO")
	}
	ref := defaultInstallRef
	if validInstallRef(os.Getenv("NEXUS_INSTALL_REF")) {
		ref = os.Getenv("NEXUS_INSTALL_REF")
	}
	return repo, ref
}

func installRune(r rune, slash bool) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
		return true
	case slash && r == '/':
		return true
	}
	return false
}

func installChars(s string, slash bool) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !installRune(r, slash) {
			return false
		}
	}
	return true
}

func validInstallRepo(v string) bool {
	owner, name, ok := strings.Cut(v, "/")
	return ok && installChars(owner, false) && installChars(name, false)
}

func validInstallRef(v string) bool {
	return !strings.HasPrefix(v, "/") && !strings.HasSuffix(v, "/") && !strings.Contains(v, "..") && installChars(v, true)
}

type enrolledNode struct {
	ID         uuid.UUID `json:"id"`
	Name       string    `json:"name"`
	Online     bool      `json:"online"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

type enrollmentItem struct {
	ID        uuid.UUID      `json:"id"`
	Label     string         `json:"label"`
	Role      string         `json:"role"`
	MaxUses   int            `json:"max_uses"`
	Used      int            `json:"used"`
	Active    bool           `json:"active"`
	ExpiresAt time.Time      `json:"expires_at"`
	CreatedAt time.Time      `json:"created_at"`
	Nodes     []enrolledNode `json:"nodes"`
}

// enrollments serves the console's one-click enrollment panel. API keys are
// locked to overview/systems/live/analysis, so only an administrator session
// reaches this handler.
func (s *Server) enrollments(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	repo, ref := installOrigin()
	if r.Method == "GET" {
		items := []enrollmentItem{}
		err := pgx.BeginTxFunc(ctx, s.db, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			rows, err := tx.Query(ctx, `SELECT id,label,role,max_uses,used,token_sha IS NOT NULL AND used<max_uses AND expires_at>now(),expires_at,created_at
 FROM control.enrollments ORDER BY created_at DESC LIMIT 20`)
			if err != nil {
				return err
			}
			ids := []uuid.UUID{}
			for rows.Next() {
				var item enrollmentItem
				if err = rows.Scan(&item.ID, &item.Label, &item.Role, &item.MaxUses, &item.Used, &item.Active, &item.ExpiresAt, &item.CreatedAt); err != nil {
					rows.Close()
					return err
				}
				items = append(items, item)
				ids = append(ids, item.ID)
			}
			err = rows.Err()
			rows.Close()
			if err != nil {
				return err
			}
			if len(ids) == 0 {
				return nil
			}
			rows, err = tx.Query(ctx, `SELECT en.enrollment_id,n.id,n.name,en.enrolled_at,n.token_sha IS NOT NULL AND n.last_seen IS NOT NULL AND now()-n.last_seen < interval '90 seconds'
 FROM control.enrollment_nodes en JOIN control.nodes n ON n.id=en.node_id WHERE en.enrollment_id=ANY($1) ORDER BY en.enrolled_at DESC`, ids)
			if err != nil {
				return err
			}
			defer rows.Close()
			members := map[uuid.UUID][]enrolledNode{}
			for rows.Next() {
				var enrollment uuid.UUID
				var node enrolledNode
				if err = rows.Scan(&enrollment, &node.ID, &node.Name, &node.EnrolledAt, &node.Online); err != nil {
					return err
				}
				members[enrollment] = append(members[enrollment], node)
			}
			if err = rows.Err(); err != nil {
				return err
			}
			for i := range items {
				items[i].Nodes = members[items[i].ID]
				if items[i].Nodes == nil {
					items[i].Nodes = []enrolledNode{}
				}
			}
			return nil
		})
		if err != nil {
			fail(w, 503, "暂时无法读取接入记录")
			return
		}
		reply(w, 200, map[string]any{"repo": repo, "ref": ref, "items": items})
		return
	}
	var input struct {
		Action     string    `json:"action"`
		ID         uuid.UUID `json:"id"`
		Label      string    `json:"label"`
		Role       string    `json:"role"`
		TTLMinutes int       `json:"ttl_minutes"`
		MaxUses    int       `json:"max_uses"`
	}
	if !decode(w, r, &input) {
		return
	}
	switch input.Action {
	case "create":
		label := strings.TrimSpace(input.Label)
		if len([]rune(label)) > 36 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
			fail(w, 400, "名称备注需为 36 个以内的可显示字符")
			return
		}
		role := input.Role
		if role == "" {
			role = "unknown"
		}
		if role != "unknown" && role != "entry" && role != "relay" {
			fail(w, 400, "节点角色无效")
			return
		}
		ttl := input.TTLMinutes
		if ttl == 0 {
			ttl = 60
		}
		if ttl < 5 || ttl > 10080 {
			fail(w, 400, "有效时长需在 5 分钟至 7 天之间")
			return
		}
		maxUses := input.MaxUses
		if maxUses == 0 {
			maxUses = 1
		}
		if maxUses < 1 || maxUses > 100 {
			fail(w, 400, "可用次数需在 1 至 100 之间")
			return
		}
		token := "ne_" + randomKey()
		sum := sha256.Sum256([]byte(token))
		id := uuid.New()
		var expires, created time.Time
		err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `INSERT INTO control.enrollments(id,token_sha,label,role,max_uses,expires_at)
 VALUES($1,$2,$3,$4,$5,now()+$6*interval '1 minute') RETURNING expires_at,created_at`, id, sum[:], label, role, maxUses, float64(ttl)).Scan(&expires, &created); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, "INSERT INTO control.security_events(action,subject) VALUES('enroll_key',$1)", id)
			return err
		})
		if err != nil {
			fail(w, 503, "暂时无法保存，请检查数据库")
			return
		}
		reply(w, 200, map[string]any{"id": id, "token": token, "label": label, "role": role, "max_uses": maxUses, "used": 0, "expires_at": expires, "created_at": created, "repo": repo, "ref": ref})
	case "revoke":
		err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
			res, err := tx.Exec(ctx, "UPDATE control.enrollments SET token_sha=NULL WHERE id=$1 AND token_sha IS NOT NULL", input.ID)
			if err != nil {
				return err
			}
			if res.RowsAffected() != 1 {
				return pgx.ErrNoRows
			}
			_, err = tx.Exec(ctx, "INSERT INTO control.security_events(action,subject) VALUES('revoke_enroll',$1)", input.ID)
			return err
		})
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			fail(w, 404, "找不到可撤销的接入密钥")
		case err != nil:
			fail(w, 503, "暂时无法保存，请检查数据库")
		default:
			w.WriteHeader(204)
		}
	default:
		fail(w, 400, "未知操作")
	}
}

// cleanNodeName keeps the printable core of a client-supplied name: trimmed,
// control characters dropped, runs of whitespace folded to single spaces,
// then truncated by runes.
func cleanNodeName(s string, maxRunes int) string {
	var b strings.Builder
	var n int
	var space bool
	for _, r := range strings.TrimSpace(s) {
		if unicode.IsControl(r) {
			continue
		}
		if unicode.IsSpace(r) {
			space = n > 0
			continue
		}
		if space {
			if n >= maxRunes {
				break
			}
			b.WriteRune(' ')
			n++
			space = false
		}
		if n >= maxRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// enrollLimitPrefix keeps enrollment attempts in their own rate bucket. The
// buckets share s.limits with the login counters, keyed per source IP, so the
// boundary stays the same; the prefix only prevents a successful — and
// unauthenticated — enrollment from resetting the login failure count for the
// same address.
const enrollLimitPrefix = "enroll:"

// enroll is the unauthenticated machine endpoint behind the one-click install
// script. Every rejection stays nondescript: it must not reveal what the
// service is, that a credential was close to valid, or that a key expired
// rather than never existing.
func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if !s.allow(enrollLimitPrefix + ip) {
		fail(w, 429, "请求过多，请稍后重试")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || len(token) != 46 || !strings.HasPrefix(token, "ne_") {
		fail(w, 401, "凭据无效或已过期")
		return
	}
	var req struct {
		Hostname string `json:"hostname"`
		Name     string `json:"name"`
		Arch     string `json:"arch"`
		OS       string `json:"os"`
	}
	if !decode(w, r, &req) {
		return
	}
	sum := sha256.Sum256([]byte(token))
	var nodeID uuid.UUID
	var role, name, reporter, controller string
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var enrollmentID uuid.UUID
		var label string
		var maxUses, used int
		// Lock the key first: a concurrent enrollment that consumes the last
		// use has committed or rolled back once this statement returns.
		if err := tx.QueryRow(ctx, `SELECT id,label,role,max_uses,used FROM control.enrollments WHERE token_sha=$1 FOR UPDATE`, sum[:]).Scan(&enrollmentID, &label, &role, &maxUses, &used); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errToken
			}
			return err
		}
		// Expiry is judged with clock_timestamp() — the statement's own time,
		// not the transaction start this transaction may have waited behind
		// for the lock — so a key that expired while waiting is rejected.
		var expired bool
		if err := tx.QueryRow(ctx, `SELECT expires_at <= clock_timestamp() FROM control.enrollments WHERE id=$1`, enrollmentID).Scan(&expired); err != nil {
			return err
		}
		if expired || used >= maxUses {
			return errToken
		}
		detectedHost := requestPublicIP(r)
		nodeID = uuid.New()
		reporter = "nx_" + randomKey()
		controller = "nc_" + randomKey()
		reporterSum := sha256.Sum256([]byte(reporter))
		controllerSum := sha256.Sum256([]byte(controller))
		reqName := cleanNodeName(req.Name, 48)
		host := cleanNodeName(req.Hostname, 48)
		enrollLabel := cleanNodeName(label, 36)
		var base string
		switch {
		case reqName != "":
			base = reqName
		case enrollLabel != "" && maxUses == 1:
			base = enrollLabel
		case enrollLabel != "" && host != "":
			base = cleanNodeName(enrollLabel+"-"+host, 48)
		case host != "":
			base = host
		case enrollLabel != "":
			base = enrollLabel
		default:
			base = "node-" + nodeID.String()[:8]
		}
		// Several machines can share a hostname (every VPS is "debian"), so a
		// collision degrades to a shortened name plus an id fragment, then to
		// the id-derived fallback, and never fails the enrollment.
		name = base
		res, err := tx.Exec(ctx, "INSERT INTO control.nodes(id,name,token_sha,public_host) VALUES($1,$2,$3,$4) ON CONFLICT(name) WHERE deleted_at IS NULL DO NOTHING", nodeID, name, reporterSum[:], detectedHost)
		if err != nil {
			return err
		}
		if res.RowsAffected() == 0 {
			name = cleanNodeName(base, 43)
			if name == "" {
				name = "node-" + nodeID.String()[:8]
			}
			name += "-" + nodeID.String()[:4]
			res, err = tx.Exec(ctx, "INSERT INTO control.nodes(id,name,token_sha,public_host) VALUES($1,$2,$3,$4) ON CONFLICT(name) WHERE deleted_at IS NULL DO NOTHING", nodeID, name, reporterSum[:], detectedHost)
			if err != nil {
				return err
			}
			if res.RowsAffected() == 0 {
				name = "node-" + nodeID.String()[:8]
				res, err = tx.Exec(ctx, "INSERT INTO control.nodes(id,name,token_sha,public_host) VALUES($1,$2,$3,$4) ON CONFLICT(name) WHERE deleted_at IS NULL DO NOTHING", nodeID, name, reporterSum[:], detectedHost)
				if err != nil {
					return err
				}
				if res.RowsAffected() == 0 {
					return errConflict
				}
			}
		}
		if _, err = tx.Exec(ctx, "INSERT INTO control.managed(node_id,token_sha) VALUES($1,$2)", nodeID, controllerSum[:]); err != nil {
			return err
		}
		if role == "entry" || role == "relay" {
			if _, err = tx.Exec(ctx, "INSERT INTO control.roles(node_id,role) VALUES($1,$2)", nodeID, role); err != nil {
				return err
			}
		}
		nextUsed := used + 1
		if nextUsed >= maxUses {
			if _, err = tx.Exec(ctx, "UPDATE control.enrollments SET used=$2, token_sha=NULL WHERE id=$1", enrollmentID, nextUsed); err != nil {
				return err
			}
		} else if _, err = tx.Exec(ctx, "UPDATE control.enrollments SET used=$2 WHERE id=$1", enrollmentID, nextUsed); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO control.enrollment_nodes(enrollment_id,node_id) VALUES($1,$2)", enrollmentID, nodeID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES($1,'enroll')", nodeID)
		return err
	})
	switch {
	case errors.Is(err, errToken):
		fail(w, 401, "凭据无效或已过期")
	case err != nil:
		fail(w, 503, "暂时无法处理，请稍后重试")
	default:
		s.mu.Lock()
		delete(s.limits, enrollLimitPrefix+ip)
		s.mu.Unlock()
		reply(w, 200, struct {
			NodeID          uuid.UUID `json:"node_id"`
			Name            string    `json:"name"`
			Role            string    `json:"role"`
			ReporterToken   string    `json:"reporter_token"`
			ControllerToken string    `json:"controller_token"`
		}{nodeID, name, role, reporter, controller})
	}
}

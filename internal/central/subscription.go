package central

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/share"
)

type subscription struct {
	ID       uuid.UUID `json:"id"`
	Name     string    `json:"name"`
	Revision int64     `json:"revision"`
	Expires  time.Time `json:"expires_at"`
	Active   bool      `json:"active"`
}

func (s *Server) subscriptions(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if r.Method == "GET" {
		rows, err := s.db.Query(ctx, `SELECT s.id,s.name,s.revision,s.expires_at,coalesce(m.applied=s.revision AND m.token_sha IS NOT NULL AND s.expires_at>now(),false)
 FROM control.subscriptions s LEFT JOIN control.managed m ON s.node_id=m.node_id
 WHERE s.node_id=$1 AND s.token_sha IS NOT NULL ORDER BY s.expires_at DESC`, id)
		if err != nil {
			fail(w, 503, "订阅暂不可用")
			return
		}
		items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[subscription])
		if err != nil {
			fail(w, 503, "订阅读取失败")
			return
		}
		reply(w, 200, map[string]any{"subscriptions": items})
		return
	}
	var req struct {
		Action     string            `json:"action"`
		ID         uuid.UUID         `json:"id"`
		Name       string            `json:"name"`
		Host       string            `json:"host"`
		Days       int               `json:"days"`
		Revision   int64             `json:"revision"`
		Selections []share.Selection `json:"selections"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Action == "subscribe" || req.Action == "links" {
		if req.Revision < 1 || s.vault == nil {
			fail(w, 400, "需要指定已保存版本")
			return
		}
		doc, err := s.loadConfig(ctx, id, req.Revision)
		if err != nil {
			fail(w, 404, "找不到指定的配置")
			return
		}
		links, err := share.Links(doc.JSON, req.Host, req.Selections)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		if req.Action == "links" {
			reply(w, 200, map[string]any{"links": links})
			return
		}
		if req.Name == "" || len([]rune(req.Name)) > 64 || strings.IndexFunc(req.Name, unicode.IsControl) >= 0 || req.Days < 1 || req.Days > 365 {
			fail(w, 400, "请检查订阅名称和有效天数")
			return
		}
	}
	token := "ns_" + randomKey()
	digest := sha256.Sum256([]byte(token))
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var allowed bool
		if err := tx.QueryRow(ctx, "SELECT token_sha IS NOT NULL FROM control.nodes WHERE id=$1 FOR UPDATE", id).Scan(&allowed); err != nil {
			return err
		}
		switch req.Action {
		case "subscribe":
			if !allowed {
				return errConflict
			}
			req.ID = uuid.New()
			res, err := tx.Exec(ctx, `INSERT INTO control.subscriptions(id,node_id,revision,name,selections,host,expires_at,token_sha)
 SELECT $1,$2,$3,$4,$5,$6,now()+$7*interval '1 day',$8 WHERE EXISTS(
 SELECT 1 FROM control.managed WHERE node_id=$2 AND applied=$3 AND token_sha IS NOT NULL)`, req.ID, id, req.Revision, req.Name, req.Selections, req.Host, float64(req.Days), digest[:])
			if err != nil {
				return err
			}
			if res.RowsAffected() != 1 {
				return errConflict
			}
		case "rotate_subscription", "revoke_subscription":
			var hash []byte
			if req.Action == "rotate_subscription" {
				if !allowed {
					return errConflict
				}
				hash = digest[:]
			} else {
				token = ""
			}
			res, err := tx.Exec(ctx, "UPDATE control.subscriptions SET token_sha=$3 WHERE id=$1 AND node_id=$2 AND token_sha IS NOT NULL", req.ID, id, hash)
			if err != nil {
				return err
			}
			if res.RowsAffected() != 1 {
				return errConflict
			}
		default:
			return errConflict
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES($1,$2)", id, req.Action)
		return err
	})
	if errors.Is(err, errConflict) {
		fail(w, 409, "订阅不可用，签发前请确认目标版本已应用")
		return
	}
	if err != nil {
		fail(w, 503, "无法变更订阅")
		return
	}
	reply(w, 200, map[string]any{"id": req.ID, "token": token})
}

func (s *Server) consume(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if s.vault == nil || len(token) != 46 || !strings.HasPrefix(token, "ns_") {
		http.NotFound(w, r)
		return
	}
	digest := sha256.Sum256([]byte(token))
	var id uuid.UUID
	var revision int64
	var picks []share.Selection
	var host string
	err := s.db.QueryRow(r.Context(), `SELECT s.node_id,s.revision,s.selections,s.host FROM control.subscriptions s
 JOIN control.nodes n ON n.id=s.node_id JOIN control.managed m ON m.node_id=s.node_id AND m.applied=s.revision
 WHERE n.token_sha IS NOT NULL AND m.token_sha IS NOT NULL AND s.token_sha=$1 AND s.expires_at>now()`, digest[:]).Scan(&id, &revision, &picks, &host)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	doc, err := s.loadConfig(r.Context(), id, revision)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	links, err := share.Links(doc.JSON, host, picks)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	body := strings.Join(links, "\n")
	switch r.URL.Query().Get("format") {
	case "links":
	case "", "base64":
		body = base64.StdEncoding.EncodeToString([]byte(body))
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Write([]byte(body))
}

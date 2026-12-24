package central

import (
	"errors"
	"net/http"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"
	"xraynexus/internal/share"
)

// An entry node must carry only first-hop traffic. Mixed deployments remain
// unassigned. Linking user IDs is explicit because node pseudonyms are local.
func (s *Server) fleet(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok {
		return
	}
	var input struct {
		PublicHost *string `json:"public_host"`
		Role       string  `json:"role"`
		User       string  `json:"user"`
		Alias      string  `json:"alias"`
		Confirm    bool    `json:"confirm"`
	}
	if !decode(w, r, &input) {
		return
	}
	action := "role"
	if input.Role == "" {
		action = "identity"
	}
	if input.PublicHost != nil {
		if input.Role != "" || input.User != "" || input.Alias != "" {
			fail(w, 400, "请单独修改公网地址")
			return
		}
		action = "host"
		*input.PublicHost = strings.TrimSpace(*input.PublicHost)
		if *input.PublicHost != "" {
			host, err := share.ValidateHost(*input.PublicHost)
			if err != nil {
				fail(w, 400, err.Error())
				return
			}
			*input.PublicHost = host
		}
	}
	input.Alias = strings.TrimSpace(input.Alias)
	if !input.Confirm || (action == "role" && (input.User != "" || input.Alias != "" || input.Role != "entry" && input.Role != "relay" && input.Role != "unknown")) || (action == "identity" && (input.User == "" || len(input.Alias) > 96 || strings.IndexFunc(input.Alias, unicode.IsControl) >= 0)) {
		fail(w, 400, "请确认节点角色或关联账号")
		return
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, "SELECT token_sha IS NOT NULL FROM control.nodes WHERE id=$1 FOR UPDATE", id).Scan(&active); err != nil {
			return err
		}
		if !active {
			return pgx.ErrNoRows
		}
		if action == "host" {
			if _, err := tx.Exec(ctx, "UPDATE control.nodes SET public_host=$2 WHERE id=$1", id, *input.PublicHost); err != nil {
				return err
			}
		} else if action == "role" {
			if _, err := tx.Exec(ctx, "INSERT INTO control.roles(node_id,role) VALUES ($1,$2)", id, input.Role); err != nil {
				return err
			}
		} else if input.Alias == "" {
			if _, err := tx.Exec(ctx, "DELETE FROM control.identities WHERE node_id=$1 AND user_id=$2", id, input.User); err != nil {
				return err
			}
		} else {
			var user string
			if err := tx.QueryRow(ctx, `INSERT INTO control.identities(node_id,user_id,alias)
    SELECT $1,$2,$3 WHERE EXISTS(
     SELECT 1 FROM traffic.subjects WHERE node_id=$1 AND kind='user' AND subject=$2
     UNION ALL SELECT 1 FROM control.node_clients WHERE node_id=$1 AND user_id=$2
     UNION ALL SELECT 1 FROM control.user_bindings WHERE node_id=$1 AND pseudonym=$2
    )
    ON CONFLICT(node_id,user_id) DO UPDATE SET alias=excluded.alias RETURNING user_id`, id, input.User, input.Alias).Scan(&user); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES ($1,$2)", id, action)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 409, "节点不可用或没有该用户的上报记录")
		return
	}
	if err != nil {
		fail(w, 503, "无法保存节点设置")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

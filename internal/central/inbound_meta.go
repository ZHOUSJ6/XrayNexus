package central

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/share"
)

type inboundMetaRequest struct {
	Tag  string                  `json:"inbound_tag"`
	Meta share.InboundExportMeta `json:"meta"`
}

func decodeInboundMeta(w http.ResponseWriter, r *http.Request) (inboundMetaRequest, bool) {
	var req inboundMetaRequest
	if !decode(w, r, &req) {
		return req, false
	}
	if strings.TrimSpace(req.Tag) == "" || !printable(req.Tag, 128) {
		fail(w, 400, "入站标签须为 1 到 128 个可打印字符")
		return req, false
	}
	meta, err := share.ValidateInboundExportMeta(req.Meta)
	if err != nil {
		fail(w, 400, err.Error())
		return req, false
	}
	req.Meta = meta
	return req, true
}

func loadInboundMeta(ctx context.Context, db interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, id uuid.UUID) (map[string]share.InboundExportMeta, error) {
	rows, err := db.Query(ctx, "SELECT inbound_tag,meta FROM control.inbound_export_meta WHERE node_id=$1", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := map[string]share.InboundExportMeta{}
	for rows.Next() {
		var tag string
		var meta share.InboundExportMeta
		if err := rows.Scan(&tag, &meta); err != nil {
			return nil, err
		}
		items[tag] = meta
	}
	return items, rows.Err()
}

func (s *Server) inboundMeta(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	if r.Method == "GET" {
		var exists bool
		if err := s.db.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM control.nodes WHERE id=$1 AND deleted_at IS NULL)", id).Scan(&exists); err != nil {
			fail(w, 503, "无法查询节点")
			return
		}
		if !exists {
			fail(w, 404, "找不到节点")
			return
		}
		items, err := loadInboundMeta(ctx, s.db, id)
		if err != nil {
			fail(w, 503, "无法读取入站导出设置")
			return
		}
		reply(w, 200, map[string]any{"items": items})
		return
	}
	req, ok := decodeInboundMeta(w, r)
	if !ok {
		return
	}
	err := pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, "SELECT token_sha IS NOT NULL FROM control.nodes WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", id).Scan(&active); err != nil {
			return err
		}
		if !active {
			return errConflict
		}
		var err error
		if req.Meta == (share.InboundExportMeta{}) {
			_, err = tx.Exec(ctx, "DELETE FROM control.inbound_export_meta WHERE node_id=$1 AND inbound_tag=$2", id, req.Tag)
		} else {
			_, err = tx.Exec(ctx, `INSERT INTO control.inbound_export_meta(node_id,inbound_tag,meta) VALUES($1,$2,$3)
 ON CONFLICT(node_id,inbound_tag) DO UPDATE SET meta=excluded.meta,updated_at=now()`, id, req.Tag, req.Meta)
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "INSERT INTO control.operations(node_id,action) VALUES($1,'inbound_meta')", id)
		return err
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, 404, "找不到节点")
	case errors.Is(err, errConflict):
		fail(w, 409, "节点已撤销")
	case err != nil:
		fail(w, 503, "无法保存入站导出设置")
	default:
		reply(w, 200, req)
	}
}

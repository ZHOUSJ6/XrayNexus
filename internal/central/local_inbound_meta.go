//go:build standalone

package central

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"

	"github.com/google/uuid"
	"xraynexus/internal/share"
)

func loadLocalInboundMeta(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}, id uuid.UUID) (map[string]share.InboundExportMeta, error) {
	rows, err := db.QueryContext(ctx, "SELECT inbound_tag,meta FROM inbound_export_meta WHERE node_id=?", id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := map[string]share.InboundExportMeta{}
	for rows.Next() {
		var tag string
		var meta share.InboundExportMeta
		if err := rows.Scan(&tag, localJSON(&meta)); err != nil {
			return nil, err
		}
		items[tag] = meta
	}
	return items, rows.Err()
}

func (s *localServer) localInboundMeta(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == "GET" {
		items, err := loadLocalInboundMeta(ctx, s.db, s.node)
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
	err := s.localTx(ctx, func(tx *sql.Tx) error {
		var err error
		if req.Meta == (share.InboundExportMeta{}) {
			_, err = tx.ExecContext(ctx, "DELETE FROM inbound_export_meta WHERE node_id=? AND inbound_tag=?", s.node, req.Tag)
		} else {
			data, _ := json.Marshal(req.Meta)
			_, err = tx.ExecContext(ctx, `INSERT INTO inbound_export_meta(node_id,inbound_tag,meta,updated_at) VALUES(?,?,?,unixepoch())
 ON CONFLICT(node_id,inbound_tag) DO UPDATE SET meta=excluded.meta,updated_at=excluded.updated_at`, s.node, req.Tag, string(data))
		}
		if err != nil {
			return err
		}
		return s.localAudit(ctx, tx, "inbound_meta")
	})
	if err != nil {
		fail(w, 503, "无法保存入站导出设置")
		return
	}
	reply(w, 200, req)
}

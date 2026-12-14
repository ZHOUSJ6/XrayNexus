//go:build standalone

package central

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"xraynexus/internal/xconfig"
)

// Decrypts and parses one stored revision, or the latest when number is 0.
// AES-GCM associated data binds every ciphertext to its node and revision, so
// a version can only ever be opened under the identity it was saved with.
func (s *localServer) loadLocalConfig(ctx context.Context, id uuid.UUID, number int64) (view, error) {
	var v view
	var sealed []byte
	err := s.db.QueryRowContext(ctx, `SELECT revision,ciphertext FROM configs
	 WHERE node_id=? AND (?=0 OR revision=?) ORDER BY revision DESC LIMIT 1`, id.String(), number, number).Scan(&v.Revision, &sealed)
	if err != nil {
		return v, err
	}
	text, err := s.vault.Open(nil, nil, sealed, associated(id, v.Revision))
	if err != nil {
		return v, err
	}
	doc, err := xconfig.Parse(string(text))
	if err != nil {
		return v, err
	}
	v.Text = doc.Text
	v.JSON = doc.JSON
	v.Summary, err = doc.Check()
	return v, err
}

// Same request and response shapes as the central endpoint. The visual edit
// path only rewrites modelled spans of the original text, so unmodelled
// advanced fields survive every round trip, and saving requires the current
// revision via If-Match for optimistic concurrency.
func (s *localServer) localConfigs(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok || id != s.node {
		fail(w, 404, "节点不存在")
		return
	}
	if s.vault == nil {
		fail(w, 503, "未设置独立配置密钥，无法加密保存配置")
		return
	}
	node := id.String()
	ctx := r.Context()
	if r.Method == "GET" {
		if raw := r.URL.Query().Get("revision"); raw != "" {
			number, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || number < 1 {
				fail(w, 400, "版本号无效")
				return
			}
			doc, err := s.loadLocalConfig(ctx, id, number)
			if err != nil {
				fail(w, 404, "版本不存在或解密失败")
				return
			}
			w.Header().Set("ETag", fmt.Sprintf(`"%d"`, number))
			reply(w, 200, doc)
			return
		}
		rows, err := s.db.QueryContext(ctx, "SELECT revision,created_at FROM configs WHERE node_id=? ORDER BY revision DESC LIMIT 100", node)
		if err != nil {
			fail(w, 503, "暂时无法读取配置版本")
			return
		}
		defer rows.Close()
		versions := []revision{}
		for rows.Next() {
			var v revision
			var at int64
			if err := rows.Scan(&v.Number, &at); err != nil {
				fail(w, 503, "暂时无法读取配置版本")
				return
			}
			v.At = time.Unix(at, 0).UTC()
			versions = append(versions, v)
		}
		if err := rows.Err(); err != nil {
			fail(w, 503, "暂时无法读取配置版本")
			return
		}
		reply(w, 200, map[string]any{"versions": versions})
		return
	}
	var input struct {
		Text string        `json:"text"`
		Edit *xconfig.Edit `json:"edit"`
		Save bool          `json:"save"`
	}
	if !decodeLimit(w, r, &input, 3*xconfig.MaxBytes) {
		return
	}
	doc, err := xconfig.Parse(input.Text)
	if err == nil && input.Edit != nil {
		doc, err = doc.Edit(*input.Edit)
	}
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	v := view{Text: doc.Text, JSON: doc.JSON}
	// Temporarily dangling references may occur during visual edits.
	// They are always checked before saving or applying a version.
	v.Summary, err = doc.Check()
	if err != nil && (input.Edit == nil || input.Save) {
		fail(w, 400, err.Error())
		return
	}
	if !input.Save {
		reply(w, 200, v)
		return
	}
	tag := r.Header.Get("If-Match")
	if tag == "" {
		fail(w, 428, "保存需要当前版本号")
		return
	}
	err = func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var last int64
		if err := tx.QueryRowContext(ctx, "SELECT COALESCE(MAX(revision),0) FROM configs WHERE node_id=?", node).Scan(&last); err != nil {
			return err
		}
		if tag != fmt.Sprintf(`"%d"`, last) {
			return errConflict
		}
		v.Revision = last + 1
		sealed := s.vault.Seal(nil, nil, []byte(doc.Text), associated(id, v.Revision))
		if _, err := tx.ExecContext(ctx, "INSERT INTO configs(node_id,revision,created_at,ciphertext) VALUES(?,?,?,?)",
			node, v.Revision, time.Now().Unix(), sealed); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO operations(node_id,action,revision,at) VALUES(?,'config',?,?)",
			node, v.Revision, time.Now().Unix())
		if err != nil {
			return err
		}
		return tx.Commit()
	}()
	switch {
	case errors.Is(err, errConflict):
		fail(w, 412, "配置已被其他会话修改，请保留草稿并重新加载")
	case err != nil:
		fail(w, 503, "配置保存失败")
	default:
		w.Header().Set("ETag", fmt.Sprintf(`"%d"`, v.Revision))
		reply(w, 201, v)
	}
}

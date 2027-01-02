package central

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"xraynexus/internal/xconfig"
)

// Independent of administrator passwords, login sessions and node tokens.
func openCipher(encoded string) (cipher.AEAD, error) {
	key, err := hex.DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("NEXUS_CONFIG_KEY requires 32 hex-encoded bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	derive := hmac.New(sha256.New, key)
	derive.Write([]byte("xray-nexus/subscription-identity/v1"))
	return &subscriptionVault{aead, derive.Sum(nil)}, nil
}
func OpenVault(ctx context.Context, db *pgxpool.Pool, encoded string) (cipher.AEAD, error) {
	if encoded == "" {
		return nil, nil
	}
	a, err := openCipher(encoded)
	if err != nil {
		return nil, err
	}
	marker := []byte("xray-nexus/config/v1")
	sealed := a.Seal(nil, nil, marker, nil)
	if _, err = db.Exec(ctx, "INSERT INTO control.vault VALUES (true,$1) ON CONFLICT DO NOTHING", sealed); err != nil {
		return nil, errors.New("configuration vault unavailable")
	}
	var saved []byte
	if err = db.QueryRow(ctx, "SELECT challenge FROM control.vault WHERE singleton").Scan(&saved); err != nil {
		return nil, errors.New("configuration vault unavailable")
	}
	check, err := a.Open(nil, nil, saved, nil)
	if err != nil || !bytes.Equal(marker, check) {
		return nil, errors.New("NEXUS_CONFIG_KEY does not match stored data")
	}
	return a, nil
}

type revision struct {
	Number int64     `json:"revision"`
	At     time.Time `json:"created_at"`
}
type view struct {
	Text     string          `json:"text"`
	JSON     json.RawMessage `json:"document"`
	Summary  xconfig.Summary `json:"summary"`
	Revision int64           `json:"revision"`
}

func associated(id uuid.UUID, rev int64) []byte {
	return []byte(fmt.Sprintf("config/v1/%s/%d", id, rev))
}
func (s *Server) loadConfig(ctx context.Context, id uuid.UUID, number int64) (view, error) {
	var v view
	var sealed []byte
	err := s.db.QueryRow(ctx, `SELECT revision,ciphertext FROM control.configs
 WHERE node_id=$1 AND ($2::bigint=0 OR revision=$2) ORDER BY revision DESC LIMIT 1`, id, number).Scan(&v.Revision, &sealed)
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

func nodeParam(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, 400, "节点 ID 无效")
		return uuid.Nil, false
	}
	return id, true
}
func (s *Server) configs(w http.ResponseWriter, r *http.Request) {
	id, ok := nodeParam(w, r)
	if !ok {
		return
	}
	if s.vault == nil {
		fail(w, 503, "未设置独立配置密钥，请配置 NEXUS_CONFIG_KEY 后重启中央端")
		return
	}
	ctx := r.Context()
	if r.Method == "GET" {
		if raw := r.URL.Query().Get("revision"); raw != "" {
			number, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || number < 1 {
				fail(w, 400, "版本号无效")
				return
			}
			doc, err := s.loadConfig(ctx, id, number)
			if err != nil {
				fail(w, 404, "版本不存在或解密失败")
				return
			}
			w.Header().Set("ETag", fmt.Sprintf(`"%d"`, number))
			reply(w, 200, doc)
			return
		}
		rows, err := s.db.Query(ctx, "SELECT revision,created_at FROM control.configs WHERE node_id=$1 ORDER BY revision DESC LIMIT 100", id)
		if err != nil {
			fail(w, 503, "暂时无法读取配置版本")
			return
		}
		versions, err := pgx.CollectRows(rows, pgx.RowToStructByPos[revision])
		if err != nil {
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
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 3*xconfig.MaxBytes))
	dec.DisallowUnknownFields()
	if dec.Decode(&input) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, "配置请求格式无效")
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
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		var exists uuid.UUID
		if err := tx.QueryRow(ctx, "SELECT id FROM control.nodes WHERE id=$1 AND deleted_at IS NULL FOR UPDATE", id).Scan(&exists); err != nil {
			return err
		}
		var last int64
		if err := tx.QueryRow(ctx, "SELECT COALESCE(max(revision),0) FROM control.configs WHERE node_id=$1", id).Scan(&last); err != nil {
			return err
		}
		if tag != fmt.Sprintf(`"%d"`, last) {
			return errConflict
		}
		v.Revision = last + 1
		sealed := s.vault.Seal(nil, nil, []byte(doc.Text), associated(id, v.Revision))
		if _, err := tx.Exec(ctx, "INSERT INTO control.configs(node_id,revision,ciphertext) VALUES($1,$2,$3)", id, v.Revision, sealed); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "INSERT INTO control.operations(node_id,action,revision) VALUES($1,'config',$2)", id, v.Revision)
		return err
	})
	switch {
	case errors.Is(err, errConflict):
		fail(w, 412, "配置已被其他会话修改，请保留草稿并重新加载")
	case errors.Is(err, pgx.ErrNoRows):
		fail(w, 404, "节点不存在")
	case err != nil:
		fail(w, 503, "配置保存失败")
	default:
		w.Header().Set("ETag", fmt.Sprintf(`"%d"`, v.Revision))
		reply(w, 201, v)
	}
}

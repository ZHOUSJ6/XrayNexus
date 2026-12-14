package central

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/meter"
)

func (s *Server) disconnect(w http.ResponseWriter, r *http.Request) {
	node, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		fail(w, 400, "节点 ID 无效")
		return
	}
	var cmd struct {
		Epoch string `json:"epoch"`
		ID    int64  `json:"id"`
	}
	if !decode(w, r, &cmd) {
		return
	}
	if len(cmd.Epoch) != 32 || cmd.ID <= 0 {
		fail(w, 400, "连接标识无效")
		return
	}
	ctx := r.Context()
	var op int64
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Serialize with ingestion and credential changes. Check under a fresh
		// statement snapshot after acquiring the row lock.
		var valid bool
		if err := tx.QueryRow(ctx, "SELECT token_sha IS NOT NULL AND last_seen IS NOT NULL FROM control.nodes WHERE id=$1 FOR UPDATE", node).Scan(&valid); err != nil {
			return err
		}
		if !valid {
			return errSequence
		}
		var live []liveFlow
		err := tx.QueryRow(ctx, `SELECT live FROM traffic.cursors WHERE node_id=$1 AND epoch=$2 AND observed_at BETWEEN clock_timestamp()-interval '5 seconds' AND clock_timestamp()+interval '2 seconds'`, node, cmd.Epoch).Scan(&live)
		if err != nil {
			return err
		}
		for _, f := range live {
			if f.ID != cmd.ID {
				continue
			}
			if !f.CanDisconnect || f.Network != "tcp" || f.Carrier != 0 || f.Cancelled {
				return errSequence
			}
			err = tx.QueryRow(ctx, `SELECT id FROM control.operations WHERE node_id=$1 AND epoch=$2 AND flow_id=$3 AND outcome='pending' AND expires_at>clock_timestamp() LIMIT 1`, node, cmd.Epoch, cmd.ID).Scan(&op)
			if err == nil {
				return nil
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			return tx.QueryRow(ctx, `INSERT INTO control.operations(node_id,action,epoch,flow_id,expires_at,outcome)
 VALUES($1,'disconnect',$2,$3,clock_timestamp()+interval '10 seconds','pending') RETURNING id`, node, cmd.Epoch, cmd.ID).Scan(&op)
		}
		return errSequence
	})
	if errors.Is(err, errSequence) || errors.Is(err, pgx.ErrNoRows) {
		fail(w, 409, "连接已结束、快照过期或不支持单独断开")
		return
	}
	if err != nil {
		fail(w, 503, "无法提交断开请求")
		return
	}
	reply(w, 202, map[string]any{"operation_id": op, "outcome": "pending"})
}

// Never send an instruction for a retired core, an unconfirmed link or
// a different node. A failed command lookup does not invalidate a data ACK.
func (s *Server) commands(ctx context.Context, key [32]byte, epoch string) []meter.Disconnect {
	rows, err := s.db.Query(ctx, `SELECT op.flow_id,op.expires_at FROM control.operations op
 JOIN control.nodes n ON n.id=op.node_id JOIN traffic.cursors c ON c.node_id=n.id AND op.epoch=c.epoch
 WHERE n.token_sha=$1 AND op.epoch=$2 AND op.outcome='pending' AND op.expires_at>clock_timestamp()
 ORDER BY op.id LIMIT 24`, key[:], epoch)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var commands []meter.Disconnect
	for rows.Next() {
		var id int64
		var until time.Time
		if err := rows.Scan(&id, &until); err != nil {
			return nil
		}
		commands = append(commands, meter.Disconnect{Epoch: epoch, ID: id, Expires: until.UnixMilli()})
	}
	if rows.Err() != nil {
		return nil
	}
	return commands
}

func resolveRequests(ctx context.Context, tx pgx.Tx, node uuid.UUID, b meter.Batch) error {
	ended, cancelled := []int64{}, []int64{}
	for _, f := range b.Flows {
		if f.Ended != 0 {
			ended = append(ended, f.ID)
			if f.Cancelled {
				cancelled = append(cancelled, f.ID)
			}
		}
	}
	_, err := tx.Exec(ctx, `UPDATE control.operations SET outcome=CASE
 WHEN epoch<>$2 THEN 'interrupted'
 WHEN flow_id=ANY($3) THEN 'confirmed'
 WHEN flow_id=ANY($4) THEN 'ended'
 ELSE 'expired' END
 WHERE node_id=$1 AND outcome='pending' AND
 (epoch<>$2 OR flow_id=ANY($4) OR expires_at<=clock_timestamp())`, node, b.Epoch, cancelled, ended)
	return err
}

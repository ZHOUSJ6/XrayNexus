package central

import (
	"net/http"
	"time"

	"github.com/google/uuid"
	"xraynexus/internal/classify"
)

const labelSourcesSQL = `SELECT node_id,user_id,alias AS label,0 AS priority FROM control.identities
 WHERE user_id=ANY($1) AND alias<>'' UNION ALL
 SELECT node_id,user_id,label,1 AS priority FROM control.node_clients WHERE user_id=ANY($1) AND label<>''`

type liveNode struct {
	ID       uuid.UUID  `json:"id"`
	Name     string     `json:"name"`
	Observed time.Time  `json:"observed_at"`
	Epoch    string     `json:"epoch"`
	Fresh    bool       `json:"fresh"`
	Flows    []liveFlow `json:"flows"`
}

func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("node")
	if id != "" && uuid.Validate(id) != nil {
		fail(w, 400, "节点 ID 无效")
		return
	}
	// Expired snapshots are useful for diagnosing an offline source. Do not
	// present their connection counts, traffic rates or IPs as live.
	rows, err := s.db.Query(r.Context(), `SELECT n.id,n.name,c.observed_at,c.epoch,
 c.observed_at BETWEEN now()-interval '5 seconds' AND now()+interval '2 seconds' AND n.last_seen IS NOT NULL,c.live
 FROM traffic.cursors c JOIN control.nodes n ON n.id=c.node_id
 WHERE n.token_sha IS NOT NULL AND n.deleted_at IS NULL AND ($1='' OR n.id::text=$1) ORDER BY n.name`, id)
	if err != nil {
		fail(w, 503, "暂时无法获取连接")
		return
	}
	defer rows.Close()
	list := []liveNode{}
	for rows.Next() {
		var n liveNode
		if err := rows.Scan(&n.ID, &n.Name, &n.Observed, &n.Epoch, &n.Fresh, &n.Flows); err != nil {
			fail(w, 503, "连接状态不可用")
			return
		}
		if !n.Fresh {
			n.Flows = []liveFlow{}
		}
		for i := range n.Flows {
			f := &n.Flows[i]
			f.Up = bidirectional(f.Up)
			f.Down = bidirectional(f.Down)
			f.UpRate = bidirectional(f.UpRate)
			f.DownRate = bidirectional(f.DownRate)
		}
		list = append(list, n)
	}
	if rows.Err() != nil {
		fail(w, 503, "暂时无法获取连接")
		return
	}
	type subject struct {
		node uuid.UUID
		user string
	}
	flows := map[subject][]*liveFlow{}
	var ids []string
	for _, node := range list {
		for i := range node.Flows {
			f := &node.Flows[i]
			if f.User == "" {
				continue
			}
			k := subject{node.ID, f.User}
			if len(flows[k]) == 0 {
				ids = append(ids, f.User)
			}
			flows[k] = append(flows[k], f)
		}
	}
	if len(ids) > 0 {
		labels, err := s.db.Query(r.Context(), `SELECT DISTINCT ON (node_id,user_id) node_id,user_id,label
   FROM (`+labelSourcesSQL+`) l ORDER BY node_id,user_id,priority,label`, ids)
		if err != nil {
			fail(w, 503, "用户标签读取失败")
			return
		}
		defer labels.Close()
		for labels.Next() {
			var k subject
			var label string
			if err := labels.Scan(&k.node, &k.user, &label); err != nil {
				fail(w, 503, "用户标签读取失败")
				return
			}
			for _, f := range flows[k] {
				f.UserLabel = label
			}
		}
		if labels.Err() != nil {
			fail(w, 503, "用户标签读取失败")
			return
		}
	}
	// Snapshots taken before a location database loaded (or updated) carry
	// empty locations; fill them from the current offline lookup at read
	// time instead of rewriting stored cursors.
	if s.rules != nil {
		if cur := s.rules.current.Load(); cur != nil && cur.HasLocations() {
			for i := range list {
				for j := range list[i].Flows {
					f := &list[i].Flows[j]
					if f.SourceGeo == (classify.Location{}) && f.Source != "" {
						f.SourceGeo = cur.Locate(f.Source)
					}
					if f.TargetGeo == (classify.Location{}) && f.Target != "" {
						f.TargetGeo = cur.Locate(f.Target)
					}
				}
			}
		}
	}
	reply(w, 200, map[string]any{"nodes": list, "now": time.Now().UTC()})
}

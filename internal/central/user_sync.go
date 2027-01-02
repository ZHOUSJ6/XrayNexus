package central

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/xconfig"
)

type configNode struct {
	NodeID     uuid.UUID       `json:"node_id"`
	NodeName   string          `json:"node_name"`
	PublicHost string          `json:"public_host"`
	Applied    *int64          `json:"applied"`
	Latest     int64           `json:"latest"`
	Inbounds   []inboundOption `json:"inbounds"`
}

type inboundOption struct {
	Index    int    `json:"index"`
	Tag      string `json:"tag"`
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
	Network  string `json:"network"`
	Security string `json:"security"`
}

func (s *Server) configNodes(ctx context.Context) ([]configNode, error) {
	rows, err := s.db.Query(ctx, `SELECT n.id,n.name,n.public_host,m.applied,
 coalesce((SELECT max(revision) FROM control.configs WHERE node_id=n.id),0)
 FROM control.nodes n LEFT JOIN control.managed m ON m.node_id=n.id
 WHERE n.token_sha IS NOT NULL AND n.deleted_at IS NULL ORDER BY n.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (configNode, error) {
		var n configNode
		err := row.Scan(&n.NodeID, &n.NodeName, &n.PublicHost, &n.Applied, &n.Latest)
		return n, err
	})
}

type configClient struct {
	ID, Password, Email, Method, Auth string
	Flow                              *string
}
type configInbound struct {
	Tag, Protocol  string
	Port           json.RawMessage
	StreamSettings struct {
		Network, Security, Method string
		HysteriaSettings          struct{ Auth string }
	}
	Settings *struct {
		Method, Password string
		Version          int
		Clients, Users   []json.RawMessage
	}
}

func (in configInbound) clientArray() (string, []json.RawMessage) {
	if in.Settings == nil {
		return "clients", nil
	}
	if in.Protocol == "hysteria" && len(in.Settings.Clients) == 0 && len(in.Settings.Users) > 0 {
		return "users", in.Settings.Users
	}
	return "clients", in.Settings.Clients
}

func configInbounds(raw json.RawMessage) []configInbound {
	var cfg struct{ Inbounds []json.RawMessage }
	if json.Unmarshal(raw, &cfg) != nil {
		return nil
	}
	in := make([]configInbound, len(cfg.Inbounds))
	for i, b := range cfg.Inbounds {
		if json.Unmarshal(b, &in[i]) != nil {
			in[i] = configInbound{}
		}
		in[i].Protocol = strings.ToLower(in[i].Protocol)
	}
	return in
}

func listInbounds(raw json.RawMessage) []inboundOption {
	options := []inboundOption{}
	for i, in := range configInbounds(raw) {
		if in.Tag == "" {
			continue
		}
		switch in.Protocol {
		case "vless", "vmess", "trojan", "shadowsocks", "hysteria":
		default:
			continue
		}
		port, _ := strconv.Atoi(strings.Trim(string(in.Port), `"`))
		opt := inboundOption{i, in.Tag, in.Protocol, port, in.StreamSettings.Network, in.StreamSettings.Security}
		if opt.Network == "" {
			opt.Network = "tcp"
			if in.StreamSettings.Method == "hysteria" || in.Protocol == "hysteria" {
				opt.Network = "hysteria"
			}
		}
		if opt.Security == "" {
			opt.Security = "none"
		}
		options = append(options, opt)
	}
	return options
}

type bindingEdit struct {
	tag    string
	remove bool
}

func bindingChanges(old, current []bindingTarget) map[uuid.UUID][]bindingEdit {
	edits := map[uuid.UUID][]bindingEdit{}
	keep := map[bindingTarget]bool{}
	for _, v := range current {
		keep[v] = true
		edits[v.NodeID] = append(edits[v.NodeID], bindingEdit{tag: v.InboundTag})
	}
	for _, v := range old {
		if !keep[v] {
			edits[v.NodeID] = append(edits[v.NodeID], bindingEdit{tag: v.InboundTag, remove: true})
		}
	}
	return edits
}

type syncResult struct {
	NodeID   uuid.UUID `json:"node_id"`
	NodeName string    `json:"node_name"`
	Revision int64     `json:"revision,omitempty"`
	Applied  bool      `json:"applied"`
	Error    string    `json:"error,omitempty"`
}

type clientChange struct {
	bindingEdit
	label, oldLabel  string
	secret, previous userSecret
}

func (c configClient) matches(protocol string, secret userSecret) bool {
	switch protocol {
	case "vless", "vmess":
		return c.ID != "" && strings.EqualFold(c.ID, secret.UUID)
	case "trojan", "shadowsocks":
		return c.Password != "" && c.Password == secret.Password
	case "hysteria":
		return c.Auth != "" && c.Auth == secret.Password
	}
	return false
}

func checkSSPassword(method, password string) error {
	if !strings.HasPrefix(method, "2022-") {
		return nil
	}
	size := 32
	if strings.Contains(method, "aes-128") {
		size = 16
	}
	data, err := base64.StdEncoding.DecodeString(password)
	if err != nil || len(data) != size {
		return errors.New("SS2022 密码需为 " + strconv.Itoa(size) + " 字节密钥的标准 Base64 编码")
	}
	return nil
}

// Edit only owned fields of an existing client. This preserves comments,
// per-client level, method and unknown extensions even during rotation.
func editUserClient(doc *xconfig.Document, change clientChange) (*xconfig.Document, string, error) {
	for i, in := range configInbounds(doc.JSON) {
		if in.Tag != change.tag {
			continue
		}
		fields := map[string]string{"email": change.label}
		switch in.Protocol {
		case "vless", "vmess":
			fields["id"] = change.secret.UUID
			if in.Protocol == "vless" && change.secret.Flow != "" {
				fields["flow"] = change.secret.Flow
			}
		case "trojan", "shadowsocks":
			fields["password"] = change.secret.Password
		case "hysteria":
			fields["auth"] = change.secret.Password
		default:
			return nil, "", errors.New("入站协议不支持用户同步")
		}
		found := -1
		var existing configClient
		key, clients := in.clientArray()
		for j, b := range clients {
			var c configClient
			if json.Unmarshal(b, &c) != nil {
				return nil, "", errors.New("入站客户端格式无效")
			}
			if c.matches(in.Protocol, change.secret) || c.matches(in.Protocol, change.previous) || c.Email != "" && (c.Email == change.label || c.Email == change.oldLabel) {
				if found >= 0 {
					return nil, "", errors.New("凭据或邮箱匹配多个客户端，请先核对配置")
				}
				found, existing = j, c
			}
		}
		path := []string{"inbounds", strconv.Itoa(i), "settings", key}
		if change.remove {
			if found < 0 {
				return doc, in.Protocol, nil
			}
			edited, err := doc.Edit(xconfig.Edit{Op: "remove", Path: append(path, strconv.Itoa(found))})
			return edited, in.Protocol, err
		}
		if in.Protocol == "shadowsocks" {
			method := existing.Method
			if method == "" && in.Settings != nil {
				method = in.Settings.Method
			}
			if method == "" {
				return nil, "", errors.New("请先设置 Shadowsocks 加密方法")
			}
			if err := checkSSPassword(method, change.secret.Password); err != nil {
				return nil, "", err
			}
		}
		if found >= 0 {
			path = append(path, strconv.Itoa(found))
			for _, key := range []string{"id", "password", "auth", "email", "flow"} {
				value, ok := fields[key]
				if !ok && !(key == "flow" && in.Protocol == "vless" && existing.Flow != nil) {
					continue
				}
				edit := xconfig.Edit{Op: "set", Path: append(path, key)}
				if ok {
					edit.Value, _ = json.Marshal(value)
				} else {
					edit.Op = "remove"
				}
				var err error
				doc, err = doc.Edit(edit)
				if err != nil {
					return nil, "", err
				}
			}
			return doc, in.Protocol, nil
		}
		edit := xconfig.Edit{Op: "set", Path: path}
		switch {
		case in.Settings == nil:
			edit.Path = path[:3]
			settings := map[string]any{"clients": []any{fields}}
			if in.Protocol == "hysteria" {
				settings["version"] = 2
			}
			edit.Value, _ = json.Marshal(settings)
		case clients == nil:
			edit.Value, _ = json.Marshal([]any{fields})
		default:
			edit.Op = "add"
			edit.Path = append(path, "-")
			edit.Value, _ = json.Marshal(fields)
		}
		edited, err := doc.Edit(edit)
		return edited, in.Protocol, err
	}
	return nil, "", errors.New("找不到绑定的入站标签")
}

// The caller holds the node lock. A node gets one atomic revision even
// when the same request both removes and adds inbounds.
func (s *Server) syncUserToNode(ctx context.Context, tx pgx.Tx, req *userRequest, oldLabel string, previous userSecret, edits []bindingEdit, res *syncResult) error {
	node := res.NodeID
	var rev int64
	var sealed []byte
	err := tx.QueryRow(ctx, `SELECT revision,ciphertext FROM control.configs WHERE node_id=$1 ORDER BY revision DESC LIMIT 1`, node).Scan(&rev, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		res.Error = "节点没有已保存的配置"
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := s.vault.Open(nil, nil, sealed, associated(node, rev))
	if err != nil {
		res.Error = "配置解密失败"
		return nil
	}
	doc, err := xconfig.Parse(string(raw))
	if err != nil {
		res.Error = "配置解析失败"
		return nil
	}
	protocols := map[string]string{}
	for _, edit := range edits {
		var protocol string
		change := clientChange{edit, req.label(), oldLabel, req.userSecret, previous}
		if edit.remove {
			// A newly assigned credential may already belong to a different
			// client on an inbound we are leaving. Only match the old identity.
			change.label, change.secret = oldLabel, previous
		}
		doc, protocol, err = editUserClient(doc, change)
		if err != nil {
			res.Error = edit.tag + " · " + err.Error()
			return nil
		}
		if !edit.remove {
			protocols[edit.tag] = protocol
		}
	}
	if _, err = doc.Check(); err != nil {
		res.Error = err.Error()
		return nil
	}
	rev++
	sealed = s.vault.Seal(nil, nil, []byte(doc.Text), associated(node, rev))
	if _, err = tx.Exec(ctx, "INSERT INTO control.configs(node_id,revision,ciphertext) VALUES($1,$2,$3)", node, rev, sealed); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "INSERT INTO control.operations(node_id,action,revision) VALUES($1,'user_sync',$2)", node, rev); err != nil {
		return err
	}
	for tag, protocol := range protocols {
		if _, err = tx.Exec(ctx, `UPDATE control.user_bindings SET synced_revision=$4,protocol=$5 WHERE user_id=$1 AND node_id=$2 AND inbound_tag=$3`, req.ID, node, tag, rev, protocol); err != nil {
			return err
		}
	}
	res.Revision = rev
	if req.Apply {
		_, err = queueCoreCommand(ctx, tx, node, "apply", &rev)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		res.Applied = err == nil
	}
	return err
}

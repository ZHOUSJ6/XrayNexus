package central

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
	"xraynexus/internal/share"
)

// Separate the subscription identity key from the credentials it protects.
type subscriptionVault struct {
	cipher.AEAD
	identityKey []byte
}

func clientRef(vault cipher.AEAD, node uuid.UUID, tag, protocol, credential string) string {
	v, ok := vault.(*subscriptionVault)
	if !ok || credential == "" {
		return ""
	}
	if protocol == "vless" || protocol == "vmess" {
		id, err := uuid.Parse(credential)
		if err != nil {
			return ""
		}
		credential = id.String()
	}
	data, _ := json.Marshal([]string{node.String(), tag, protocol, credential})
	mac := hmac.New(sha256.New, v.identityKey)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func clientCredentials(in configInbound) []string {
	_, clients := in.clientArray()
	if in.Protocol == "hysteria" && len(clients) == 0 && in.StreamSettings.HysteriaSettings.Auth != "" {
		return []string{in.StreamSettings.HysteriaSettings.Auth}
	}
	if in.Protocol == "shadowsocks" && in.Settings != nil && len(clients) == 0 {
		return []string{in.Settings.Password}
	}
	values := make([]string, len(clients))
	for i, raw := range clients {
		var c configClient
		if json.Unmarshal(raw, &c) != nil {
			continue
		}
		switch in.Protocol {
		case "vless", "vmess":
			values[i] = c.ID
		case "trojan", "shadowsocks":
			values[i] = c.Password
		case "hysteria":
			values[i] = c.Auth
		}
	}
	return values
}

func subscriptionClients(vault cipher.AEAD, node configNode, raw json.RawMessage) []availableClient {
	items, err := share.ListExportable(raw)
	if err != nil {
		return nil
	}
	inbounds := configInbounds(raw)
	credentials := make(map[int][]string)
	var clients []availableClient
	for _, c := range items {
		if c.InboundIndex >= len(inbounds) {
			continue
		}
		values, ok := credentials[c.InboundIndex]
		if !ok {
			values = clientCredentials(inbounds[c.InboundIndex])
			credentials[c.InboundIndex] = values
		}
		if c.ClientIndex >= len(values) {
			continue
		}
		ref := clientRef(vault, node.NodeID, c.InboundTag, c.Protocol, values[c.ClientIndex])
		if ref != "" {
			clients = append(clients, availableClient{node.NodeID, node.NodeName, node.PublicHost, node.Applied, c, ref})
		}
	}
	return clients
}

// Match within the current document only. A missing selector would make
// ExtractNodes export every client, so callers must skip empty groups.
func subscriptionPicks(vault cipher.AEAD, raw json.RawMessage, targets []subTarget, userID string, u subscriber) []share.Selector {
	byTag := map[string]configInbound{}
	for _, in := range configInbounds(raw) {
		byTag[in.Tag] = in
	}
	refs := map[string]map[string]string{}
	var picks []share.Selector
	for _, t := range targets {
		in, ok := byTag[t.InboundTag]
		if !ok {
			continue
		}
		if userID != "" {
			pick := userSelector(in, u)
			if pick.ClientID != "" {
				picks = append(picks, pick)
			}
			continue
		}
		if t.ClientRef == "" {
			continue
		}
		index := refs[in.Tag]
		if index == nil {
			index = map[string]string{}
			for _, value := range clientCredentials(in) {
				ref := clientRef(vault, t.NodeID, in.Tag, in.Protocol, value)
				if _, duplicate := index[ref]; duplicate {
					index[ref] = ""
				} else {
					index[ref] = value
				}
			}
			refs[in.Tag] = index
		}
		if credential := index[t.ClientRef]; credential != "" {
			picks = append(picks, share.Selector{InboundTag: t.InboundTag, ClientID: credential})
		}
	}
	return picks
}

func userSelector(in configInbound, u subscriber) share.Selector {
	pick := share.Selector{InboundTag: in.Tag}
	for _, credential := range clientCredentials(in) {
		match := credential != "" && credential == u.secret.Password
		if in.Protocol == "vless" || in.Protocol == "vmess" {
			match = credential != "" && strings.EqualFold(credential, u.secret.UUID)
		}
		if match {
			if pick.ClientID != "" {
				return share.Selector{}
			}
			pick.ClientID = credential
		}
	}
	return pick
}

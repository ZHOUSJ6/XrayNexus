package meter

import (
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

func validKey(s string) bool {
	if len(s) != 32 || strings.ToLower(s) != s {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
func validIP(s string) bool {
	if s == "" {
		return true
	}
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Zone() == "" && ip.Unmap().String() == s
}
func validTag(s string) bool {
	return len(s) <= 253 && utf8.ValidString(s) && strings.IndexFunc(s, unicode.IsControl) < 0
}

// Delayed batches retain their sampling time. An invalid frame must never
// advance the node cursor or drive unbounded counter/ID growth in SQL.
func (b Batch) Validate(now time.Time) error {
	if (b.Policy != "" && !validKey(b.Policy)) || !validKey(b.Epoch) || b.Seq < 1 || b.Skipped < 0 || b.At < 1 || b.At > now.Add(2*time.Minute).UnixMilli() || len(b.Flows) > MaxFlows || b.Flows == nil {
		return errors.New("invalid batch")
	}
	var last int64
	for _, s := range b.Flows {
		if s.ID <= last || s.Carrier < 0 || s.Started < 1 || s.Started > b.At || s.Ended != 0 && (s.Ended < s.Started || s.Ended > b.At) ||
			s.Up < 0 || s.Down < 0 || s.Up > 1<<55 || s.Down > 1<<55 || !validIP(s.Source) || !validIP(s.Target) || !validTag(s.Inbound) || !validTag(s.Outbound) || !validTag(s.Domain) || s.User != "" && !validKey(s.User) || (s.Network != "tcp" && s.Network != "udp") {
			return errors.New("invalid flow")
		}
		last = s.ID
	}
	return nil
}

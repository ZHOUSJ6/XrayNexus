package central

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"xraynexus/internal/hoststats"
)

var detectLocalPublicIP = hoststats.PublicIP

// requestPublicIP is address metadata for authenticated nodes only.
// Panel access and rate limits must continue to use the TCP peer alone.
func requestPublicIP(r *http.Request) string {
	if ip := hoststats.ParsePublicIP(r.Header.Get(hoststats.PublicIPHeader)); ip != "" {
		return ip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil || peer.Zone() != "" {
		return ""
	}
	peer = peer.Unmap()
	if hoststats.IsPublicIP(peer) {
		return peer.String()
	}
	if !peer.IsLoopback() && !peer.IsPrivate() {
		return ""
	}
	lines := r.Header.Values("X-Forwarded-For")
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		for {
			j := strings.LastIndexByte(line, ',')
			if ip := hoststats.ParsePublicIP(line[j+1:]); ip != "" {
				return ip
			}
			if j < 0 {
				break
			}
			line = line[:j]
		}
	}
	return hoststats.ParsePublicIP(r.Header.Get("X-Real-IP"))
}

func fillPublicHost(ctx context.Context, tx pgx.Tx, id uuid.UUID, ip string) error {
	if ip == "" {
		return nil
	}
	_, err := tx.Exec(ctx, "UPDATE control.nodes SET public_host=$2 WHERE id=$1 AND public_host=''", id, ip)
	return err
}

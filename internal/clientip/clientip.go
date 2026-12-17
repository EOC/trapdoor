// Package clientip works out who a request is really from and normalises it
// to the unit we ban: an IPv4 /32 or an IPv6 /64 (one host controls a whole
// /64, so banning a single v6 address is pointless).
package clientip

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

const (
	HeaderClientIP = "X-Trapdoor-Client-IP"
	HeaderEdge     = "X-Trapdoor-Edge"
	HeaderHost     = "X-Trapdoor-Host"
)

var ErrUntrusted = errors.New("request did not come from the trusted edge")

// FromRequest returns the client address the Worker vouched for. The header is
// only honoured when the TCP peer is trusted (cloudflared) AND the request
// carries the shared edge secret; otherwise anyone who reached the sidecar
// could pick an IP to frame.
func FromRequest(r *http.Request, trusted []netip.Prefix, edgeSecret []byte) (netip.Addr, error) {
	peer, err := peerAddr(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	if !inAny(peer, trusted) {
		return netip.Addr{}, fmt.Errorf("%w: peer %s", ErrUntrusted, peer)
	}
	got := []byte(r.Header.Get(HeaderEdge))
	if len(edgeSecret) == 0 || subtle.ConstantTimeCompare(got, edgeSecret) != 1 {
		return netip.Addr{}, fmt.Errorf("%w: bad edge secret", ErrUntrusted)
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get(HeaderClientIP)))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("%w: bad %s", ErrUntrusted, HeaderClientIP)
	}
	return addr.Unmap(), nil
}

// Host returns the original Host the Worker saw, falling back to r.Host.
func Host(r *http.Request) string {
	if h := r.Header.Get(HeaderHost); h != "" {
		return h
	}
	return r.Host
}

// Key is the ban unit for addr.
func Key(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	if addr.Is4() {
		return netip.PrefixFrom(addr, 32)
	}
	p, _ := addr.Prefix(64)
	return p
}

// KVKey renders a Key in the exact format the Worker computes:
// "tarpit:1.2.3.4/32" or "tarpit:2001:0db8:0000:0001::/64" (four zero-padded
// groups, so neither side needs RFC 5952 compression logic).
func KVKey(p netip.Prefix) string {
	a := p.Addr()
	if a.Is4() {
		return "tarpit:" + p.String()
	}
	b := a.As16()
	return fmt.Sprintf("tarpit:%02x%02x:%02x%02x:%02x%02x:%02x%02x::/64",
		b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7])
}

func peerAddr(remote string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("parse peer %q: %w", remote, err)
	}
	return a.Unmap(), nil
}

func inAny(a netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Package edge is local edge mode: the sidecar fronts the app itself and does
// in-process what the Cloudflare Worker and WAF do in production.
//
//	banned IP                        -> 403 (the WAF block rule)
//	decoy path / canary / tarpitted  -> trap handler
//	everything else                  -> reverse-proxied to the upstream app
//
// It reads offender state straight from the store, so there is no KV or IP
// List and no propagation lag. Meant for environments with no Cloudflare
// (local Narwhal testbeds), not as a production front door.
package edge

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/example/trapdoor/internal/canary"
	"github.com/example/trapdoor/internal/clientip"
	"github.com/example/trapdoor/internal/config"
	"github.com/example/trapdoor/internal/store"
)

const (
	maxBodyScan   = 64 << 10
	maxInjectBody = 5 << 20
	trustRefresh  = 30 * time.Second
)

type Proxy struct {
	cfg      *config.Config
	trap     http.Handler
	store    *store.Store
	upstream *httputil.ReverseProxy
	log      *slog.Logger
	now      func() time.Time
	trusted  *trustSet
	script   []byte
}

type ctxKey struct{}

func New(cfg *config.Config, trap http.Handler, s *store.Store, script []byte, log *slog.Logger, now func() time.Time) (*Proxy, error) {
	u, err := url.Parse(cfg.Edge.Upstream)
	if err != nil {
		return nil, err
	}
	p := &Proxy{cfg: cfg, trap: trap, store: s, log: log, now: now, script: script,
		trusted: newTrustSet(cfg.Edge.TrustedProxies, log)}
	p.upstream = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host // keep the public hostname so app redirects stay on it
			if ip, ok := pr.In.Context().Value(ctxKey{}).(netip.Addr); ok {
				pr.Out.Header.Set("X-Forwarded-For", ip.String())
				pr.Out.Header.Set("X-Real-IP", ip.String())
			}
			pr.Out.Header.Set("X-Forwarded-Host", pr.In.Host)
			pr.Out.Header.Set("X-Forwarded-Proto", "http")
			if cfg.Edge.InjectScript != "" {
				pr.Out.Header.Set("Accept-Encoding", "identity") // so HTML can be rewritten
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("upstream", "err", err, "path", r.URL.Path)
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
	}
	if cfg.Edge.InjectScript != "" {
		p.upstream.ModifyResponse = p.injectScript
	}
	return p, nil
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, err := p.clientIP(r)
	if err != nil {
		p.log.Warn("edge: no client ip", "err", err, "peer", r.RemoteAddr)
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	if p.cfg.Edge.InjectScript != "" && r.URL.Path == p.cfg.Edge.InjectScript {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Write(p.script)
		return
	}
	key := clientip.Key(ip)

	off, err := p.store.GetOffender(r.Context(), key.String())
	if err != nil && err != store.ErrNotFound {
		p.log.Error("edge: offender lookup", "err", err) // fail open
	}
	active := off.State.Active() && off.ExpiresAt.After(p.now())
	if active && off.State == store.StateBan {
		http.Error(w, "Access denied", http.StatusForbidden)
		return
	}

	_, isDecoy := p.cfg.MatchDecoy(r.URL.Path)
	if isDecoy || p.hasCanary(r) || active {
		p.toTrap(w, r, ip)
		return
	}
	p.upstream.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, ip)))
}

// toTrap hands the request to the trap handler exactly as the Worker would:
// vouched-for client IP, edge secret, original host, from a loopback peer.
func (p *Proxy) toTrap(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	r2 := r.Clone(r.Context())
	for k := range r2.Header {
		if strings.HasPrefix(k, "X-Trapdoor-") && k != "X-Trapdoor-Auth" {
			r2.Header.Del(k)
		}
	}
	r2.Header.Set(clientip.HeaderClientIP, ip.String())
	r2.Header.Set(clientip.HeaderEdge, string(p.cfg.EdgeSecret))
	r2.Header.Set(clientip.HeaderHost, r.Host)
	r2.RemoteAddr = "127.0.0.1:1"
	p.trap.ServeHTTP(w, r2)
}

// hasCanary scans URL, headers and a bounded body, unlike the Worker, which
// can't cheaply read bodies. The body is restored for the next hop.
func (p *Proxy) hasCanary(r *http.Request) bool {
	var buf bytes.Buffer
	buf.WriteString(r.URL.RawQuery)
	for _, vs := range r.Header {
		for _, v := range vs {
			buf.WriteByte('\n')
			buf.WriteString(v)
		}
	}
	if r.Body != nil && r.ContentLength <= maxBodyScan {
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyScan))
		r.Body.Close()
		r.Body = io.NopCloser(bytes.NewReader(body))
		buf.WriteByte('\n')
		buf.Write(body)
	}
	s := buf.String()
	return len(canary.FindTokens(s)) > 0 || len(canary.FindAWSKeyIDs(s)) > 0
}

func (p *Proxy) clientIP(r *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	peer = peer.Unmap()
	if !p.trusted.contains(peer) {
		return peer, nil
	}
	if a, err := netip.ParseAddr(strings.TrimSpace(r.Header.Get("X-Real-IP"))); err == nil {
		return a.Unmap(), nil
	}
	// Rightmost entry is what the trusted proxy itself saw.
	parts := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	if a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1])); err == nil {
		return a.Unmap(), nil
	}
	return peer, nil
}

var bodyClose = regexp.MustCompile(`(?i)</body\s*>`)

func (p *Proxy) injectScript(res *http.Response) error {
	if !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") || res.Header.Get("Content-Encoding") != "" {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxInjectBody+1))
	res.Body.Close()
	if err != nil {
		return err
	}
	if len(body) <= maxInjectBody {
		tag := []byte(`<script src="` + p.cfg.Edge.InjectScript + `" defer></script>`)
		if loc := lastMatch(bodyClose, body); loc != nil {
			body = append(body[:loc[0]:loc[0]], append(tag, body[loc[0]:]...)...)
		} else {
			body = append(body, tag...)
		}
	}
	res.Body = io.NopCloser(bytes.NewReader(body))
	res.ContentLength = int64(len(body))
	res.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

func lastMatch(re *regexp.Regexp, b []byte) []int {
	all := re.FindAllIndex(b, -1)
	if len(all) == 0 {
		return nil
	}
	return all[len(all)-1]
}

// trustSet holds CIDRs plus hostnames (container names) resolved lazily,
// since container IPs change across restarts.
type trustSet struct {
	mu       sync.Mutex
	prefixes []netip.Prefix
	hosts    []string
	resolved []netip.Addr
	at       time.Time
	log      *slog.Logger
}

func newTrustSet(entries []string, log *slog.Logger) *trustSet {
	t := &trustSet{log: log}
	for _, e := range entries {
		if p, err := netip.ParsePrefix(e); err == nil {
			t.prefixes = append(t.prefixes, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			t.prefixes = append(t.prefixes, netip.PrefixFrom(a, a.BitLen()))
		} else {
			t.hosts = append(t.hosts, e)
		}
	}
	return t
}

func (t *trustSet) contains(a netip.Addr) bool {
	for _, p := range t.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	if len(t.hosts) == 0 {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if time.Since(t.at) > trustRefresh {
		t.resolved = t.resolved[:0]
		for _, h := range t.hosts {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
			cancel()
			if err != nil {
				t.log.Warn("edge: resolve trusted proxy", "host", h, "err", err)
				continue
			}
			for _, x := range addrs {
				t.resolved = append(t.resolved, x.Unmap())
			}
		}
		t.at = time.Now()
	}
	for _, x := range t.resolved {
		if x == a {
			return true
		}
	}
	return false
}

// Package decoy is the sidecar's HTTP surface: everything the Worker forwards
// (decoy paths, requests carrying canary-looking strings, and every request
// from a tarpitted IP) lands here.
package decoy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/example/trapdoor/internal/bypass"
	"github.com/example/trapdoor/internal/canary"
	"github.com/example/trapdoor/internal/clientip"
	"github.com/example/trapdoor/internal/config"
	"github.com/example/trapdoor/internal/metrics"
	"github.com/example/trapdoor/internal/policy"
	"github.com/example/trapdoor/internal/store"
	"github.com/example/trapdoor/internal/tarpit"
)

const maxBodyScan = 64 << 10

type Handler struct {
	Cfg    *config.Config
	Policy *policy.Policy
	Store  *store.Store
	Tarpit *tarpit.Tarpit
	M      *metrics.Metrics
	Log    *slog.Logger
	Now    func() time.Time
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	addr, err := clientip.FromRequest(r, h.Cfg.TrustedPrefixes, h.Cfg.EdgeSecret)
	if err != nil {
		h.M.Untrusted.Inc()
		h.Log.Warn("untrusted request", "err", err, "peer", r.RemoteAddr)
		http.NotFound(w, r)
		return
	}
	now := h.Now()
	key := clientip.Key(addr)
	host := clientip.Host(r)
	bypassed := bypass.Verify(h.Cfg.BypassSecret, r.Header.Get(bypass.Header), host, now, h.Cfg.Bypass.MaxAge)
	dec, isDecoy := h.Cfg.MatchDecoy(r.URL.Path)

	in := policy.Input{
		Key: key, Host: host, Path: r.URL.Path, Bypass: bypassed,
		CanaryOwners: h.presentedCanaries(r),
		Detail:       map[string]any{"method": r.Method, "ua": r.UserAgent()},
	}
	if isDecoy {
		in.Tier = dec.Tier
	}
	if len(in.CanaryOwners) > 0 {
		h.M.CanaryReuse.Inc()
	}

	d, err := h.Policy.Evaluate(r.Context(), in)
	if err != nil {
		// Fail soft: still serve the decoy, just without punishment.
		h.Log.Error("policy evaluate", "err", err, "cidr", key)
		d = policy.Decision{Action: policy.Observe, Tier: in.Tier}
	}
	h.M.Requests.WithLabelValues(strconv.Itoa(d.Tier), string(d.Action)).Inc()
	if d.Tier >= 2 || len(d.Changed) > 0 {
		h.Log.Info("trap", "cidr", key, "host", host, "path", r.URL.Path, "tier", d.Tier,
			"action", d.Action, "enforced", d.Enforced, "changed", d.Changed)
	}

	if d.Slow() {
		h.Tarpit.Hold(r.Context()) // false = cap reached, answer immediately
	}
	if r.Context().Err() != nil {
		return // client gave up while held
	}

	w.Header().Set("Cache-Control", "no-store") // per-client canaries must never be cached at the edge
	if !isDecoy {
		h.serveTarpitted(w, r, key)
		return
	}
	switch dec.Kind {
	case config.KindEnv:
		h.serveEnv(w, r, key)
	case config.KindGit:
		h.serveGit(w, r, key)
	case config.KindLogin:
		h.serveLogin(w, r, key)
	case config.KindJSON:
		h.serveJSON(w, r, key)
	}
}

// presentedCanaries scans the query, headers and (bounded) body for planted
// credentials and returns who each valid one was issued to.
func (h *Handler) presentedCanaries(r *http.Request) []netip.Prefix {
	var buf bytes.Buffer
	buf.WriteString(r.URL.RawQuery)
	buf.WriteByte('\n')
	for k, vs := range r.Header {
		if strings.HasPrefix(k, "X-Trapdoor-") {
			continue
		}
		for _, v := range vs {
			buf.WriteString(v)
			buf.WriteByte('\n')
		}
	}
	if r.Body != nil {
		body, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyScan))
		buf.Write(body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	text := buf.String()

	var owners []netip.Prefix
	for _, tok := range canary.FindTokens(text) {
		if info, err := canary.Decode(h.Cfg.CanarySecret, tok); err == nil {
			owners = append(owners, info.Key)
		}
	}
	for _, id := range canary.FindAWSKeyIDs(text) {
		c, err := h.Store.GetCanary(r.Context(), id)
		if err != nil {
			continue
		}
		if p, err := netip.ParsePrefix(c.IssuedTo); err == nil {
			owners = append(owners, p)
		}
	}
	return owners
}

func (h *Handler) issueToken(r *http.Request, key netip.Prefix) string {
	tok, info, err := canary.Issue(h.Cfg.CanarySecret, key, h.Now())
	if err != nil {
		h.Log.Error("issue canary", "err", err)
		return "tdk_unavailable"
	}
	if err := h.Store.PutCanary(r.Context(), store.Canary{ID: info.ID, IssuedTo: key.String(), IssuedAt: info.IssuedAt, Path: r.URL.Path}); err != nil {
		h.Log.Error("store canary", "err", err)
	}
	h.M.CanaryIssued.WithLabelValues("tdk").Inc()
	return tok
}

func (h *Handler) issueAWS(r *http.Request, key netip.Prefix) (string, string) {
	id, sec, err := canary.NewAWSPair(h.Cfg.CanarySecret)
	if err != nil {
		h.Log.Error("issue aws canary", "err", err)
		return "", ""
	}
	if err := h.Store.PutCanary(r.Context(), store.Canary{ID: id, IssuedTo: key.String(), IssuedAt: h.Now(), Path: r.URL.Path}); err != nil {
		h.Log.Error("store aws canary", "err", err)
	}
	h.M.CanaryIssued.WithLabelValues("aws").Inc()
	return id, sec
}

// adminPrefix is where the tier-2 decoys live, used for cross-links.
func (h *Handler) adminPrefix() string {
	for _, d := range h.Cfg.Decoys {
		if d.Tier == 2 {
			if i := strings.LastIndex(strings.TrimSuffix(d.Path, "/"), "/"); i > 0 {
				return d.Path[:i]
			}
		}
	}
	return "/api/internal/admin"
}

func (h *Handler) serveEnv(w http.ResponseWriter, r *http.Request, key netip.Prefix) {
	tok := h.issueToken(r, key)
	awsID, awsSecret := h.issueAWS(r, key)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintf(w, `APP_ENV=production
APP_DEBUG=false
APP_URL=https://%[1]s
DATABASE_URL=postgres://app_rw:%[2]s@db-primary.internal:5432/app_production
REDIS_URL=redis://cache.internal:6379/0
JWT_SECRET=%[3]s
INTERNAL_ADMIN_URL=https://%[1]s%[4]s
ADMIN_API_KEY=%[2]s
AWS_ACCESS_KEY_ID=%[5]s
AWS_SECRET_ACCESS_KEY=%[6]s
AWS_DEFAULT_REGION=eu-west-1
S3_BUCKET=app-production-uploads
`, clientip.Host(r), tok, randHex(32), h.adminPrefix(), awsID, awsSecret)
}

func (h *Handler) serveGit(w http.ResponseWriter, r *http.Request, key netip.Prefix) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	switch {
	case strings.HasSuffix(r.URL.Path, "/HEAD"):
		io.WriteString(w, "ref: refs/heads/main\n")
	case strings.HasSuffix(r.URL.Path, "/config"):
		fmt.Fprintf(w, `[core]
	repositoryformatversion = 0
	filemode = true
	bare = false
[remote "origin"]
	url = https://deploy-bot:%s@git.corp.invalid/platform/web-app.git
	fetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
	remote = origin
	merge = refs/heads/main
`, h.issueToken(r, key))
	default:
		http.NotFound(w, r)
	}
}

func (h *Handler) serveLogin(w http.ResponseWriter, r *http.Request, key netip.Prefix) {
	if r.Method != http.MethodPost {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><title>Admin sign in</title></head><body>
<form method="post" action="%s"><input name="username" autocomplete="username">
<input name="password" type="password" autocomplete="current-password"><button>Sign in</button></form>
</body></html>`, html.EscapeString(r.URL.Path))
		return
	}
	// Any credentials "work" and hand back a canary session token: using it
	// anywhere is a tier-3 ban.
	writeJSON(w, map[string]any{
		"token": h.issueToken(r, key), "token_type": "Bearer", "expires_in": 3600,
		"user":   map[string]any{"id": 1, "role": "superuser"},
		"_links": map[string]string{"users": h.adminPrefix() + "/users", "impersonate": h.adminPrefix() + "/impersonate"},
	})
}

func (h *Handler) serveJSON(w http.ResponseWriter, r *http.Request, key netip.Prefix) {
	seed := tarpit.Seed(key.String(), r.URL.Path)
	switch {
	case strings.HasSuffix(r.URL.Path, "/roles"):
		writeJSON(w, map[string]any{"data": tarpit.Roles(seed)})
	case strings.Contains(r.URL.Path, "/impersonate"):
		writeJSON(w, map[string]any{
			"session_token": h.issueToken(r, key), "impersonating": r.URL.Query().Get("user_id"),
			"expires_in": 900,
		})
	default:
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		writeJSON(w, tarpit.Users(seed, r.URL.Path, h.adminPrefix(), page))
	}
}

// serveTarpitted answers real routes for an IP we've already caught: plausible
// but fake, and never proxied to the app.
func (h *Handler) serveTarpitted(w http.ResponseWriter, r *http.Request, key netip.Prefix) {
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, `<!doctype html><html><head><title>Dashboard</title></head><body>
<p>Loading&hellip;</p><script src="/static/js/admin.chunk.js"></script>
<a href="%[1]s/users">Users</a> <a href="%[1]s/roles">Roles</a></body></html>`, h.adminPrefix())
		return
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	writeJSON(w, tarpit.Users(tarpit.Seed(key.String(), r.URL.Path), r.URL.Path, h.adminPrefix(), page))
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

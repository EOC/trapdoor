package edge

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/trapdoor/internal/canary"
	"github.com/example/trapdoor/internal/clientip"
	"github.com/example/trapdoor/internal/config"
	"github.com/example/trapdoor/internal/store"
)

var canarySecret = []byte(strings.Repeat("c", 32))

func issuedToken(t *testing.T) string {
	t.Helper()
	tok, _, err := canary.Issue(canarySecret, netip.MustParsePrefix("198.51.100.7/32"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

type rig struct {
	edge     *httptest.Server
	s        *store.Store
	trapHits []*http.Request
	upHits   []*http.Request
}

func newRig(t *testing.T, inject string) *rig {
	t.Helper()
	rg := &rig{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rg.upHits = append(rg.upHits, r)
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, "<html><body><p>shop</p></body></html>")
			return
		}
		io.WriteString(w, "upstream:"+string(b))
	}))
	t.Cleanup(up.Close)

	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	rg.s = s

	cfg := &config.Config{
		Decoys:       []config.Decoy{{Path: "/.git/", Prefix: true, Tier: 1, Kind: config.KindGit}},
		EdgeSecret:   []byte(strings.Repeat("e", 32)),
		CanarySecret: canarySecret,
	}
	cfg.Edge.Upstream = up.URL
	cfg.Edge.TrustedProxies = []string{"127.0.0.1/32"}
	cfg.Edge.InjectScript = inject

	trap := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rg.trapHits = append(rg.trapHits, r)
		io.WriteString(w, "trap")
	})
	p, err := New(cfg, trap, s, []byte("/*decoys*/"), slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	rg.edge = httptest.NewServer(p)
	t.Cleanup(rg.edge.Close)
	return rg
}

func (rg *rig) get(t *testing.T, method, path, clientIP string, hdr map[string]string, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, rg.edge.URL+path, strings.NewReader(body))
	req.Header.Set("X-Real-IP", clientIP) // test client connects from 127.0.0.1, a trusted proxy
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func (rg *rig) setState(t *testing.T, cidr string, st store.State) {
	t.Helper()
	ctx := context.Background()
	err := rg.s.Tx(ctx, func(tx *store.Tx) error {
		return tx.PutOffender(ctx, store.Offender{CIDR: cidr, State: st, ExpiresAt: time.Now().Add(time.Hour), UpdatedAt: time.Now()})
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRouting(t *testing.T) {
	rg := newRig(t, "")
	tok := issuedToken(t)

	if _, body := rg.get(t, "GET", "/books", "203.0.113.1", nil, ""); body != "upstream:" {
		t.Errorf("clean request: %q", body)
	}
	if r := rg.upHits[0]; r.Header.Get("X-Forwarded-For") != "203.0.113.1" || r.Header.Get("X-Trapdoor-Edge") != "" {
		t.Errorf("upstream headers: XFF=%q edge=%q", r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Trapdoor-Edge"))
	}

	if _, body := rg.get(t, "GET", "/.git/HEAD", "203.0.113.2", nil, ""); body != "trap" {
		t.Errorf("decoy: %q", body)
	}
	tr := rg.trapHits[0]
	if tr.Header.Get(clientip.HeaderClientIP) != "203.0.113.2" || tr.Header.Get(clientip.HeaderEdge) != strings.Repeat("e", 32) || tr.RemoteAddr != "127.0.0.1:1" {
		t.Errorf("trap request: ip=%q peer=%q", tr.Header.Get(clientip.HeaderClientIP), tr.RemoteAddr)
	}

	// Canary only in a POST body still reaches the trap, and the body survives.
	if _, body := rg.get(t, "POST", "/login", "203.0.113.3", nil, "password="+tok); body != "trap" {
		t.Errorf("body canary: %q", body)
	}
	if b, _ := io.ReadAll(rg.trapHits[1].Body); !strings.Contains(string(b), tok) {
		t.Errorf("trap lost the body: %q", b)
	}

	rg.setState(t, "203.0.113.4/32", store.StateTarpit)
	if _, body := rg.get(t, "GET", "/books", "203.0.113.4", nil, ""); body != "trap" {
		t.Errorf("tarpitted: %q", body)
	}

	rg.setState(t, "203.0.113.5/32", store.StateBan)
	if code, _ := rg.get(t, "GET", "/.git/HEAD", "203.0.113.5", nil, ""); code != 403 {
		t.Errorf("banned: %d", code)
	}

	// Client can't forge the edge secret through to the trap.
	rg.get(t, "GET", "/.git/HEAD", "203.0.113.6", map[string]string{clientip.HeaderClientIP: "198.51.100.1"}, "")
	if got := rg.trapHits[len(rg.trapHits)-1].Header.Get(clientip.HeaderClientIP); got != "203.0.113.6" {
		t.Errorf("forged client ip reached trap: %q", got)
	}
}

func TestUntrustedPeerCannotSpoofIP(t *testing.T) {
	rg := newRig(t, "")
	p := rg.edge.Config.Handler.(*Proxy)
	p.trusted = newTrustSet(nil, p.log)
	rg.get(t, "GET", "/books", "203.0.113.9", nil, "")
	if got := rg.upHits[0].Header.Get("X-Forwarded-For"); got != "127.0.0.1" {
		t.Errorf("untrusted peer's X-Real-IP honoured: %q", got)
	}
}

func TestInjectScript(t *testing.T) {
	rg := newRig(t, "/static/js/vendor/api-client.min.js")
	_, body := rg.get(t, "GET", "/", "203.0.113.1", nil, "")
	want := `<p>shop</p><script src="/static/js/vendor/api-client.min.js" defer></script></body>`
	if !strings.Contains(body, want) {
		t.Errorf("not injected: %s", body)
	}
	if _, js := rg.get(t, "GET", "/static/js/vendor/api-client.min.js", "203.0.113.1", nil, ""); js != "/*decoys*/" {
		t.Errorf("script: %q", js)
	}
	if _, body := rg.get(t, "GET", "/books", "203.0.113.1", nil, ""); strings.Contains(body, "<script") {
		t.Errorf("injected into non-HTML: %s", body)
	}
}

func TestLargeBodiesReachUpstreamIntact(t *testing.T) {
	const size = 200_000
	for name, chunked := range map[string]bool{"content-length": false, "chunked": true} {
		t.Run(name, func(t *testing.T) {
			rg := newRig(t, "")
			var body io.Reader = strings.NewReader(strings.Repeat("x", size))
			if chunked {
				body = io.MultiReader(body) // hides the length from net/http
			}
			req, _ := http.NewRequest("POST", rg.edge.URL+"/upload", body)
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, _ := io.ReadAll(res.Body)
			if n := len(got) - len("upstream:"); n != size {
				t.Errorf("upstream received %d bytes, want %d", n, size)
			}
		})
	}
}

func TestOnlyIssuedCredentialsAreTrapped(t *testing.T) {
	rg := newRig(t, "")
	issued := "AKIAABCDEFGHIJKLMNOP"
	if err := rg.s.PutCanary(t.Context(), store.Canary{ID: issued, IssuedTo: "198.51.100.7/32", IssuedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	forged := "tdk_" + strings.Repeat("a", 30) + "." + strings.Repeat("b", 24)
	cases := map[string]struct{ cred, want string }{
		"issued aws key":         {issued, "trap"},
		"issued token":           {issuedToken(t), "trap"},
		"someone's real aws key": {"AKIAZZZZZZZZZZZZZZZZ", "upstream:"},
		"forged token":           {forged, "upstream:"},
	}
	for name, tc := range cases {
		if _, got := rg.get(t, "GET", "/books", "203.0.113.20", map[string]string{"X-Api-Key": tc.cred}, ""); got != tc.want {
			t.Errorf("%s: got %q, want %q", name, got, tc.want)
		}
	}
}

func TestCrossSiteLinkWithCanaryReachesTheApp(t *testing.T) {
	rg := newRig(t, "")
	_, got := rg.get(t, "GET", "/books?ref="+issuedToken(t), "203.0.113.21", map[string]string{"Sec-Fetch-Site": "cross-site"}, "")
	if got != "upstream:" {
		t.Errorf("visitor following another site's link got %q", got)
	}
}

package decoy

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/example/trapdoor/internal/bypass"
	"github.com/example/trapdoor/internal/clientip"
	"github.com/example/trapdoor/internal/config"
	"github.com/example/trapdoor/internal/metrics"
	"github.com/example/trapdoor/internal/policy"
	"github.com/example/trapdoor/internal/store"
	"github.com/example/trapdoor/internal/tarpit"
)

var testEnv = map[string]string{
	"TRAPDOOR_CANARY_SECRET": strings.Repeat("c", 32),
	"TRAPDOOR_BYPASS_SECRET": strings.Repeat("b", 32),
	"TRAPDOOR_EDGE_SECRET":   strings.Repeat("e", 32),
}

type rig struct {
	h     *Handler
	s     *store.Store
	srv   *httptest.Server
	holds int
}

func newRig(t *testing.T, enforce bool) *rig {
	t.Helper()
	raw, err := os.ReadFile("../../trapdoor.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(raw, func(k string) string { return testEnv[k] })
	if err != nil {
		t.Fatal(err)
	}
	cfg.Enforce = enforce
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	m := metrics.New()
	now := func() time.Time { return time.Now() }
	rg := &rig{s: s}
	rg.h = &Handler{
		Cfg: cfg, Store: s, M: m, Now: now,
		Log:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		Policy: policy.New(s, policy.Config{Enforce: enforce, TarpitTTL: cfg.Tarpit.TTL, BanBase: cfg.Ban.BaseTTL, BanMax: cfg.Ban.MaxTTL}, now, nil),
		// Zero delay keeps the test fast; the tarpit's delay logic has its own tests.
		Tarpit: tarpit.New(10, 0, 0, m.TarpitHeld, m.TarpitOverflow),
	}
	rg.srv = httptest.NewServer(rg.h)
	t.Cleanup(func() { rg.srv.Close(); s.Close() })
	return rg
}

func (rg *rig) do(t *testing.T, method, path, clientIP string, hdr map[string]string, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, rg.srv.URL+path, strings.NewReader(body))
	req.Header.Set(clientip.HeaderEdge, testEnv["TRAPDOOR_EDGE_SECRET"])
	req.Header.Set(clientip.HeaderClientIP, clientIP)
	req.Header.Set(clientip.HeaderHost, "app.example.com")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if cc := res.Header.Get("Cache-Control"); res.StatusCode == 200 && cc != "no-store" {
		t.Errorf("%s: Cache-Control = %q", path, cc)
	}
	return res.StatusCode, string(b)
}

var tokRe = regexp.MustCompile(`tdk_[a-z2-7]+\.[a-z2-7]+`)
var awsRe = regexp.MustCompile(`AKIA[A-Z2-7]{16}`)

func state(t *testing.T, s *store.Store, cidr string) store.State {
	t.Helper()
	o, err := s.GetOffender(t.Context(), cidr)
	if err != nil {
		return ""
	}
	return o.State
}

func TestEndToEnd(t *testing.T) {
	rg := newRig(t, true)
	const a, b, c = "203.0.113.7", "198.51.100.9", "192.0.2.44"

	// T1: /.env hands out per-requester canaries and tarpits the IP.
	code, env := rg.do(t, "GET", "/.env", a, nil, "")
	tok := tokRe.FindString(env)
	awsID := awsRe.FindString(env)
	if code != 200 || tok == "" || awsID == "" {
		t.Fatalf("/.env: %d %q", code, env)
	}
	if st := state(t, rg.s, a+"/32"); st != store.StateTarpit {
		t.Fatalf("after /.env state = %q", st)
	}

	// Tarpitted IP on a real route gets fake data, not a 404.
	if code, body := rg.do(t, "GET", "/api/orders", a, map[string]string{"Accept": "application/json"}, ""); code != 200 || !strings.Contains(body, "corp.invalid") {
		t.Fatalf("tarpitted real route: %d %s", code, body)
	}

	// T3: the tdk canary replayed from a new IP bans both.
	rg.do(t, "GET", "/api/internal/admin/users", b, map[string]string{"Authorization": "Bearer " + tok}, "")
	if sa, sb := state(t, rg.s, a+"/32"), state(t, rg.s, b+"/32"); sa != store.StateBan || sb != store.StateBan {
		t.Fatalf("after canary reuse: a=%q b=%q", sa, sb)
	}

	// AWS-style canary in a POST body from a third IP: resolved via the store.
	rg.do(t, "POST", "/api/internal/admin/login", c, nil, "aws_access_key_id="+awsID)
	if sc := state(t, rg.s, c+"/32"); sc != store.StateBan {
		t.Fatalf("aws canary reuse: c=%q", sc)
	}
	if o, _ := rg.s.GetOffender(t.Context(), a+"/32"); o.Bans != 1 {
		t.Errorf("owner a re-escalated while banned: bans=%d", o.Bans)
	}
}

func TestDecoyKinds(t *testing.T) {
	rg := newRig(t, true)
	cases := []struct {
		method, path, want string
	}{
		{"GET", "/.git/HEAD", "ref: refs/heads/main"},
		{"GET", "/.git/config", "deploy-bot:tdk_"},
		{"GET", "/admin/login", "<form"},
		{"POST", "/admin/login", `"token":"tdk_`},
		{"GET", "/api/internal/admin/roles", `"superuser"`},
		{"GET", "/api/internal/admin/impersonate?user_id=7", `"session_token":"tdk_`},
		{"GET", "/api/internal/admin/users?page=2", `"next":"/api/internal/admin/users?page=3"`},
	}
	for i, tc := range cases {
		ip := "192.0.2." + string(rune('1'+i))
		code, body := rg.do(t, tc.method, tc.path, ip, nil, "username=x&password=y")
		if code != 200 || !strings.Contains(body, tc.want) {
			t.Errorf("%s %s: %d, want %q in %s", tc.method, tc.path, code, tc.want, body)
		}
	}
	if code, _ := rg.do(t, "GET", "/.git/objects/ab/cdef", "192.0.2.200", nil, ""); code != 404 {
		t.Errorf("unknown git object: %d", code)
	}
}

func TestBypassHeader(t *testing.T) {
	rg := newRig(t, true)
	h := bypass.Sign([]byte(testEnv["TRAPDOOR_BYPASS_SECRET"]), "app.example.com", time.Now())
	rg.do(t, "GET", "/.env", "203.0.113.50", map[string]string{bypass.Header: h}, "")
	if st := state(t, rg.s, "203.0.113.50/32"); st != "" {
		t.Errorf("bypassed scanner got state %q", st)
	}
	stale := bypass.Sign([]byte(testEnv["TRAPDOOR_BYPASS_SECRET"]), "app.example.com", time.Now().Add(-10*time.Minute))
	rg.do(t, "GET", "/.env", "203.0.113.51", map[string]string{bypass.Header: stale}, "")
	if st := state(t, rg.s, "203.0.113.51/32"); st != store.StateTarpit {
		t.Errorf("expired bypass header honoured: %q", st)
	}
	evs, _ := rg.s.Events(t.Context(), 0, 10)
	if len(evs) != 2 || !evs[0].Bypass || evs[1].Bypass {
		t.Errorf("events %+v", evs)
	}
}

func TestUntrustedRejected(t *testing.T) {
	rg := newRig(t, true)
	req, _ := http.NewRequest("GET", rg.srv.URL+"/.env", nil)
	req.Header.Set(clientip.HeaderClientIP, "203.0.113.7") // no edge secret: trying to frame someone
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Errorf("status %d", res.StatusCode)
	}
	if st := state(t, rg.s, "203.0.113.7/32"); st != "" {
		t.Errorf("framed IP got state %q", st)
	}
}

func TestObserveModeStillDetects(t *testing.T) {
	rg := newRig(t, false)
	_, env := rg.do(t, "GET", "/.env", "203.0.113.7", nil, "")
	rg.do(t, "GET", "/x", "198.51.100.9", map[string]string{"X-Api-Key": tokRe.FindString(env)}, "")
	if st := state(t, rg.s, "198.51.100.9/32"); st != "" {
		t.Errorf("observe mode persisted state %q", st)
	}
	evs, _ := rg.s.Events(t.Context(), 0, 10)
	if len(evs) != 2 || evs[0].Action != "would_tarpit" || evs[1].Action != "would_ban" {
		t.Errorf("events %+v", evs)
	}
}

// A third-party page can make a visitor's browser request any URL (images,
// links, form posts). None of that may get the visitor tarpitted or banned.
func TestThirdPartyPagesCannotFrameVisitors(t *testing.T) {
	rg := newRig(t, true)
	_, env := rg.do(t, "GET", "/.env", "198.51.100.66", nil, "")
	tok := tokRe.FindString(env)
	crossSite := map[string]string{"Sec-Fetch-Site": "cross-site"}
	cases := []struct {
		name, method, path string
		hdr                map[string]string
		body               string
	}{
		{"image pointing at a decoy", "GET", "/.env", crossSite, ""},
		{"sibling subdomain", "GET", "/.env", map[string]string{"Sec-Fetch-Site": "same-site"}, ""},
		{"image with a canary in the URL", "GET", "/.env?k=" + tok, crossSite, ""},
		{"form post with a canary", "POST", "/admin/login", crossSite, "password=" + tok},
		{"form post, browser without fetch metadata", "POST", "/admin/login", map[string]string{"Origin": "https://evil.example"}, "password=" + tok},
	}
	for i, tc := range cases {
		ip := "192.0.2." + strconv.Itoa(i+1)
		rg.do(t, tc.method, tc.path, ip, tc.hdr, tc.body)
		if st := state(t, rg.s, ip+"/32"); st != "" {
			t.Errorf("%s: visitor ended up %q", tc.name, st)
		}
	}
}

func TestCanaryInURLTarpitsButNeverBans(t *testing.T) {
	rg := newRig(t, true)
	_, env := rg.do(t, "GET", "/.env", "198.51.100.66", nil, "")
	rg.do(t, "GET", "/books?k="+tokRe.FindString(env), "192.0.2.1", nil, "")
	if st := state(t, rg.s, "192.0.2.1/32"); st != store.StateTarpit {
		t.Errorf("presenter state %q, want tarpit", st)
	}
	if st := state(t, rg.s, "198.51.100.66/32"); st != store.StateTarpit {
		t.Errorf("issuee state %q, want it left at tarpit", st)
	}
}

// Claiming to be cross-site must not shield a client that sends a planted
// credential in an auth header: another site can't make a browser do that.
func TestCrossSiteClaimDoesNotExcuseAuthHeader(t *testing.T) {
	rg := newRig(t, true)
	_, env := rg.do(t, "GET", "/.env", "198.51.100.66", nil, "")
	rg.do(t, "GET", "/books", "192.0.2.1", map[string]string{
		"Sec-Fetch-Site": "cross-site", "Authorization": "Bearer " + tokRe.FindString(env)}, "")
	if st := state(t, rg.s, "192.0.2.1/32"); st != store.StateBan {
		t.Errorf("state %q, want ban", st)
	}
}

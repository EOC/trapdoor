package policy

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/trapdoor/internal/store"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func setup(t *testing.T, enforce bool) (*Policy, *store.Store, *clock, *int) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	nudges := 0
	p := New(s, Config{Enforce: enforce, TarpitTTL: 24 * time.Hour, BanBase: 24 * time.Hour, BanMax: 30 * 24 * time.Hour},
		c.now, func() { nudges++ })
	return p, s, c, &nudges
}

var (
	ctx = context.Background()
	a   = netip.MustParsePrefix("203.0.113.7/32")
	b   = netip.MustParsePrefix("198.51.100.9/32")
)

func eval(t *testing.T, p *Policy, in Input) Decision {
	t.Helper()
	d, err := p.Evaluate(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func offender(t *testing.T, s *store.Store, k netip.Prefix) store.Offender {
	t.Helper()
	o, err := s.GetOffender(ctx, k.String())
	if err != nil {
		t.Fatalf("offender %s: %v", k, err)
	}
	return o
}

func TestTierOneTarpitsThenRealRoutesStayTarpitted(t *testing.T) {
	p, s, c, nudges := setup(t, true)
	if d := eval(t, p, Input{Key: a, Path: "/.env", Tier: 1}); d.Action != Tarpit || !d.Slow() {
		t.Fatalf("decoy hit: %+v", d)
	}
	if *nudges != 1 {
		t.Errorf("nudges = %d", *nudges)
	}
	c.advance(time.Minute)
	if d := eval(t, p, Input{Key: a, Path: "/api/orders", Tier: 0}); d.Action != Tarpit {
		t.Fatalf("follow-up on real route: %+v", d)
	}
	if *nudges != 1 {
		t.Errorf("follow-up should not rewrite edge state, nudges = %d", *nudges)
	}
	if o := offender(t, s, a); o.State != store.StateTarpit || o.Bans != 0 {
		t.Errorf("offender %+v", o)
	}
	// Unknown IP on a real route is just observed.
	if d := eval(t, p, Input{Key: b, Path: "/api/orders"}); d.Action != Observe {
		t.Errorf("clean IP: %+v", d)
	}
}

func TestTarpitExpiryRefreshedOnlyAfterHalfTTL(t *testing.T) {
	p, s, c, _ := setup(t, true)
	eval(t, p, Input{Key: a, Path: "/.env", Tier: 1})
	first := offender(t, s, a).ExpiresAt
	c.advance(6 * time.Hour)
	eval(t, p, Input{Key: a, Path: "/.env", Tier: 1})
	if got := offender(t, s, a).ExpiresAt; !got.Equal(first) {
		t.Errorf("refreshed too early: %v -> %v", first, got)
	}
	c.advance(7 * time.Hour)
	eval(t, p, Input{Key: a, Path: "/.env", Tier: 1})
	if got := offender(t, s, a).ExpiresAt; !got.Equal(c.t.Add(24 * time.Hour)) {
		t.Errorf("not refreshed after half TTL: %v", got)
	}
}

func TestCanaryReuseBansPresenterAndOwnerAsPool(t *testing.T) {
	p, s, c, _ := setup(t, true)
	eval(t, p, Input{Key: a, Path: "/.env", Tier: 1}) // a got the canary
	c.advance(time.Hour)

	d := eval(t, p, Input{Key: b, Path: "/api/internal/admin/login", Tier: 2, CanaryOwners: []netip.Prefix{a}})
	if d.Action != Ban || d.Tier != 3 || len(d.Changed) != 2 {
		t.Fatalf("decision %+v", d)
	}
	oa, ob := offender(t, s, a), offender(t, s, b)
	for _, o := range []store.Offender{oa, ob} {
		if o.State != store.StateBan || o.Bans != 1 || !o.ExpiresAt.Equal(c.t.Add(24*time.Hour)) {
			t.Errorf("offender %+v", o)
		}
	}
	if oa.PoolID == "" || oa.PoolID != ob.PoolID {
		t.Errorf("pool ids %q %q", oa.PoolID, ob.PoolID)
	}

	// Requests slipping through during propagation don't re-escalate.
	d = eval(t, p, Input{Key: b, Path: "/x", CanaryOwners: []netip.Prefix{a}})
	if d.Action != Ban || len(d.Changed) != 0 || offender(t, s, b).Bans != 1 {
		t.Errorf("re-escalated during active ban: %+v", d)
	}
}

func TestBanEscalatesAndCaps(t *testing.T) {
	p, s, c, _ := setup(t, true)
	want := []time.Duration{24 * time.Hour, 48 * time.Hour, 96 * time.Hour, 192 * time.Hour, 384 * time.Hour, 720 * time.Hour, 720 * time.Hour}
	for i, w := range want {
		eval(t, p, Input{Key: a, Path: "/x", CanaryOwners: []netip.Prefix{a}})
		o := offender(t, s, a)
		if got := o.ExpiresAt.Sub(c.t); got != w || o.Bans != i+1 {
			t.Fatalf("ban %d: ttl %v bans %d, want %v", i+1, got, o.Bans, w)
		}
		c.advance(w + time.Second) // let it lapse before the next offence
	}
}

func TestObserveModeChangesNothing(t *testing.T) {
	p, s, _, nudges := setup(t, false)
	d := eval(t, p, Input{Key: b, Path: "/x", CanaryOwners: []netip.Prefix{a}})
	if d.Action != Ban || d.Enforced || d.Slow() {
		t.Fatalf("decision %+v", d)
	}
	if _, err := s.GetOffender(ctx, b.String()); err != store.ErrNotFound {
		t.Errorf("observe mode persisted offender: %v", err)
	}
	evs, _ := s.Events(ctx, 0, 10)
	if len(evs) != 1 || evs[0].Action != "would_ban" || *nudges != 0 {
		t.Errorf("events %+v nudges %d", evs, *nudges)
	}
}

func TestBypassIsLoggedNeverPunished(t *testing.T) {
	p, s, _, _ := setup(t, true)
	d := eval(t, p, Input{Key: a, Path: "/.env", Tier: 1, Bypass: true, CanaryOwners: []netip.Prefix{b}})
	if d.Action != Bypass || d.Slow() {
		t.Fatalf("decision %+v", d)
	}
	if _, err := s.GetOffender(ctx, a.String()); err != store.ErrNotFound {
		t.Error("bypassed request created offender")
	}
	evs, _ := s.Events(ctx, 0, 10)
	if len(evs) != 1 || !evs[0].Bypass || evs[0].Tier != 3 {
		t.Errorf("events %+v", evs)
	}
}

func TestBanTTL(t *testing.T) {
	if got := BanTTL(100, time.Hour, 48*time.Hour); got != 48*time.Hour {
		t.Errorf("overflow guard: %v", got)
	}
}

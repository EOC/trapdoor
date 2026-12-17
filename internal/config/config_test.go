package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

var goodEnv = map[string]string{
	"TRAPDOOR_CANARY_SECRET": strings.Repeat("c", 32),
	"TRAPDOOR_BYPASS_SECRET": strings.Repeat("b", 32),
	"TRAPDOOR_EDGE_SECRET":   strings.Repeat("e", 32),
}

func TestParseExample(t *testing.T) {
	raw, err := os.ReadFile("../../trapdoor.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw, env(goodEnv))
	if err != nil {
		t.Fatalf("example config should parse: %v", err)
	}
	if c.Tarpit.MaxDelay != 30*time.Second || c.Ban.MaxTTL != 720*time.Hour {
		t.Errorf("durations not parsed: %+v %+v", c.Tarpit, c.Ban)
	}
	if len(c.TrustedPrefixes) != 2 {
		t.Errorf("trusted prefixes = %v", c.TrustedPrefixes)
	}
}

func TestParseRejects(t *testing.T) {
	base := "decoys: [{path: /.env, tier: 1, kind: env}]\n"
	cases := map[string]struct {
		yaml string
		env  map[string]string
		want string
	}{
		"short secret":   {base, map[string]string{}, "TRAPDOOR_CANARY_SECRET"},
		"unknown field":  {base + "bogus: 1\n", goodEnv, "bogus"},
		"tier 3 decoy":   {"decoys: [{path: /x, tier: 3, kind: env}]\n", goodEnv, "tier must be 1 or 2"},
		"bad kind":       {"decoys: [{path: /x, tier: 1, kind: nope}]\n", goodEnv, "unknown kind"},
		"no decoys":      {"enforce: true\n", goodEnv, "at least one decoy"},
		"delay too long": {base + "tarpit: {max_delay: 2m}\n", goodEnv, "max_delay must be <= 90s"},
		"cf no token":    {base + "cloudflare: {enabled: true, account_id: a, list_id: l, kv_namespace_id: k}\n", goodEnv, "CLOUDFLARE_API_TOKEN"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(tc.yaml), env(tc.env))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want containing %q", err, tc.want)
			}
		})
	}
}

func TestMatchDecoy(t *testing.T) {
	c := &Config{Decoys: []Decoy{
		{Path: "/api/admin/", Prefix: true, Tier: 1},
		{Path: "/api/admin/users", Prefix: true, Tier: 2},
		{Path: "/api/admin/users/me", Tier: 1, Kind: KindLogin},
	}}
	cases := map[string]struct {
		tier int
		ok   bool
	}{
		"/api/admin/users/me": {1, true}, // exact wins
		"/api/admin/users/42": {2, true}, // longest prefix
		"/api/admin/roles":    {1, true},
		"/api/public":         {0, false},
	}
	for path, want := range cases {
		d, ok := c.MatchDecoy(path)
		if ok != want.ok || d.Tier != want.tier {
			t.Errorf("%s: got (%v,%v), want (%v,%v)", path, d.Tier, ok, want.tier, want.ok)
		}
	}
}

func TestNarwhalConfigAvoidsAinsemFindings(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/narwhal/trapdoor.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(raw, env(goodEnv))
	if err != nil {
		t.Fatalf("narwhal config should parse: %v", err)
	}
	// ainsem's planted findings must reach the app, never a decoy.
	for _, p := range []string{"/.env", "/.env.old", "/.pgpass", "/.backup", "/debug", "/robots.txt",
		"/backup.zip", "/chapterone.sql", "/db_backup/", "/admin", "/admin/impersonate", "/api/books", "/internal/metrics"} {
		if d, ok := c.MatchDecoy(p); ok {
			t.Errorf("%s is shadowed by decoy %s", p, d.Path)
		}
	}
}

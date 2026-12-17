// Package config loads and validates trapdoor.yaml. Secrets come only from
// the environment so the YAML can be committed.
package config

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type DecoyKind string

const (
	KindEnv   DecoyKind = "env"   // fake dotenv file carrying canary creds
	KindGit   DecoyKind = "git"   // fake .git/HEAD and friends
	KindJSON  DecoyKind = "json"  // fake API returning procedural data
	KindLogin DecoyKind = "login" // fake auth endpoint that hands out a canary token
)

type Decoy struct {
	Path   string    `yaml:"path"`
	Prefix bool      `yaml:"prefix"`
	Tier   int       `yaml:"tier"`
	Kind   DecoyKind `yaml:"kind"`
}

type Config struct {
	Listen        string        `yaml:"listen"`
	MetricsListen string        `yaml:"metrics_listen"`
	DBPath        string        `yaml:"db_path"`
	Enforce       bool          `yaml:"enforce"`
	TrustedPeers  []string      `yaml:"trusted_peers"`
	SyncInterval  time.Duration `yaml:"sync_interval"`

	Tarpit struct {
		MinDelay      time.Duration `yaml:"min_delay"`
		MaxDelay      time.Duration `yaml:"max_delay"`
		MaxConcurrent int           `yaml:"max_concurrent"`
		TTL           time.Duration `yaml:"ttl"`
	} `yaml:"tarpit"`

	Ban struct {
		BaseTTL time.Duration `yaml:"base_ttl"`
		MaxTTL  time.Duration `yaml:"max_ttl"`
	} `yaml:"ban"`

	Bypass struct {
		MaxAge time.Duration `yaml:"max_age"`
	} `yaml:"bypass"`

	Cloudflare struct {
		Enabled       bool   `yaml:"enabled"`
		AccountID     string `yaml:"account_id"`
		ListID        string `yaml:"list_id"`
		KVNamespaceID string `yaml:"kv_namespace_id"`
	} `yaml:"cloudflare"`

	// Edge, when Upstream is set, makes the sidecar the front door itself
	// (doing the Worker's routing in-process and proxying clean traffic to
	// Upstream). For environments with no Cloudflare, such as local Narwhal.
	Edge struct {
		Upstream string `yaml:"upstream"`
		// Peers allowed to supply the client IP via X-Forwarded-For / X-Real-IP
		// (e.g. a local nginx-proxy). CIDRs or hostnames, re-resolved periodically.
		TrustedProxies []string `yaml:"trusted_proxies"`
		// If set, served as the decoy JS module and a <script> tag for it is
		// injected into upstream HTML, so tier-2 routes are discoverable without
		// touching the app's own bundle.
		InjectScript string `yaml:"inject_script"`
	} `yaml:"edge"`

	Decoys []Decoy `yaml:"decoys"`

	// From environment, never YAML.
	CanarySecret []byte `yaml:"-"`
	BypassSecret []byte `yaml:"-"`
	EdgeSecret   []byte `yaml:"-"`
	CFAPIToken   string `yaml:"-"`

	TrustedPrefixes []netip.Prefix `yaml:"-"`
}

const minSecretLen = 32

func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(raw, os.Getenv)
}

func Parse(raw []byte, getenv func(string) string) (*Config, error) {
	c := defaults()
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.CanarySecret = []byte(getenv("TRAPDOOR_CANARY_SECRET"))
	c.BypassSecret = []byte(getenv("TRAPDOOR_BYPASS_SECRET"))
	c.EdgeSecret = []byte(getenv("TRAPDOOR_EDGE_SECRET"))
	c.CFAPIToken = getenv("CLOUDFLARE_API_TOKEN")
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func defaults() *Config {
	c := &Config{
		Listen:        "127.0.0.1:8787",
		MetricsListen: "127.0.0.1:9787",
		DBPath:        "trapdoor.db",
		TrustedPeers:  []string{"127.0.0.1/32", "::1/128"},
		SyncInterval:  30 * time.Second,
	}
	c.Tarpit.MinDelay = 2 * time.Second
	c.Tarpit.MaxDelay = 30 * time.Second
	c.Tarpit.MaxConcurrent = 2000
	c.Tarpit.TTL = 24 * time.Hour
	c.Ban.BaseTTL = 24 * time.Hour
	c.Ban.MaxTTL = 30 * 24 * time.Hour
	c.Bypass.MaxAge = 5 * time.Minute
	return c
}

func (c *Config) validate() error {
	var errs []error
	for name, s := range map[string][]byte{
		"TRAPDOOR_CANARY_SECRET": c.CanarySecret,
		"TRAPDOOR_BYPASS_SECRET": c.BypassSecret,
		"TRAPDOOR_EDGE_SECRET":   c.EdgeSecret,
	} {
		if len(s) < minSecretLen {
			errs = append(errs, fmt.Errorf("%s must be at least %d bytes", name, minSecretLen))
		}
	}
	for _, p := range c.TrustedPeers {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("trusted_peers: %w", err))
			continue
		}
		c.TrustedPrefixes = append(c.TrustedPrefixes, pfx.Masked())
	}
	if c.Tarpit.MinDelay < 0 || c.Tarpit.MaxDelay < c.Tarpit.MinDelay {
		errs = append(errs, errors.New("tarpit: need 0 <= min_delay <= max_delay"))
	}
	// Cloudflare cuts origin requests at 100s; leave headroom for the Worker hop.
	if c.Tarpit.MaxDelay > 90*time.Second {
		errs = append(errs, errors.New("tarpit.max_delay must be <= 90s (Cloudflare origin timeout is 100s)"))
	}
	if c.Tarpit.MaxConcurrent < 1 {
		errs = append(errs, errors.New("tarpit.max_concurrent must be >= 1"))
	}
	// Workers KV rejects expiration_ttl below 60s.
	if c.Tarpit.TTL < time.Minute {
		errs = append(errs, errors.New("tarpit.ttl must be >= 1m"))
	}
	if c.Ban.BaseTTL <= 0 || c.Ban.MaxTTL < c.Ban.BaseTTL {
		errs = append(errs, errors.New("ban: need 0 < base_ttl <= max_ttl"))
	}
	if c.Cloudflare.Enabled {
		if c.Cloudflare.AccountID == "" || c.Cloudflare.ListID == "" || c.Cloudflare.KVNamespaceID == "" {
			errs = append(errs, errors.New("cloudflare: account_id, list_id and kv_namespace_id are required when enabled"))
		}
		if c.CFAPIToken == "" {
			errs = append(errs, errors.New("CLOUDFLARE_API_TOKEN is required when cloudflare.enabled"))
		}
	}
	if c.Edge.Upstream != "" {
		if c.Cloudflare.Enabled {
			errs = append(errs, errors.New("edge.upstream and cloudflare.enabled are mutually exclusive: pick local edge mode or the Worker"))
		}
		if !strings.HasPrefix(c.Edge.Upstream, "http://") && !strings.HasPrefix(c.Edge.Upstream, "https://") {
			errs = append(errs, errors.New("edge.upstream must be an http(s) URL"))
		}
		if c.Edge.InjectScript != "" && !strings.HasPrefix(c.Edge.InjectScript, "/") {
			errs = append(errs, errors.New("edge.inject_script must be a path starting with /"))
		}
	}
	if len(c.Decoys) == 0 {
		errs = append(errs, errors.New("at least one decoy is required"))
	}
	for i, d := range c.Decoys {
		if !strings.HasPrefix(d.Path, "/") {
			errs = append(errs, fmt.Errorf("decoys[%d]: path must start with /", i))
		}
		if d.Tier != 1 && d.Tier != 2 {
			errs = append(errs, fmt.Errorf("decoys[%d]: tier must be 1 or 2 (tier 3 is canary reuse)", i))
		}
		switch d.Kind {
		case KindEnv, KindGit, KindJSON, KindLogin:
		default:
			errs = append(errs, fmt.Errorf("decoys[%d]: unknown kind %q", i, d.Kind))
		}
	}
	return errors.Join(errs...)
}

// MatchDecoy returns the most specific decoy for path. Exact matches win over
// prefixes; among prefixes the longest wins.
func (c *Config) MatchDecoy(path string) (Decoy, bool) {
	var best Decoy
	found := false
	for _, d := range c.Decoys {
		if !d.Prefix && d.Path == path {
			return d, true
		}
		if d.Prefix && strings.HasPrefix(path, d.Path) && len(d.Path) > len(best.Path) {
			best, found = d, true
		}
	}
	return best, found
}

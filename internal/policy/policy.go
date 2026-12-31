// Package policy turns a classified request into an action and persists the
// resulting offender state.
//
//	tier 0  not a decoy (routed here because the IP is already tarpitted)
//	tier 1  noisy decoy path            -> tarpit
//	tier 2  JS-bundle-only decoy route  -> tarpit
//	tier 3  planted canary came back    -> ban presenter + every IP it was issued to
//
// A canary that may have come from a link counts as tier 2. Tiers 1 and 2 are
// logged but not acted on when another site's page caused the request.
package policy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/example/trapdoor/internal/store"
)

type Action string

const (
	Observe Action = "observe"
	Tarpit  Action = "tarpit"
	Ban     Action = "ban"
	Bypass  Action = "bypass"
)

type Input struct {
	Key          netip.Prefix
	Host, Path   string
	Tier         int
	Bypass       bool
	CanaryOwners []netip.Prefix // who each valid presented canary was issued to
	WeakCanary   bool           // a canary was present, but only where a link could put it
	ThirdParty   bool           // a browser says another site caused this request
	Detail       map[string]any
}

type Decision struct {
	Action   Action
	Tier     int
	Enforced bool     // false in observe mode or for bypassed requests
	Changed  []string // offenders whose desired edge state changed
}

// Slow reports whether the response should be tarpitted.
func (d Decision) Slow() bool { return d.Enforced && (d.Action == Tarpit || d.Action == Ban) }

type Config struct {
	Enforce   bool
	TarpitTTL time.Duration
	BanBase   time.Duration
	BanMax    time.Duration
}

type Policy struct {
	store  *store.Store
	cfg    Config
	now    func() time.Time
	notify func() // nudges the edge syncer after a state change
}

func New(s *store.Store, cfg Config, now func() time.Time, notify func()) *Policy {
	if now == nil {
		now = time.Now
	}
	if notify == nil {
		notify = func() {}
	}
	return &Policy{store: s, cfg: cfg, now: now, notify: notify}
}

func (p *Policy) Evaluate(ctx context.Context, in Input) (Decision, error) {
	now := p.now()
	tier := in.Tier
	switch {
	case len(in.CanaryOwners) > 0:
		tier = 3
	case in.WeakCanary:
		tier = max(tier, 2)
	}
	actOn := tier
	if in.ThirdParty && tier < 3 {
		actOn = 0
	}
	ev := store.Event{TS: now, CIDR: in.Key.String(), Host: in.Host, Path: in.Path, Tier: tier, Detail: detailJSON(in)}

	if in.Bypass {
		ev.Action, ev.Bypass = string(Bypass), true
		return Decision{Action: Bypass, Tier: tier}, p.store.AddEvent(ctx, ev)
	}

	var d Decision
	err := p.store.Tx(ctx, func(tx *store.Tx) error {
		off, err := tx.GetOffender(ctx, in.Key.String())
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		d = Decision{Action: p.decide(actOn, off, now), Tier: tier, Enforced: p.cfg.Enforce}
		ev.Action = string(d.Action)
		if !p.cfg.Enforce {
			if d.Action != Observe {
				ev.Action = "would_" + ev.Action
			}
			return tx.AddEvent(ctx, ev)
		}
		switch d.Action {
		case Tarpit:
			if changed, err := p.tarpit(ctx, tx, in.Key, actOn, off, now); err != nil {
				return err
			} else if changed {
				d.Changed = append(d.Changed, in.Key.String())
			}
		case Ban:
			targets := uniq(append([]netip.Prefix{in.Key}, in.CanaryOwners...))
			changed, err := p.ban(ctx, tx, targets, now)
			if err != nil {
				return err
			}
			d.Changed = changed
		}
		return tx.AddEvent(ctx, ev)
	})
	if err != nil {
		return Decision{}, err
	}
	if len(d.Changed) > 0 {
		p.notify()
	}
	return d, nil
}

func (p *Policy) decide(tier int, off store.Offender, now time.Time) Action {
	switch {
	case tier >= 3:
		return Ban
	case isActive(off, now) && off.State == store.StateBan:
		return Ban
	case tier >= 1:
		return Tarpit
	case isActive(off, now):
		return Tarpit
	default:
		return Observe
	}
}

func (p *Policy) tarpit(ctx context.Context, tx *store.Tx, key netip.Prefix, tier int, off store.Offender, now time.Time) (bool, error) {
	fresh := !isActive(off, now)
	// Only extend once half the TTL has elapsed: every extension is a KV write,
	// and an agent can make hundreds of requests a minute.
	if !fresh && off.ExpiresAt.Sub(now) > p.cfg.TarpitTTL/2 && tier <= off.TierMax {
		return false, nil
	}
	off.CIDR = key.String()
	off.State = store.StateTarpit
	off.TierMax = max(off.TierMax, tier)
	off.ExpiresAt = now.Add(p.cfg.TarpitTTL)
	off.UpdatedAt = now
	return true, tx.PutOffender(ctx, off)
}

func (p *Policy) ban(ctx context.Context, tx *store.Tx, targets []netip.Prefix, now time.Time) ([]string, error) {
	offs := make([]store.Offender, 0, len(targets))
	pool := ""
	for _, t := range targets {
		o, err := tx.GetOffender(ctx, t.String())
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		o.CIDR = t.String()
		if pool == "" {
			pool = o.PoolID
		}
		offs = append(offs, o)
	}
	if pool == "" {
		pool = newPoolID()
	}
	var changed []string
	for _, o := range offs {
		poolChanged := o.PoolID != pool
		o.PoolID = pool
		// Already serving a ban: don't escalate again on every request that
		// slips through while the Cloudflare list propagates.
		if isActive(o, now) && o.State == store.StateBan {
			if poolChanged {
				o.UpdatedAt = now
				if err := tx.PutOffender(ctx, o); err != nil {
					return nil, err
				}
			}
			continue
		}
		o.Bans++
		o.State = store.StateBan
		o.TierMax = 3
		o.ExpiresAt = now.Add(BanTTL(o.Bans, p.cfg.BanBase, p.cfg.BanMax))
		o.UpdatedAt = now
		if err := tx.PutOffender(ctx, o); err != nil {
			return nil, err
		}
		changed = append(changed, o.CIDR)
	}
	return changed, nil
}

// BanTTL is base * 2^(n-1), capped at max.
func BanTTL(n int, base, maxTTL time.Duration) time.Duration {
	ttl := base
	for i := 1; i < n; i++ {
		ttl *= 2
		if ttl >= maxTTL || ttl <= 0 {
			return maxTTL
		}
	}
	return min(ttl, maxTTL)
}

func isActive(o store.Offender, now time.Time) bool {
	return o.State.Active() && o.ExpiresAt.After(now)
}

func uniq(ps []netip.Prefix) []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	out := ps[:0]
	for _, p := range ps {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func newPoolID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func detailJSON(in Input) string {
	d := map[string]any{}
	for k, v := range in.Detail {
		d[k] = v
	}
	if len(in.CanaryOwners) > 0 {
		owners := make([]string, len(in.CanaryOwners))
		for i, o := range in.CanaryOwners {
			owners[i] = o.String()
		}
		d["canary_owners"] = owners
	}
	if in.WeakCanary {
		d["weak_canary"] = true
	}
	if in.ThirdParty {
		d["third_party"] = true
	}
	b, _ := json.Marshal(d)
	return string(b)
}

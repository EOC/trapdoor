// Package reaper expires lapsed offenders and reconciles the edge with the
// store. The store is the source of truth; Cloudflare writes are retried on
// every pass until they succeed, so a Cloudflare outage never blocks requests
// and never loses a ban.
package reaper

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/example/trapdoor/internal/cloudflare"
	"github.com/example/trapdoor/internal/metrics"
	"github.com/example/trapdoor/internal/store"
)

type Reaper struct {
	Store    *store.Store
	Edge     cloudflare.Edge
	M        *metrics.Metrics
	Log      *slog.Logger
	Interval time.Duration
	Now      func() time.Time
	nudge    chan struct{}
}

func (r *Reaper) init() {
	if r.nudge == nil {
		r.nudge = make(chan struct{}, 1)
	}
}

// Nudge asks for a sync pass soon. Safe to call from request handlers.
func (r *Reaper) Nudge() {
	r.init()
	select {
	case r.nudge <- struct{}{}:
	default:
	}
}

func (r *Reaper) Run(ctx context.Context) {
	r.init()
	t := time.NewTicker(r.Interval)
	defer t.Stop()
	for {
		r.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-r.nudge:
		}
	}
}

// Pass runs one expire + reconcile cycle.
func (r *Reaper) Pass(ctx context.Context) {
	now := r.Now()
	if n, err := r.Store.ExpireDue(ctx, now); err != nil {
		r.Log.Error("expire", "err", err)
	} else if n > 0 {
		r.Log.Info("expired offenders", "count", n)
	}
	pending, err := r.Store.Unsynced(ctx)
	if err != nil {
		r.Log.Error("list unsynced", "err", err)
		return
	}
	for _, o := range pending {
		if err := r.apply(ctx, o, now); err != nil {
			r.Log.Warn("edge sync failed, will retry", "cidr", o.CIDR, "state", o.State, "err", err)
			continue
		}
		if err := r.Store.MarkSynced(ctx, o); err != nil {
			r.Log.Error("mark synced", "cidr", o.CIDR, "err", err)
		}
	}
	r.gauges(ctx)
}

func (r *Reaper) apply(ctx context.Context, o store.Offender, now time.Time) error {
	p, err := netip.ParsePrefix(o.CIDR)
	if err != nil {
		return err
	}
	remaining := o.ExpiresAt.Sub(now)
	switch o.State {
	case store.StateTarpit:
		return r.op("put_tarpit", func() error { return r.Edge.PutTarpit(ctx, p, remaining) })
	case store.StateBan:
		if err := r.op("add_ban", func() error {
			return r.Edge.AddBan(ctx, p, "trapdoor pool="+o.PoolID+" until="+o.ExpiresAt.UTC().Format(time.RFC3339))
		}); err != nil {
			return err
		}
		// Keep the KV entry too: if a request beats the list propagation it
		// still goes to the tarpit rather than the app.
		return r.op("put_tarpit", func() error { return r.Edge.PutTarpit(ctx, p, remaining) })
	default: // expired, cleared
		if o.SyncedState == store.StateBan {
			if err := r.op("remove_ban", func() error { return r.Edge.RemoveBan(ctx, p) }); err != nil {
				return err
			}
		}
		return r.op("delete_tarpit", func() error { return r.Edge.DeleteTarpit(ctx, p) })
	}
}

func (r *Reaper) op(name string, fn func() error) error {
	if err := fn(); err != nil {
		r.M.EdgeSyncErrors.WithLabelValues(name).Inc()
		return err
	}
	r.M.EdgeSync.WithLabelValues(name).Inc()
	return nil
}

func (r *Reaper) gauges(ctx context.Context) {
	bans, err1 := r.Store.ListOffenders(ctx, store.StateBan)
	tarpits, err2 := r.Store.ListOffenders(ctx, store.StateTarpit)
	if err1 == nil && err2 == nil {
		r.M.ActiveBans.Set(float64(len(bans)))
		r.M.ActiveTarpits.Set(float64(len(tarpits)))
	}
}

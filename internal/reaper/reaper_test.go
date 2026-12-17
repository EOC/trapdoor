package reaper

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/example/trapdoor/internal/cloudflare"
	"github.com/example/trapdoor/internal/metrics"
	"github.com/example/trapdoor/internal/store"
)

func TestReconcileLifecycle(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Unix(1_800_000_000, 0)
	edge := cloudflare.NewFake()
	r := &Reaper{Store: s, Edge: edge, M: metrics.New(), Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Interval: time.Minute, Now: func() time.Time { return now }}

	put := func(o store.Offender) {
		if err := s.Tx(ctx, func(tx *store.Tx) error { return tx.PutOffender(ctx, o) }); err != nil {
			t.Fatal(err)
		}
	}
	const cidr = "203.0.113.7/32"

	put(store.Offender{CIDR: cidr, TierMax: 1, State: store.StateTarpit, ExpiresAt: now.Add(24 * time.Hour), UpdatedAt: now})
	r.Pass(ctx)
	if edge.Tarpits[cidr] != 24*time.Hour || len(edge.Bans) != 0 {
		t.Fatalf("after tarpit: %+v", edge)
	}

	// Escalate to ban while Cloudflare's list API is down: must retry next pass.
	put(store.Offender{CIDR: cidr, TierMax: 3, Bans: 1, State: store.StateBan, ExpiresAt: now.Add(24 * time.Hour), PoolID: "p", UpdatedAt: now})
	edge.FailOps["add_ban"] = errors.New("503")
	r.Pass(ctx)
	if len(edge.Bans) != 0 {
		t.Fatal("ban recorded despite failure")
	}
	if u, _ := s.Unsynced(ctx); len(u) != 1 {
		t.Fatalf("failed sync was marked done: %v", u)
	}
	delete(edge.FailOps, "add_ban")
	r.Pass(ctx)
	if _, ok := edge.Bans[cidr]; !ok {
		t.Fatalf("ban not retried: %+v", edge)
	}

	// Expiry lifts both the ban and the KV entry.
	now = now.Add(25 * time.Hour)
	r.Pass(ctx)
	if len(edge.Bans) != 0 || len(edge.Tarpits) != 0 {
		t.Fatalf("after expiry: %+v", edge)
	}
	if u, _ := s.Unsynced(ctx); len(u) != 0 {
		t.Fatalf("unsynced after expiry: %v", u)
	}
}

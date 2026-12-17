package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestSyncCompareAndSet(t *testing.T) {
	s, ctx := open(t), context.Background()
	now := time.Unix(1_800_000_000, 0)
	o := Offender{CIDR: "203.0.113.7/32", TierMax: 1, State: StateTarpit, ExpiresAt: now.Add(time.Hour), UpdatedAt: now}
	put := func(o Offender) {
		if err := s.Tx(ctx, func(tx *Tx) error { return tx.PutOffender(ctx, o) }); err != nil {
			t.Fatal(err)
		}
	}
	put(o)
	if u, _ := s.Unsynced(ctx); len(u) != 1 {
		t.Fatalf("unsynced = %v", u)
	}
	// Escalated to ban after the syncer read the tarpit row: stale MarkSynced must not stick.
	stale := o
	o.State, o.ExpiresAt = StateBan, now.Add(24*time.Hour)
	put(o)
	if err := s.MarkSynced(ctx, stale); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Unsynced(ctx); len(u) != 1 || u[0].State != StateBan {
		t.Fatalf("stale MarkSynced hid escalation: %v", u)
	}
	if err := s.MarkSynced(ctx, o); err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Unsynced(ctx); len(u) != 0 {
		t.Fatalf("still unsynced: %v", u)
	}

	if n, _ := s.ExpireDue(ctx, now.Add(25*time.Hour)); n != 1 {
		t.Fatalf("expired %d", n)
	}
	got, _ := s.GetOffender(ctx, o.CIDR)
	if got.State != StateExpired || !got.NeedsSync() {
		t.Errorf("after expiry %+v", got)
	}
}

func TestEventsAppendOnly(t *testing.T) {
	s, ctx := open(t), context.Background()
	if err := s.AddEvent(ctx, Event{TS: time.Now(), CIDR: "x", Action: "tarpit"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DELETE FROM events`); err == nil {
		t.Error("delete on events should fail")
	}
	if _, err := s.db.Exec(`UPDATE events SET action = 'x'`); err == nil {
		t.Error("update on events should fail")
	}
}

func TestClearKeepsBanCount(t *testing.T) {
	s, ctx := open(t), context.Background()
	now := time.Now()
	s.Tx(ctx, func(tx *Tx) error {
		return tx.PutOffender(ctx, Offender{CIDR: "c", Bans: 2, State: StateBan, ExpiresAt: now.Add(time.Hour), UpdatedAt: now})
	})
	if err := s.Clear(ctx, "c", now); err != nil {
		t.Fatal(err)
	}
	o, _ := s.GetOffender(ctx, "c")
	if o.State != StateCleared || o.Bans != 2 {
		t.Errorf("%+v", o)
	}
	if err := s.Clear(ctx, "missing", now); err != ErrNotFound {
		t.Errorf("err = %v", err)
	}
}

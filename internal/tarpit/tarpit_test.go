package tarpit

import (
	"context"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type counter struct{ n, peak atomic.Int64 }

func (c *counter) Inc() {
	v := c.n.Add(1)
	for {
		p := c.peak.Load()
		if v <= p || c.peak.CompareAndSwap(p, v) {
			return
		}
	}
}
func (c *counter) Dec() { c.n.Add(-1) }

func TestCapIsNeverExceeded(t *testing.T) {
	held, overflow := &counter{}, &counter{}
	tp := New(50, 0, 0, held, overflow)
	release := make(chan struct{})
	tp.sleep = func(ctx context.Context, _ time.Duration) { <-release }

	const clients = 5000
	var wg sync.WaitGroup
	var heldCount atomic.Int64
	for range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tp.Hold(context.Background()) {
				heldCount.Add(1)
			}
		}()
	}
	// Wait until every goroutine has either taken a slot or overflowed.
	deadline := time.Now().Add(5 * time.Second)
	for held.n.Load()+overflow.n.Load() < clients && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()

	if held.peak.Load() > 50 {
		t.Fatalf("peak held %d > cap 50", held.peak.Load())
	}
	if heldCount.Load()+overflow.n.Load() != clients {
		t.Fatalf("held %d + overflow %d != %d", heldCount.Load(), overflow.n.Load(), clients)
	}
	if held.n.Load() != 0 {
		t.Fatalf("slots leaked: %d", held.n.Load())
	}
}

func TestHoldReturnsOnCancel(t *testing.T) {
	tp := New(1, time.Hour, time.Hour, &counter{}, &counter{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool)
	go func() { done <- tp.Hold(ctx) }()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Hold ignored cancellation")
	}
}

func TestDelayWithinBounds(t *testing.T) {
	tp := New(1, 2*time.Second, 30*time.Second, &counter{}, &counter{})
	for range 1000 {
		if d := tp.delay(); d < 2*time.Second || d >= 30*time.Second {
			t.Fatalf("delay %v out of bounds", d)
		}
	}
}

func TestFakerDeterministic(t *testing.T) {
	s := Seed("203.0.113.7/32", "/api/internal/admin/users")
	a := Users(s, "/api/internal/admin/users", "/api/internal/admin", 3)
	b := Users(s, "/api/internal/admin/users", "/api/internal/admin", 3)
	if !reflect.DeepEqual(a, b) {
		t.Fatal("same seed+page gave different data")
	}
	if a.Next != "/api/internal/admin/users?page=4" || len(a.Data) != 25 {
		t.Errorf("page shape %+v", a.Next)
	}
	other := Users(Seed("198.51.100.1/32", "/api/internal/admin/users"), "/api/internal/admin/users", "/api/internal/admin", 3)
	if reflect.DeepEqual(a.Data, other.Data) {
		t.Error("different clients got identical data")
	}
}

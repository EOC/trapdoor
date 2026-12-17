// Package tarpit slows suspected agents down without letting them exhaust us:
// a bounded semaphore caps held connections, and over the cap we answer
// immediately (with the same fake data) rather than queueing.
package tarpit

import (
	"context"
	"math/rand/v2"
	"time"
)

type Gauge interface {
	Inc()
	Dec()
}

type Overflow interface{ Inc() }

type Tarpit struct {
	sem      chan struct{}
	min, max time.Duration
	held     Gauge
	overflow Overflow
	sleep    func(context.Context, time.Duration)
}

func New(maxConcurrent int, minDelay, maxDelay time.Duration, held Gauge, overflow Overflow) *Tarpit {
	return &Tarpit{
		sem: make(chan struct{}, maxConcurrent), min: minDelay, max: maxDelay,
		held: held, overflow: overflow, sleep: sleepCtx,
	}
}

// Hold delays for a jittered duration if a slot is free. It returns false
// immediately when the tarpit is full. It returns early if ctx is cancelled
// (client gave up), freeing the slot.
func (t *Tarpit) Hold(ctx context.Context) bool {
	select {
	case t.sem <- struct{}{}:
	default:
		t.overflow.Inc()
		return false
	}
	t.held.Inc()
	defer func() {
		t.held.Dec()
		<-t.sem
	}()
	t.sleep(ctx, t.delay())
	return true
}

func (t *Tarpit) delay() time.Duration {
	if t.max <= t.min {
		return t.min
	}
	return t.min + rand.N(t.max-t.min)
}

func sleepCtx(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

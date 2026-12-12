package agent

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

type fakePinger struct {
	fail   int32 // the ping number that gets no pong (0: never)
	pings  atomic.Int32
	closed atomic.Bool
}

func (f *fakePinger) Ping(ctx context.Context) error {
	if n := f.pings.Add(1); n == f.fail {
		<-ctx.Done() // no pong
		return ctx.Err()
	}
	return nil
}

func (f *fakePinger) CloseNow() error { f.closed.Store(true); return nil }

// A missing pong closes the stream; while pongs come, nothing happens.
func TestKeepAliveClosesDeadStream(t *testing.T) {
	f := &fakePinger{fail: 3}
	done := make(chan struct{})
	go func() { keepAlive(context.Background(), f, time.Millisecond, 10*time.Millisecond); close(done) }()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("keepAlive did not give up")
	}
	if !f.closed.Load() || f.pings.Load() != 3 {
		t.Fatalf("closed %v after %d pings", f.closed.Load(), f.pings.Load())
	}
}

// When the session ends normally the stream is not closed by keepAlive.
func TestKeepAliveStopsWithSession(t *testing.T) {
	f := &fakePinger{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { keepAlive(ctx, f, time.Millisecond, time.Minute); close(done) }()
	for f.pings.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if f.closed.Load() {
		t.Fatal("stream closed on a normal end")
	}
}

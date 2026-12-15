package web

import (
	"sync"
	"testing"
	"time"
)

// Parallel step-up attempts of one session: at most stepUpMax are let
// through to the check, however many arrive at once (R-7).
func TestStepReserveParallel(t *testing.T) {
	g := newLoginGuard(nil, time.Now)
	var mu sync.Mutex
	let := 0
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := g.stepReserve("s1"); ok {
				mu.Lock()
				let++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if let != stepUpMax {
		t.Fatalf("%d attempts let through, want %d", let, stepUpMax)
	}
	// An attempt that was no answer is given back; a right one clears all.
	g.stepRelease("s1")
	if n, ok := g.stepReserve("s1"); !ok || n != stepUpMax {
		t.Fatalf("after release: %d %v", n, ok)
	}
	g.stepClear("s1")
	if n, ok := g.stepReserve("s1"); !ok || n != 1 {
		t.Fatalf("after clear: %d %v", n, ok)
	}
}

//go:build windows

package agent

import (
	"sync/atomic"
	"testing"
	"time"
)

// A drive that does not answer is skipped after the time limit, and not
// asked again while the first query still hangs.
func TestLimitedVolume(t *testing.T) {
	save := queryVolume
	release := make(chan struct{})
	var calls atomic.Int32
	queryVolume = func(root string) (string, uint64, uint64) {
		calls.Add(1)
		if root == `Z:\` {
			<-release // a hung DVD drive
		}
		return "Data", 100, 40
	}
	t.Cleanup(func() { close(release); queryVolume = save })

	if l, s, f, ok := limitedVolume(`D:\`, time.Minute); !ok || l != "Data" || s != 100 || f != 40 {
		t.Fatalf("answering drive: %q %d %d %v", l, s, f, ok)
	}
	if _, _, _, ok := limitedVolume(`Z:\`, 20*time.Millisecond); ok {
		t.Fatal("hung drive reported as answered")
	}
	if _, _, _, ok := limitedVolume(`Z:\`, time.Minute); ok {
		t.Fatal("hung drive asked again")
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("%d queries, want 2", n)
	}
}

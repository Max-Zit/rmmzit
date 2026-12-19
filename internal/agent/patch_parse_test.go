package agent

import (
	"errors"
	"testing"
)

func TestNeedsRestartingVerdict(t *testing.T) {
	for _, c := range []struct {
		code          int
		err           error
		reboot, known bool
	}{
		{0, nil, false, true},
		{1, nil, true, true},
		{2, nil, false, false},                    // unknown exit code
		{-1, errors.New("timeout"), false, false}, // killed after the time limit
		{1, errors.New("exec failed"), false, false},
	} {
		if r, k := needsRestartingVerdict(c.code, c.err); r != c.reboot || k != c.known {
			t.Errorf("code %d err %v: reboot=%v known=%v", c.code, c.err, r, k)
		}
	}
}

func TestStatfsBytes(t *testing.T) {
	for _, c := range []struct {
		blocks, avail, frsize, bsize, size, free uint64
	}{
		{100, 40, 4096, 4096, 409600, 163840},
		{100, 40, 1024, 1048576, 102400, 40960}, // large Bsize (e.g. XFS/NFS): blocks are in Frsize units
		{100, 40, 0, 4096, 409600, 163840},      // old kernels without f_frsize
	} {
		if s, f := statfsBytes(c.blocks, c.avail, c.frsize, c.bsize); s != c.size || f != c.free {
			t.Errorf("%+v: size=%d free=%d", c, s, f)
		}
	}
}

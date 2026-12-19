package agent

// Pure helpers for the Linux update code, kept free of build tags so the
// tests run on every OS.

// needsRestartingVerdict reads the result of `needs-restarting -r`: exit
// code 1 means a restart is needed, 0 means it is not. Anything else (the
// tool failed, was killed after the time limit) counts as unknown, so no
// automatic restart happens.
func needsRestartingVerdict(code int, err error) (reboot, known bool) {
	if err != nil {
		return false, false
	}
	switch code {
	case 0:
		return false, true
	case 1:
		return true, true
	}
	return false, false
}

// statfsBytes turns statfs counts into bytes: the block counts are in
// fragment size units (f_frsize); old kernels report 0 there, then the
// block size is used.
func statfsBytes(blocks, avail, frsize, bsize uint64) (size, free uint64) {
	unit := frsize
	if unit == 0 {
		unit = bsize
	}
	return blocks * unit, avail * unit
}

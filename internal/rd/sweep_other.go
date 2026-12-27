//go:build !windows

package rd

import "time"

// SweepStage: files are pasted on Windows only.
func SweepStage(time.Duration) {}

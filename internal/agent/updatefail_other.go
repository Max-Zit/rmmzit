//go:build !windows

package agent

import "time"

func updateBlocked(time.Time) bool { return false }

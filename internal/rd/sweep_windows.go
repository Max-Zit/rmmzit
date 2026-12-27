package rd

import (
	"os"
	"path/filepath"
	"time"
)

// SweepStage removes what was pasted into remote sessions longer ago than
// age (0: everything, and the folder itself).
func SweepStage(age time.Duration) {
	base, err := stageRoot()
	if err != nil || !safeFolder(filepath.Dir(base)) || !safeFolder(base) {
		return // not there, or not ours
	}
	list, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range list {
		if info, err := e.Info(); err == nil && e.IsDir() && info.Mode()&os.ModeSymlink == 0 && time.Since(info.ModTime()) >= age {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
	if age == 0 {
		_ = os.Remove(base)
	}
}

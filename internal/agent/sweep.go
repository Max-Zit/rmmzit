package agent

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// sweepRuns removes script files and installers that an agent left which was
// stopped in the middle of a run (a script may hold a password). Nothing of
// this agent runs yet; what an installer still uses is younger than a day.
func sweepRuns(dir string) {
	for _, s := range []struct{ dir, prefix string }{{"scripts", "run-"}, {"packages", ""}} {
		list, err := os.ReadDir(filepath.Join(dir, s.dir))
		if err != nil {
			continue
		}
		for _, e := range list {
			fi, err := e.Info()
			if err != nil || !strings.HasPrefix(e.Name(), s.prefix) || time.Since(fi.ModTime()) < 24*time.Hour {
				continue
			}
			_ = os.RemoveAll(filepath.Join(dir, s.dir, e.Name()))
		}
	}
}

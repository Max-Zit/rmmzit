package agent

import (
	"os"
	"strings"
	"time"
)

// Permissions and owners in the file manager's listing.

// nameCache resolves owner ids to names for one listing. A lookup that
// does not answer in time (a directory service that is not reachable)
// ends all further lookups of this listing: the ids are shown instead.
type nameCache struct {
	names map[string]string
	slow  bool
}

func newNameCache() *nameCache { return &nameCache{names: map[string]string{}} }

// lookupWait is how long one name lookup may take.
var lookupWait = 2 * time.Second

// get returns the cached name for key, or looks it up; "" when unknown.
func (c *nameCache) get(key string, lookup func() (string, error)) string {
	if n, ok := c.names[key]; ok {
		return n
	}
	n := ""
	if !c.slow {
		ch := make(chan string, 1)
		go func() {
			s, err := lookup()
			if err != nil {
				s = ""
			}
			ch <- s
		}()
		select {
		case n = <-ch:
		case <-time.After(lookupWait):
			c.slow = true
		}
	}
	c.names[key] = n
	return n
}

// modeString writes a mode as ls does: "drwxr-xr-x", "-rwsr-xr-x",
// "lrwxrwxrwx".
func modeString(m os.FileMode) string {
	b := []byte("----------")
	switch {
	case m&os.ModeDir != 0:
		b[0] = 'd'
	case m&os.ModeSymlink != 0:
		b[0] = 'l'
	case m&os.ModeNamedPipe != 0:
		b[0] = 'p'
	case m&os.ModeSocket != 0:
		b[0] = 's'
	case m&os.ModeCharDevice != 0:
		b[0] = 'c'
	case m&os.ModeDevice != 0:
		b[0] = 'b'
	}
	const rwx = "rwxrwxrwx"
	for i := range 9 {
		if m&(1<<uint(8-i)) != 0 {
			b[i+1] = rwx[i]
		}
	}
	special := func(on bool, i int, set, unset byte) {
		if !on {
			return
		}
		if b[i] == 'x' {
			b[i] = set
		} else {
			b[i] = unset
		}
	}
	special(m&os.ModeSetuid != 0, 3, 's', 'S')
	special(m&os.ModeSetgid != 0, 6, 's', 'S')
	special(m&os.ModeSticky != 0, 9, 't', 'T')
	return string(b)
}

// maxTarget limits the shown target of a symbolic link.
const maxTarget = 512

func cutTarget(t string) string {
	if len(t) > maxTarget {
		t = t[:maxTarget] + "…"
	}
	return strings.ToValidUTF8(t, "?")
}

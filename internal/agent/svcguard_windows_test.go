//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Names that systemctl would read as patterns, or that are not ASCII, are
// refused before anything runs.
func TestControlRefusesBadNames(t *testing.T) {
	for _, n := range []string{"ssh*", "*", "nginx?", "a[b]", "Dienst_\u00e4", `a\b`, "-x"} {
		raw, _ := json.Marshal(proto.SvcControl{Name: n, Action: "stop"})
		if _, err := controlService(context.Background(), raw); err == nil || err.Error() != proto.SvcRefusedName {
			t.Errorf("%q: %v", n, err)
		}
	}
}

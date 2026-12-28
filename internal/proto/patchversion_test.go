package proto

import (
	"encoding/json"
	"testing"
)

// The update ring counts per version of a Linux package, also with agents
// that name it only in the title; a Windows update has none.
func TestSeenVersion(t *testing.T) {
	for raw, want := range map[string]string{
		`{"id":"openssl","title":"openssl 3.0.1 → 3.0.2","version":"3.0.2"}`:                       "3.0.2",
		`{"id":"openssl","title":"openssl 3.0.1 → 3.0.3"}`:                                         "3.0.3",
		`{"id":"kernel","title":"kernel → 6.1-1"}`:                                                 "6.1-1",
		`{"id":"kernel","title":"kernel"}`:                                                         "",
		`{"id":"0a1b2c3d-0000-4000-8000-000000000001","title":"Driver 1 → 2","version":"2"}`:       "",
		`{"id":"openssl","title":"x","version":"3.0.4","something_newer":{"unknown":["to","us"]}}`: "3.0.4",
	} {
		var u PatchUpdate
		if err := json.Unmarshal([]byte(raw), &u); err != nil {
			t.Fatal(err)
		}
		if got := u.SeenVersion(); got != want {
			t.Errorf("%s: %q, want %q", raw, got, want)
		}
	}
}

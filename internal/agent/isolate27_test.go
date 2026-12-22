package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A broken state file (a power cut) means isolated: the rules are set
// again with the addresses known now and the file is written anew, and the
// computer can be released as usual.
func TestIsolationBrokenStateFile(t *testing.T) {
	f, _ := fakeIsolation(t)
	a := testAgent(t)
	for _, broken := range []string{"", "{"} {
		if err := os.WriteFile(filepath.Join(a.Dir, isolationFile), []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		n := len(f.applied)
		if !a.restoreIsolation(context.Background()) || len(f.applied) == n {
			t.Fatalf("%q: the rules were not set", broken)
		}
		if p := f.applied[len(f.applied)-1]; len(p.Servers) == 0 {
			t.Fatalf("%q: no server allowed", broken)
		}
		st, err := loadIsolation(a.Dir)
		if err != nil || st == nil || !st.Isolated || len(st.Servers) == 0 {
			t.Fatalf("%q: state file %+v %v", broken, st, err)
		}
		a.refreshIsolation()
		if r := a.isolationReport(); r == nil || !r.Isolated || r.Error != "" {
			t.Fatalf("%q: report %+v", broken, r)
		}
		if _, err := a.release(); err != nil {
			t.Fatal(err)
		}
		if st, err := loadIsolation(a.Dir); st != nil || err != nil {
			t.Fatalf("after the release: %+v %v", st, err)
		}
	}
}

// The start of the computer is prepared with the isolation and taken back
// with the release; "isolation restore" sets exactly the recorded rules.
func TestIsolationAtBoot(t *testing.T) {
	f, _ := fakeIsolation(t)
	var calls []bool
	Firewall.AtBoot = func(on bool) error { calls = append(calls, on); return nil }
	a := testAgent(t)
	if err := RestoreIsolation(a.Dir); err != nil || len(f.applied) != 0 {
		t.Fatalf("restore without an isolation: %v, %d", err, len(f.applied))
	}
	if _, err := a.isolate(context.Background(), json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || !calls[0] {
		t.Fatalf("after isolating: %v", calls)
	}
	n := len(f.applied)
	if err := RestoreIsolation(a.Dir); err != nil || len(f.applied) != n+1 || !samePolicy(f.applied[n], f.applied[n-1]) {
		t.Fatalf("restore: %v", err)
	}
	if _, err := ReleaseIsolation(a.Dir); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[1] {
		t.Fatalf("after the release: %v", calls)
	}
	// No server recorded: an error, no rules that cut everything.
	if err := saveIsolation(a.Dir, &isolationState{Isolated: true, Since: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if n = len(f.applied); RestoreIsolation(a.Dir) == nil || len(f.applied) != n {
		t.Fatal("restored without a server address")
	}
}

// A state file that cannot be read now (here: a folder has its name) says
// nothing about an isolation: a computer that is not isolated stays so.
func TestIsolationReadErrorKeepsState(t *testing.T) {
	f, _ := fakeIsolation(t)
	a := testAgent(t)
	if err := os.Mkdir(filepath.Join(a.Dir, isolationFile), 0o700); err != nil {
		t.Fatal(err)
	}
	a.restoreIsolation(context.Background())
	a.keepIsolation(context.Background(), true, false)
	a.refreshIsolation()
	if r := a.isolationReport(); len(f.applied) != 0 || r == nil || r.Isolated {
		t.Fatalf("isolated by a read error: %d rules, %+v", len(f.applied), r)
	}
}

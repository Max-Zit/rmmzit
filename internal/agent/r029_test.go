package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// An agent update and an installation of system updates exclude each other.
func TestUpdateWaitsForPatches(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dir: t.TempDir(), runCtx: ctx}
	a.initPatches()
	go1, running := make(chan struct{}), make(chan struct{})
	if err := a.startPatchJob(true, func(context.Context) { close(running); <-go1 }); err != nil {
		t.Fatal(err)
	}
	<-running
	if !a.installingPatches() || a.patch.beginUpdate() {
		t.Fatal("the agent would be replaced during an installation")
	}
	close(go1)
	for end := time.Now().Add(5 * time.Second); a.installingPatches() && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	if !a.patch.beginUpdate() {
		t.Fatal("no update after the installation")
	}
	if err := a.startPatchJob(true, func(context.Context) {}); !errors.Is(err, errPatchClosing) {
		t.Fatalf("installation during the update: %v", err)
	}
	a.patch.endUpdate()
	done := make(chan struct{})
	if err := a.startPatchJob(false, func(context.Context) { close(done) }); err != nil {
		t.Fatal(err)
	}
	<-done
	if a.installingPatches() {
		t.Fatal("a scan counts as an installation")
	}
}

func TestAptProblem(t *testing.T) {
	ok := "Hit:1 http://deb.debian.org/debian bookworm InRelease\nGet:2 http://deb.debian.org/debian-security bookworm-security InRelease [48 kB]\nReading package lists..."
	one := ok + "\nErr:3 https://broken.example stable InRelease\n  Could not resolve 'broken.example'\nW: Failed to fetch https://broken.example/dists/stable/InRelease  Could not resolve 'broken.example'\nW: Some index files failed to download."
	none := "Err:1 http://deb.debian.org/debian bookworm InRelease\n  Temporary failure resolving 'deb.debian.org'\nW: Failed to fetch http://deb.debian.org/debian/dists/bookworm/InRelease  Temporary failure resolving 'deb.debian.org'"
	lock := "Reading package lists...\nE: Could not get lock /var/lib/apt/lists/lock. It is held by process 77 (apt-get)"
	for _, c := range []struct {
		name, out     string
		code          int
		problem, uses bool
	}{
		{"all answer", ok, 0, false, true},
		{"one broken, old apt", one, 0, true, true},
		{"one broken", strings.ReplaceAll(one, "W: Failed", "E: Failed"), 100, true, true},
		{"nothing answers, old apt", none, 0, true, false},
		{"nothing answers", none, 100, true, false},
		{"locked", lock, 100, true, false},
		{"one expired", ok + "\nE: Release file for https://old.example/InRelease is expired (invalid since 3d).", 100, true, true},
		{"no sources", "Reading package lists...", 0, false, true},
	} {
		p, uses := aptProblem(c.out, c.code)
		if (p != "") != c.problem || uses != c.uses {
			t.Errorf("%s: %q %v", c.name, p, uses)
		}
	}
	if p := dnfProblem("Failed to synchronize cache for repo 'x', ignoring this repo.\nbash.x86_64  5.2-1  updates"); p == "" {
		t.Error("dnf: a left out source is not reported")
	}
}

// A refused or lost pending enrollment gives the computer its old one back.
func TestRestoreSetAside(t *testing.T) {
	ProtectDir = func(string) error { return nil }
	dir := t.TempDir()
	if RestoreSetAside(dir) {
		t.Fatal("restored nothing")
	}
	k1, _ := LoadOrCreateKey(dir)
	c := &Config{ServerURL: "https://a:1", Fingerprint: strings.Repeat("ab", 32), AgentID: "x"}
	_ = c.Save(dir)
	if _, err := SetAside(dir); err != nil {
		t.Fatal(err)
	}
	_, _ = LoadOrCreateKey(dir)
	if err := SavePending(dir, EnrollData{Server: "https://b:1", Fingerprint: strings.Repeat("cd", 32), Token: "czet_y"}); err != nil {
		t.Fatal(err)
	}
	if !RestoreSetAside(dir) {
		t.Fatal("not restored")
	}
	k2, _ := LoadOrCreateKey(dir)
	if got, err := LoadConfig(dir); err != nil || got.AgentID != "x" || !k1.Equal(k2) {
		t.Fatal("the old enrollment is not back")
	}
	if _, ok := LoadPending(dir); ok {
		t.Fatal("the refused enrollment is still pending")
	}
	if _, err := SetAside(dir); err != nil {
		t.Fatal(err)
	}
	if err := Forget(dir); err != nil {
		t.Fatal(err)
	}
	if l, _ := filepath.Glob(filepath.Join(dir, "*.old")); len(l) != 0 {
		t.Fatalf("keys left after the uninstallation: %v", l)
	}
}

// A script that leaves a program behind has ended with its exit code.
func TestScriptLeavesChild(t *testing.T) {
	old := helperDir
	helperDir = t.TempDir() // the script runs in another folder
	defer func() { helperDir = old }()
	shell, body := childScript()
	out, err := handlers[proto.KindScriptRun](context.Background(), mustJSON(t, proto.ScriptRun{Shell: shell, Script: body, Timeout: 60}))
	if err != nil {
		t.Fatal(err)
	}
	res, ok := out.(proto.ScriptResult)
	if !ok || res.ExitCode != 0 || res.TimedOut || !strings.Contains(res.Output, "ready") {
		t.Fatalf("%+v", out)
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A second forced enrollment while the first one is pending keeps the key
// that works, not the one of the pending enrollment.
func TestSetAsideTwice(t *testing.T) {
	ProtectDir = func(string) error { return nil }
	dir := t.TempDir()
	good, _ := LoadOrCreateKey(dir)
	c := &Config{ServerURL: "https://a:1", Fingerprint: strings.Repeat("ab", 32), AgentID: "x"}
	_ = c.Save(dir)
	if _, err := SetAside(dir); err != nil {
		t.Fatal(err)
	}
	_, _ = LoadOrCreateKey(dir) // the key of the pending enrollment
	_ = SavePending(dir, EnrollData{Server: "https://b:1", Fingerprint: strings.Repeat("cd", 32), Token: "czet_y"})
	restore, err := SetAside(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = LoadOrCreateKey(dir)
	restore() // refused
	k, _ := LoadOrCreateKey(dir)
	if got, err := LoadConfig(dir); err != nil || got.AgentID != "x" || !k.Equal(good) {
		t.Fatal("the working enrollment is lost")
	}
	if _, ok := LoadPending(dir); ok {
		t.Fatal("still pending")
	}
}

// Uninstalling leaves no status file behind.
func TestForgetRemovesStatus(t *testing.T) {
	ProtectDir = func(string) error { return nil }
	dir := t.TempDir()
	if err := os.WriteFile(StatusPath(dir), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Forget(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(StatusPath(dir)); !os.IsNotExist(err) {
		t.Fatal("the status file is still there")
	}
}

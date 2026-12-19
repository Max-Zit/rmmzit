package proto

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestSignVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	c := Command{ID: "1", AgentID: "a", Kind: KindFSList, Args: []byte(`{"path":"C:\\"}`), IssuedAt: now, Expires: now.Add(time.Minute)}
	sc, err := Sign(priv, c)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Verify(pub, sc, "a", now); err != nil || got.Kind != KindFSList {
		t.Fatalf("verify: %v", err)
	}
	if _, err := Verify(pub, sc, "b", now); !errors.Is(err, ErrWrongAgent) {
		t.Fatal("command for another agent accepted")
	}
	if _, err := Verify(pub, sc, "a", now.Add(10*time.Minute)); !errors.Is(err, ErrExpired) {
		t.Fatal("expired command accepted")
	}
	tampered := sc
	tampered.Command = []byte(string(sc.Command[:len(sc.Command)-2]) + " }")
	if _, err := Verify(pub, tampered, "a", now); !errors.Is(err, ErrBadSignature) {
		t.Fatal("tampered command accepted")
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := Verify(other, sc, "a", now); !errors.Is(err, ErrBadSignature) {
		t.Fatal("wrong key accepted")
	}
	long := c
	long.Expires = now.Add(time.Hour)
	sl, _ := Sign(priv, long)
	if _, err := Verify(pub, sl, "a", now); !errors.Is(err, ErrExpired) {
		t.Fatal("long-lived command accepted")
	}
}

// Installs, uninstalls, scripts and the winget/Chocolatey actions that
// change software outlive a lost connection; the rest (patch.install runs
// aside on the agent anyway; winget and Chocolatey lists) end with it.
func TestKeepsResult(t *testing.T) {
	for kind, want := range map[string]bool{
		KindScriptRun: true, KindPackageInstall: true, KindUninstall: true,
		KindFSList: false, KindSvcList: false, KindPatchInstall: false, KindAgentUpdate: false, KindCancel: false, KindIsolate: false,
	} {
		if KeepsResult(kind, nil) != want {
			t.Errorf("KeepsResult(%q) = %v", kind, !want)
		}
	}
	for _, tc := range []struct {
		kind, args string
		want       bool
	}{
		{KindWinget, `{"action":"install","id":"Git.Git"}`, true},
		{KindWinget, `{"action":"upgrade","id":"--all"}`, true},
		{KindWinget, `{"action":"uninstall","id":"Git.Git"}`, true},
		{KindWinget, `{"action":"upgrades"}`, false},
		{KindWinget, `{"action":"list"}`, false},
		{KindWinget, `{"action":"search","query":"git"}`, false},
		{KindChoco, `{"action":"install","id":"git"}`, true},
		{KindChoco, `{"action":"upgrade","id":"--all"}`, true},
		{KindChoco, `{"action":"search","query":"git"}`, false},
		{KindChoco, `{"action":"outdated"}`, false},
		{KindChoco, `{"action":"uninstall","id":"git"}`, false}, // no such Chocolatey action
		{KindWinget, ``, false},
		{KindWinget, `null`, false},
		{KindChoco, `[1]`, false},
	} {
		if got := KeepsResult(tc.kind, json.RawMessage(tc.args)); got != tc.want {
			t.Errorf("KeepsResult(%q, %s) = %v", tc.kind, tc.args, got)
		}
	}
}

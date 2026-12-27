package agent

import (
	"encoding/binary"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/max-zit/rmmzit/internal/proto"
)

func utf16Log(s string) []byte {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

const failedMSILog = "=== Verbose logging started ===\r\nMSI (s) (54:A8) [23:04:36:123]: Product: RMMZit Agent -- Error 1920. Service 'RMMZit Agent' (RMMZitAgent) failed to start. Verify that you have sufficient privileges to start system services.\r\n\r\nMSI (s) (54:A8): MainEngineThread is returning 1603\r\n"

func TestInstallerError(t *testing.T) {
	const want = "Error 1920. Service 'RMMZit Agent' (RMMZitAgent) failed to start. Verify that you have sufficient privileges to start system services."
	for name, c := range map[string]struct {
		log  []byte
		want string
	}{
		"utf-16":    {utf16Log(failedMSILog), want},
		"plain":     {[]byte(failedMSILog), want},
		"German":    {utf16Log("Produkt: RMMZit Agent -- Fehler 1920. Der Dienst konnte nicht gestartet werden.\r\n"), "Fehler 1920. Der Dienst konnte nicht gestartet werden."},
		"code only": {utf16Log("MainEngineThread is returning 1618\r\n"), "Windows Installer error 1618"},
		"last code": {utf16Log("MainEngineThread is returning 0\r\nMainEngineThread is returning 1603\r\n"), "Windows Installer error 1603"},
		"fine":      {utf16Log("MainEngineThread is returning 0\r\n"), ""},
		"empty":     {nil, ""},
		"odd bytes": {[]byte{0xff, 0xfe, 0x41}, ""},
	} {
		if got := installerError(c.log); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The agent that comes back after an undone update says so, also after
// another restart, and a new version forgets it.
func TestFailedUpdate(t *testing.T) {
	was, blocked := UpdateWasBlocked, true
	v := Version
	defer func() { UpdateWasBlocked, Version = was, v }()
	UpdateWasBlocked = func(time.Time) bool { return blocked }
	Version = "0.30.0"
	a := &Agent{Dir: t.TempDir(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	if a.failedUpdate() != nil {
		t.Fatal("a failure without an update")
	}
	dir := filepath.Join(a.Dir, "updates")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "u.log"), utf16Log(failedMSILog), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.writePending(pendingUpdate{Version: "0.31.0", SHA256: "ab", Log: `u.log`, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	f := a.failedUpdate()
	if f == nil || f.Version != "0.31.0" || f.SHA256 != "ab" || f.Reason != proto.UpdateBlocked || f.Detail == "" {
		t.Fatalf("%+v", f)
	}
	blocked = false // kept, not looked up again
	if g := a.failedUpdate(); g == nil || *g != *f {
		t.Fatalf("after another restart: %+v", g)
	}
	Version = "0.31.0"
	if a.failedUpdate() != nil {
		t.Fatal("the new version reports the old failure")
	}
	if _, err := os.Stat(a.pendingPath()); err == nil {
		t.Fatal("the note is still there")
	}
}

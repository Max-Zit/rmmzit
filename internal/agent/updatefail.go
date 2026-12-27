package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/max-zit/rmmzit/internal/proto"
)

// An update that did not stay: the installer went back to this version
// (Windows refused to start the new program, for example). A note next to
// the installer outlives the restart; the agent that comes back finds out
// why and tells the server, which then does not try the version again by
// itself.

const pendingUpdateFile = "pending.json"

// UpdateWasBlocked tells whether Windows refused to run the agent since a
// time (tests replace it).
var UpdateWasBlocked = updateBlocked

type pendingUpdate struct {
	Version string    `json:"version"`
	SHA256  string    `json:"sha256"`
	Log     string    `json:"log"`
	At      time.Time `json:"at"`
	// Failed is set once this agent looked for the reason.
	Failed *proto.UpdateFailed `json:"failed,omitempty"`
}

func (a *Agent) pendingPath() string { return filepath.Join(a.Dir, "updates", pendingUpdateFile) }

func (a *Agent) writePending(p pendingUpdate) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return os.WriteFile(a.pendingPath(), b, 0o600)
}

// failedUpdate is what happened to the last update when this agent starts:
// nil when there was none or this is its version.
func (a *Agent) failedUpdate() *proto.UpdateFailed {
	b, err := readLimited(a.pendingPath(), 64<<10)
	if err != nil {
		return nil
	}
	var p pendingUpdate
	if json.Unmarshal(b, &p) != nil || !proto.ValidVersion(p.Version) || proto.CompareVersions(Version, p.Version) >= 0 {
		_ = os.Remove(a.pendingPath())
		return nil
	}
	if p.Failed != nil {
		return p.Failed
	}
	f := &proto.UpdateFailed{Version: p.Version, SHA256: p.SHA256, Try: strconv.FormatInt(p.At.UnixMilli(), 36)}
	if UpdateWasBlocked(p.At) {
		f.Reason = proto.UpdateBlocked
	}
	if b, err := readLimited(filepath.Join(a.Dir, "updates", filepath.Base(p.Log)), 32<<20); err == nil {
		f.Detail = installerError(b)
	}
	if f.Reason == "" && f.Detail != "" {
		f.Reason = proto.UpdateInstaller
	}
	a.Log.Warn("the last agent update did not stay", "version", f.Version, "reason", f.Reason, "detail", f.Detail)
	if f.Reason == "" {
		return f // looked up again at the next start: the installer may still write its log
	}
	p.Failed = f
	if err := a.writePending(p); err != nil {
		a.Log.Warn("cannot note the failed update", "err", err)
	}
	return f
}

func readLimited(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- our own directory
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = errors.New("file too large")
	}
	return b, err
}

var (
	// "Product: RMMZit Agent -- Error 1920. Service … failed to start." (the
	// word Error in the language of Windows)
	msiErrorRE = regexp.MustCompile(` -- (\S+ \d{4}\. .+)`)
	msiEndRE   = regexp.MustCompile(`MainEngineThread is returning (\d+)`)
)

// installerError takes the reason of a failure out of a Windows Installer
// log (UTF-16 or plain text; "" when it names none).
func installerError(b []byte) string {
	text := string(b)
	if bytes.HasPrefix(b, []byte{0xff, 0xfe}) {
		u := make([]uint16, 0, len(b)/2)
		for i := 2; i+1 < len(b); i += 2 {
			u = append(u, binary.LittleEndian.Uint16(b[i:]))
		}
		text = string(utf16.Decode(u))
	}
	if m := msiErrorRE.FindStringSubmatch(text); m != nil {
		r := []rune(strings.TrimSpace(m[1]))
		return string(r[:min(len(r), 300)])
	}
	last := ""
	for _, m := range msiEndRE.FindAllStringSubmatch(text, -1) {
		if m[1] != "0" && m[1] != "3010" {
			last = "Windows Installer error " + m[1]
		}
	}
	return last
}

package agent

import (
	"bytes"
	"os"
	"path/filepath"
)

// needrestart (Ubuntu, optional on Debian) restarts services after apt has
// replaced libraries they use. That is wanted for everything else, but a
// restart of the agent in the middle of an installation it runs (a program
// of an open terminal is enough for it) loses the result.

// needrestartDir is where needrestart reads further settings from.
var needrestartDir = "/etc/needrestart/conf.d"

const needrestartFile = "rmmzit-agent.conf"

const needrestartConf = `# Written by the RMMZit agent, removed with it: needrestart leaves the services
# of RMMZit alone (they restart by themselves after their own updates).
$nrconf{override_rc}{qr(^rmmzit-)} = 0;
`

// keepFromNeedrestart writes the exception where needrestart is installed.
func keepFromNeedrestart() error {
	if st, err := os.Stat(needrestartDir); err != nil || !st.IsDir() {
		return nil
	}
	p := filepath.Join(needrestartDir, needrestartFile)
	if b, err := os.ReadFile(p); err == nil && bytes.Equal(b, []byte(needrestartConf)) { // #nosec G304 -- fixed path
		return nil
	}
	return os.WriteFile(p, []byte(needrestartConf), 0o644) // #nosec G306 -- a settings file without secrets, like the others there
}

// ForgetNeedrestart removes the exception (uninstall).
func ForgetNeedrestart() { _ = os.Remove(filepath.Join(needrestartDir, needrestartFile)) }

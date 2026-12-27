package proto

import (
	"strconv"
	"strings"
)

// Agent self-update. The server sends a signed agent.update command naming
// the version and the SHA-256 of its installer; the agent downloads the
// installer from PathPackage (same pinned TLS identity as the channel),
// checks the hash against the signed command and runs it.
const (
	KindAgentUpdate = "agent.update"
	// KindAgentRemove uninstalls the agent (the device was deleted in the console).
	KindAgentRemove = "agent.remove"
	PathPackage     = "/agent/v1/package"
	// MaxPackageSize limits the installer an agent downloads.
	MaxPackageSize = 200 << 20
)

// AgentUpdate names the installer to update to.
type AgentUpdate struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

// UpdateFailed tells the server that the last update of the agent did not
// stay and the previous version runs again (Hello, agents 0.31+).
type UpdateFailed struct {
	Version string `json:"version"`          // that was to be installed
	SHA256  string `json:"sha256"`           // of its package
	Try     string `json:"try"`              // tells this try from another one of the same package
	Reason  string `json:"reason,omitempty"` // UpdateBlocked, UpdateInstaller or "" (not known)
	Detail  string `json:"detail,omitempty"` // the message of the installer
}

const (
	// UpdateBlocked: Windows refused to run the new program (Smart App
	// Control, an application control policy, AppLocker).
	UpdateBlocked = "blocked"
	// UpdateInstaller: the installer failed; Detail has its message.
	UpdateInstaller = "installer"
)

// CompareVersions compares dotted versions such as 0.2.10 and 0.2.9
// numerically (-1, 0, 1). A suffix after the numbers ("-dev") sorts before
// the plain version.
func CompareVersions(a, b string) int {
	na, sa := splitVersion(a)
	nb, sb := splitVersion(b)
	for i := 0; i < len(na) || i < len(nb); i++ {
		var x, y int
		if i < len(na) {
			x = na[i]
		}
		if i < len(nb) {
			y = nb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case sa == sb:
		return 0
	case sa == "":
		return 1
	case sb == "":
		return -1
	case sa < sb:
		return -1
	}
	return 1
}

func splitVersion(v string) ([]int, string) {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	suffix := ""
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v, suffix = v[:i], v[i:]
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			return out, suffix + "?" + p
		}
		out = append(out, n)
	}
	return out, suffix
}

// ValidVersion reports whether v looks like 1.2.3.
func ValidVersion(v string) bool {
	n, s := splitVersion(v)
	return len(n) == 3 && s == ""
}

// Agent package platforms.
const (
	PlatformWindows    = "windows-x64"
	PlatformLinuxAMD64 = "linux-amd64"
	PlatformLinuxARM64 = "linux-arm64"
)

// Platform names the agent package for an operating system and CPU.
func Platform(goos, goarch string) string {
	if goos == "windows" {
		return PlatformWindows
	}
	return goos + "-" + goarch
}

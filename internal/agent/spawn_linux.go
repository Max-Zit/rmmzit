//go:build linux

package agent

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Remote desktop on Linux works with X11 desktops. The service finds the
// running X server (its display and the -auth cookie file) and starts the
// helper with them. A Wayland desktop does not let a background program
// read the screen or send input, so the request ends with a message.

type xServer struct {
	display, auth string
	uid           int
}

// graphicalSessionUser is the active local desktop session (loginctl):
// its type (x11, wayland), display and the session user's uid (-1 when
// unknown).
func graphicalSessionUser() (typ, display string, uid int) {
	uid = -1
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "loginctl", "list-sessions", "--no-legend").Output()
	if err != nil {
		return "", "", -1
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		props, err := exec.CommandContext(ctx, "loginctl", "show-session", f[0], "-p", "Type", "-p", "Active", "-p", "Remote", "-p", "Display", "-p", "User").Output() // #nosec G204 -- a session id from loginctl
		if err != nil {
			continue
		}
		p := parseProps(string(props))
		if p["Active"] == "yes" && p["Remote"] != "yes" && (p["Type"] == "x11" || p["Type"] == "wayland" || p["Type"] == "mir") {
			u := -1
			if n, err := strconv.Atoi(p["User"]); err == nil {
				u = n
			}
			return p["Type"], p["Display"], u
		}
	}
	return "", "", -1
}

func parseProps(s string) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			m[k] = v
		}
	}
	return m
}

// xServers lists the running X servers from /proc (Xwayland is not one).
func xServers() []xServer {
	var list []xServer
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		raw, err := os.ReadFile(filepath.Join(d, "cmdline")) // #nosec G304 -- /proc
		if err != nil || len(raw) == 0 {
			continue
		}
		if s, ok := parseXServer(strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")); ok && realXBinary(d) {
			if fi, err := os.Stat(d); err == nil {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok {
					s.uid = int(st.Uid)
				}
			}
			list = append(list, s)
		}
	}
	return list
}

func parseXServer(argv []string) (xServer, bool) {
	switch filepath.Base(argv[0]) {
	case "Xorg", "X", "Xvfb", "Xorg.bin":
	default:
		return xServer{}, false
	}
	s := xServer{display: ":0"}
	for i := 1; i < len(argv); i++ {
		a := argv[i]
		switch {
		case strings.HasPrefix(a, ":") && len(a) > 1:
			s.display = a
		case a == "-auth" && i+1 < len(argv):
			s.auth = argv[i+1]
			i++
		}
	}
	return s, true
}

// realXBinary: the process really runs an installed X server program (its
// name in the command line, and even the file name of a copy, can be
// anything a user chooses): a known name in a system folder, owned by root
// and writable by nobody else.
func realXBinary(procDir string) bool {
	exe, err := os.Readlink(filepath.Join(procDir, "exe"))
	if err != nil {
		return false
	}
	exe = strings.TrimSuffix(exe, " (deleted)") // updated while running
	switch filepath.Base(exe) {
	case "Xorg", "X", "Xvfb", "Xorg.bin":
	default:
		return false
	}
	switch filepath.Dir(exe) {
	case "/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/lib/xorg", "/usr/lib", "/usr/libexec", "/usr/lib/xorg-server":
	default:
		return false
	}
	// The running file itself (also when it was replaced on disk since).
	fi, err := os.Stat(filepath.Join(procDir, "exe"))
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// findX picks the X server of the active session: one run by root or by
// the session's user, on the session's display. Without a desktop session
// (a server with Xvfb) only a single X server is taken; with several and
// none matching, nothing is guessed.
func findX() (xServer, error) {
	typ, display, uid := graphicalSessionUser()
	if typ == "wayland" || typ == "mir" {
		return xServer{}, errWayland
	}
	return pickX(xServers(), display, uid)
}

func pickX(servers []xServer, display string, uid int) (xServer, error) {
	if display != "" {
		for _, s := range servers {
			if s.display == display && (s.uid == 0 || s.uid == uid) {
				return s, nil
			}
		}
		return xServer{}, errNoX
	}
	if len(servers) == 1 {
		return servers[0], nil
	}
	return xServer{}, errNoX
}

func startHelper(dir string, a proto.RDStart) error {
	x, err := findX()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := []string{"rdhelper", "--dir", dir, "--session", a.Session, "--technician", a.Technician}
	if a.NoNotice {
		args = append(args, "--no-notice")
	}
	if a.ViewOnly {
		args = append(args, "--view-only")
	}
	if a.Consent {
		args = append(args, "--consent")
	}
	cmd := exec.Command(exe, args...) // #nosec G204 -- our own executable
	env := []string{"DISPLAY=" + x.display, "HOME=/root", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "CZ_XSERVER_UID=" + strconv.Itoa(x.uid)}
	removeAuth := func() {}
	if x.auth != "" {
		file, remove, err := copyXauthority(dir, x)
		switch {
		case errors.Is(err, os.ErrNotExist): // cleaned up; many servers admit local root without it
			env = append(env, "XAUTHORITY=/nonexistent")
		case err != nil:
			return err
		default:
			removeAuth = remove
			env = append(env, "XAUTHORITY="+file)
		}
	} else {
		env = append(env, "XAUTHORITY=/nonexistent")
	}
	cmd.Env = env
	cmd.Stdin = bytes.NewReader([]byte(a.Token + "\n"))
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		removeAuth()
		return err
	}
	go func() {
		_ = cmd.Wait()
		removeAuth()
	}()
	return nil
}

//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Linux updates through the package manager: apt (Debian, Ubuntu) or dnf
// (Fedora, RHEL and rebuilds). Package names are the update IDs.

func pkgEnv(cmd *exec.Cmd) *exec.Cmd {
	cmd.Env = append(os.Environ(), "LANG=C", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive")
	return cmd
}

func runOut(ctx context.Context, name string, args ...string) (string, int, error) {
	cmd := killTree(pkgEnv(exec.CommandContext(ctx, name, args...))) // #nosec G204 -- package manager with validated names
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.String(), ee.ExitCode(), nil
	}
	if ctx.Err() != nil {
		return out.String(), -1, errors.New("the package manager did not finish in time")
	}
	return out.String(), 0, err
}

func patchScan(ctx context.Context) (*PatchScanResult, error) {
	switch {
	case have("apt-get"):
		return aptScan(ctx)
	case have("dnf"):
		return dnfScan(ctx)
	}
	return nil, errors.New("no supported package manager (apt or dnf)")
}

// installOutlivesAgent: on Linux an installation runs in a scope of its own
// and goes on when the agent stops.
const installOutlivesAgent = true

// runPkg runs a package manager that changes the system. A restart or an
// update of the agent must not leave the package database half done, so it
// runs outside the agent's service (systemd would stop it with the agent)
// and writes to a file (a pipe would break). When it is stopped it first
// gets the chance to end by itself.
func runPkg(ctx context.Context, name string, args ...string) (string, int, error) {
	f, err := os.CreateTemp("", "rmmzit-pkg-*")
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	_ = os.Remove(f.Name()) // only the open file is needed
	argv := append([]string{name}, args...)
	if ownScope(ctx) {
		argv = append([]string{"systemd-run", "--scope", "--quiet", "--"}, argv...)
	}
	cmd := killTree(pkgEnv(exec.CommandContext(ctx, argv[0], argv[1:]...))) // #nosec G204 -- package manager with validated names
	cmd.Stdout, cmd.Stderr = f, f
	wait := pkgStopWait
	if name == "dnf" {
		wait = dnfStopWait
	}
	ended := make(chan struct{})
	cmd.Cancel = func() error {
		pid := cmd.Process.Pid
		go func() {
			select {
			case <-ended:
			case <-time.After(wait):
				_ = syscall.Kill(-pid, syscall.SIGKILL)
			}
		}()
		return syscall.Kill(-pid, syscall.SIGTERM)
	}
	cmd.WaitDelay = wait + 10*time.Second
	err = cmd.Run()
	close(ended)
	out := fileTail(f, 256<<10)
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	if ctx.Err() != nil {
		return out, -1, errors.New("the package manager did not finish in time")
	}
	return out, 0, err
}

// pkgStopWait is how long a stopped package manager may take to end. rpm
// finishes its transaction first, and nothing repairs one that was cut off.
const (
	pkgStopWait = 20 * time.Second
	dnfStopWait = 15 * time.Minute
)

// ownScope reports whether systemd can run a program outside the agent's
// service (not in most containers).
func ownScope(ctx context.Context) bool {
	if _, err := os.Stat("/run/systemd/system"); err != nil || !have("systemd-run") {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return exec.CommandContext(pctx, "systemd-run", "--scope", "--quiet", "--", "true").Run() == nil
}

// fileTail reads the last n bytes of f.
func fileTail(f *os.File, n int64) string {
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	b, _ := io.ReadAll(io.NewSectionReader(f, max(0, st.Size()-n), n))
	return string(b)
}

// dpkgLocked: another program works with the package database (LANG=C). Not
// every "lock": packages speak of block lists and block devices.
var dpkgLocked = regexp.MustCompile(`(?i)dpkg (frontend|database) lock|locked by another process|database is locked|unable to (lock|acquire)`)

// finishDpkg completes a package installation that was interrupted before
// (also by someone else): until then apt refuses everything. When apt is
// stopped, the dpkg it started goes on in a session of its own for a while
// and holds the lock: then this waits for it.
func finishDpkg(ctx context.Context) error {
	for {
		out, code, err := runPkg(ctx, "dpkg", "--force-confdef", "--force-confold", "--configure", "-a")
		switch {
		case err != nil:
			return err
		case code == 0:
			return nil
		case !dpkgLocked.MatchString(out):
			return errors.New(lastLines(out, 3))
		}
		select {
		case <-ctx.Done():
			return errors.New("the package database stays locked")
		case <-time.After(3 * time.Second):
		}
	}
}

// dpkgUnfinished: packages are unpacked but not configured.
func dpkgUnfinished(ctx context.Context) bool {
	out, _, err := runOut(ctx, "dpkg", "--audit")
	return err == nil && strings.TrimSpace(out) != ""
}

func aptScan(ctx context.Context) (*PatchScanResult, error) {
	// Error-Mode: without it apt ends well even when no source answers
	// (apt before 2.4 does not know it; aptProblem reads the messages).
	out, code, err := runOut(ctx, "apt-get", "update", "-q", "-o", "APT::Update::Error-Mode=any")
	if err != nil {
		return nil, fmt.Errorf("apt-get update failed: %s", lastLines(out, 3))
	}
	problem, usable := aptProblem(out, code)
	if !usable {
		return nil, fmt.Errorf("apt-get update failed: %s", problem)
	}
	out, _, err = runOut(ctx, "apt", "list", "--upgradable")
	if err != nil {
		return nil, err
	}
	r := &PatchScanResult{RebootRequired: rebootRequired(), History: aptHistory(), Problem: problem}
	held := aptHeld(ctx)
	for _, l := range strings.Split(out, "\n") {
		// name/suite1,suite2 newversion arch [upgradable from: oldversion]
		f := strings.Fields(l)
		if len(f) < 3 || !strings.Contains(f[0], "/") || !strings.Contains(l, "upgradable from") {
			continue
		}
		name, suites, _ := strings.Cut(f[0], "/")
		old := strings.TrimSuffix(l[strings.LastIndex(l, "from: ")+6:], "]")
		u := proto.PatchUpdate{ID: name, Title: name + " " + strings.TrimSpace(old) + " → " + f[1], Version: f[1], Categories: []string{"Updates"}}
		if strings.Contains(suites, "-security") {
			u.Categories = []string{"Security Updates"}
		}
		if held[name] {
			u.Categories = append(u.Categories, proto.CategoryHeld)
		}
		if strings.HasPrefix(name, "linux-image") || strings.HasPrefix(name, "linux-firmware") || name == "systemd" || strings.HasPrefix(name, "libc6") {
			u.Reboot = true
		}
		if proto.ValidUpdateID(u.ID) {
			r.Updates = append(r.Updates, u)
		}
	}
	return r, nil
}

// aptHeld are the packages an administrator keeps at their version
// (apt-mark hold). apt refuses a whole command that names one of them.
func aptHeld(ctx context.Context) map[string]bool {
	out, code, err := runOut(ctx, "apt-mark", "showhold")
	if err != nil || code != 0 {
		return nil
	}
	return parseHeld(out)
}

// aptHistory reads the last upgrades from /var/log/apt/history.log.
func aptHistory() []proto.PatchHistoryItem {
	f, err := os.Open("/var/log/apt/history.log")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []proto.PatchHistoryItem
	var at time.Time
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 64<<10), 4<<20)
	for s.Scan() {
		l := s.Text()
		if v, ok := strings.CutPrefix(l, "Start-Date: "); ok {
			at, _ = time.ParseInLocation("2006-01-02  15:04:05", strings.TrimSpace(v), time.Local)
		}
		v, ok := strings.CutPrefix(l, "Upgrade: ")
		if !ok {
			continue
		}
		// pkg:arch (old, new), pkg:arch (old, new)
		for _, part := range strings.Split(v, "), ") {
			name, vers, _ := strings.Cut(part, " (")
			name, _, _ = strings.Cut(name, ":")
			vers = strings.TrimSuffix(vers, ")")
			out = append(out, proto.PatchHistoryItem{Title: name + " " + strings.ReplaceAll(vers, ", ", " → "), Date: at.UTC(), Result: 2})
		}
	}
	// newest first, at most 40
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func dnfScan(ctx context.Context) (*PatchScanResult, error) {
	out, code, err := runOut(ctx, "dnf", "-q", "check-update")
	if err != nil || (code != 0 && code != 100) {
		return nil, fmt.Errorf("dnf check-update failed: %s", lastLines(out, 3))
	}
	sec := map[string]bool{}
	if so, c, err := runOut(ctx, "dnf", "-q", "updateinfo", "list", "--security"); err == nil && c == 0 {
		for _, l := range strings.Split(so, "\n") {
			if f := strings.Fields(l); len(f) >= 3 {
				sec[f[len(f)-1]] = true // name-version-release.arch
			}
		}
	}
	reboot, _ := dnfNeedsReboot(ctx)
	r := &PatchScanResult{RebootRequired: reboot, Problem: dnfProblem(out)}
	if r.Problem != "" && len(parseDnfCheckUpdate(out)) == 0 {
		return nil, fmt.Errorf("dnf check-update: %s", r.Problem) // perhaps no source answered: the known list stays
	}
	at := map[string]int{} // the package name is the ID: one entry for all arches
	for _, p := range parseDnfCheckUpdate(out) {
		name := p.Name
		u := proto.PatchUpdate{ID: name, Title: name + " → " + p.Version, Version: p.Version, Categories: []string{"Updates"}}
		if sec[name+"-"+p.Version+"."+p.Arch] {
			u.Categories = []string{"Security Updates"}
		}
		if strings.HasPrefix(name, "kernel") || name == "glibc" || name == "systemd" {
			u.Reboot = true
		}
		if i, ok := at[name]; ok {
			if u.Categories[0] == "Security Updates" {
				r.Updates[i].Categories = u.Categories
			}
			continue
		}
		if proto.ValidUpdateID(u.ID) {
			at[name] = len(r.Updates)
			r.Updates = append(r.Updates, u)
		}
	}
	return r, nil
}

// needsRestartingMax limits `needs-restarting -r`, so a hanging check cannot
// hold up the scan or the restart after an installation.
const needsRestartingMax = 2 * time.Minute

// dnfReboot is the last answer of needs-restarting (asked with every search
// for updates and after every installation): the check takes seconds, too
// long for every report. A restart begins again with "no".
var dnfReboot atomic.Bool

// dnfNeedsReboot asks needs-restarting (dnf-utils) whether a restart is
// needed. known is false when the tool is missing or gave no clear answer;
// then no automatic restart happens.
func dnfNeedsReboot(ctx context.Context) (reboot, known bool) {
	if !have("needs-restarting") {
		return false, false
	}
	nctx, cancel := context.WithTimeout(ctx, needsRestartingMax)
	defer cancel()
	out, code, err := runOut(nctx, "needs-restarting", "-r")
	reboot, known = needsRestartingVerdict(code, out, err)
	if known {
		dnfReboot.Store(reboot)
	}
	return reboot, known
}

func patchInstall(ctx context.Context, ids []string) (*PatchInstallResult, error) {
	for _, id := range ids {
		if !proto.ValidUpdateID(id) || strings.HasPrefix(id, "-") {
			return nil, errors.New("bad package name")
		}
	}
	var out string
	var kept []string // on hold
	var code int
	var err error
	dnf := false
	switch {
	case have("apt-get"):
		if ids, kept = withoutHeld(ids, aptHeld(ctx)); len(ids) == 0 {
			return nil, errors.New("on hold on this computer (apt-mark hold), not updated: " + strings.Join(kept, ", "))
		}
		args := append([]string{"install", "--only-upgrade", "-y", "-q", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "--"}, ids...)
		if dpkgUnfinished(ctx) {
			fctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
			_ = finishDpkg(fctx) // apt says what is wrong when this did not help
			cancel()
		}
		_ = keepFromNeedrestart() // without it the updates work too
		out, code, err = runPkg(ctx, "apt-get", args...)
		if ctx.Err() != nil { // stopped half-way: leave a working package database
			fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Minute)
			if ferr := finishDpkg(fctx); ferr != nil {
				out += "\nthe package database could not be put in order (dpkg --configure -a): " + ferr.Error()
			}
			cancel()
		}
	case have("dnf"):
		dnf = true
		out, code, err = runPkg(ctx, "dnf", append([]string{"-y", "upgrade", "--"}, ids...)...)
	default:
		return nil, errors.New("no supported package manager (apt or dnf)")
	}
	if err != nil {
		return nil, err
	}
	res := &PatchInstallResult{Result: 2}
	if dnf {
		// /var/run/reboot-required is Debian's; dnf systems ask needs-restarting.
		var known bool
		if res.RebootRequired, known = dnfNeedsReboot(ctx); !known {
			res.Note = "cannot tell whether a restart is needed (needs-restarting from dnf-utils is missing or gave no answer), so the computer is not restarted automatically"
		}
	} else {
		res.RebootRequired = rebootRequired()
	}
	result := 2
	if code != 0 {
		res.Result, result = 4, 4
	}
	for _, id := range ids {
		res.Results = append(res.Results, proto.PatchResult{ID: id, Title: id, Result: result})
	}
	for _, id := range kept {
		res.Results = append(res.Results, proto.PatchResult{ID: id, Title: id + " (not updated: on hold, apt-mark hold)", Result: 4})
	}
	if code != 0 && ctx.Err() != nil {
		// killed: stopped from the console or over the time limit
		return res, fmt.Errorf("the package manager was stopped before it finished: %s", lastLines(out, 4))
	}
	if code != 0 {
		return res, fmt.Errorf("the package manager ended with code %d: %s", code, lastLines(out, 4))
	}
	return res, nil
}

// scheduleRestart restarts Linux after d with a wall message.
func scheduleRestart(d time.Duration, msg string) error {
	out, err := exec.Command("shutdown", "-r", "+"+strconv.Itoa(max(1, int(d.Minutes()))), msg).CombinedOutput() // #nosec G204 -- fixed command and text
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

package helper

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/legacy"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/update"
)

// update installs a newer signed release: download and verify the package,
// back up the database and the current program, install, and check that
// the console comes back. If it does not, the old program and the
// database backup are put back.
func (h *Helper) update(ctx context.Context, req Request, res Result) Result {
	fail := func(format string, args ...any) Result {
		res.Status, res.Message = "failed", fmt.Sprintf(format, args...)
		return res
	}
	installed := h.installedVersion(ctx)
	if !update.Newer(req.Version, installed) {
		return fail("version %s is not newer than the installed %s", req.Version, installed)
	}
	env := h.env()
	// The console names a channel, never a location: only the two fixed
	// release locations (or the administrator's own in server.env).
	source := legacy.Lookup(env, "UPDATE_SOURCE")
	if source == "" {
		source = update.ChannelSource(req.Channel)
	}
	hc := &http.Client{Timeout: 10 * time.Minute}
	m, _, _, err := update.Fetch(ctx, hc, source, req.Version)
	if err != nil {
		return fail("%v", err)
	}
	if m.Version != req.Version {
		return fail("the release is %s, not %s", m.Version, req.Version)
	}
	format := "rpm"
	if _, err := os.Stat(h.path("/usr/bin/dpkg")); err == nil {
		format = "deb"
	}
	f := m.Find("server", format, "linux-"+runtime.GOARCH)
	if f == nil {
		return fail("the release has no %s package for linux-%s", format, runtime.GOARCH)
	}
	pkgDir := filepath.Join(h.CacheDir, "packages")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		return fail("%v", err)
	}
	pkg := filepath.Join(pkgDir, f.Name)
	h.logf("downloading %s", f.Name)
	if err := update.Download(ctx, hc, source, req.Version, *f, pkg); err != nil {
		return fail("%v", err)
	}
	// Backups for a rollback.
	bdir := filepath.Join(h.CacheDir, "backups")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return fail("%v", err)
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	dump := filepath.Join(bdir, "rmmzit-"+installed+"-"+stamp+".dump")
	h.logf("backing up the database to %s", dump)
	dumpFn, restoreFn := h.dumpDB, h.restoreDB
	if h.Dump != nil {
		dumpFn, restoreFn = h.Dump, h.Restore
	}
	// Room first: earlier tries may have filled the disk.
	h.prune(bdir)
	pruneExcept(pkgDir, f.Name)
	if err := dumpFn(ctx, legacy.Lookup(env, "DB"), dump); err != nil {
		_ = os.Remove(dump) // a part of a dump is no use and takes the space
		return fail("database backup failed, nothing was changed: %v", err)
	}
	prevBin := filepath.Join(bdir, "rmmzit-server-"+installed)
	if err := copyFile(h.path(h.Binary), prevBin, 0o700); err != nil {
		return fail("cannot keep the current program, nothing was changed: %v", err)
	}
	h.prune(bdir)
	if format == "deb" {
		// An installation that was stopped half-way (also by someone else)
		// makes apt refuse everything until dpkg has finished it.
		if out, err := h.Run(ctx, "dpkg", "--audit"); err == nil && len(strings.TrimSpace(string(out))) > 0 {
			h.logf("finishing an interrupted package installation first")
			cctx, ccancel := context.WithTimeout(ctx, 5*time.Minute)
			_, err := h.Run(cctx, "env", "DEBIAN_FRONTEND=noninteractive", noNeedrestart, "dpkg", "--configure", "-a")
			ccancel()
			if err != nil {
				return fail("an earlier package installation was interrupted and cannot be finished (dpkg --configure -a: %v); nothing was changed", err)
			}
		}
	}
	h.logf("installing %s", f.Name)
	// The installation has its own limit: a package script that hangs must
	// not leave the rollback without time.
	ictx, icancel := context.WithTimeoutCause(ctx, h.installTimeout(), errInstallTimeout)
	defer icancel()
	var ierr error
	if format == "deb" {
		// --reinstall: also when this version is already registered (an
		// earlier attempt that was rolled back put only the old program back).
		_, ierr = h.Run(ictx, "env", "DEBIAN_FRONTEND=noninteractive", noNeedrestart, "apt-get", "install", "-y", "-q", "-o", "DPkg::Lock::Timeout=300", "--allow-downgrades", "--reinstall", pkg)
	} else {
		_, ierr = h.Run(ictx, "dnf", "install", "-y", "-q", pkg)
		// dnf does nothing when this version is already registered: install
		// it again.
		if ierr == nil && h.installedVersion(ictx) != req.Version {
			_, ierr = h.Run(ictx, "dnf", "reinstall", "-y", "-q", pkg)
		}
	}
	// The start error is read from the journal since this restart: earlier
	// lines come from the old console (and may hold text from clients).
	var restartAt time.Time
	if ierr == nil {
		restartAt = time.Now()
		_, ierr = h.Run(ictx, "systemctl", "restart", "rmmzit-server")
	}
	if ierr == nil {
		ierr = h.healthy(ctx, req.Version, restartAt)
	}
	if ierr == nil {
		res.Status, res.Message = "done", "RMMZit "+req.Version+" is installed"
		return res
	}
	// Roll back: the previous program and the database as it was. It runs
	// to the end even when the request's context is gone (stop signal).
	h.logf("update failed (%v); rolling back to %s", ierr, installed)
	// Each step has its own time, so a slow one cannot leave the database
	// restore without time (it would stop after DROP OWNED).
	base := context.WithoutCancel(ctx)
	step := func(d time.Duration, name string, args ...string) error {
		sctx, cancel := context.WithTimeout(base, d)
		defer cancel()
		_, err := h.Run(sctx, name, args...)
		return err
	}
	_ = step(2*time.Minute, "systemctl", "stop", "rmmzit-server")
	rb := []string{}
	// The database first, the program after it: when the computer stops in
	// between, the new program brings the old database up to date again. The
	// old program must never start on the database of the new one.
	dctx, dcancel := context.WithTimeout(base, rollbackRestoreTime)
	if err := restoreFn(dctx, legacy.Lookup(env, "DB"), dump); err != nil {
		rb = append(rb, "database: "+err.Error())
	}
	dcancel()
	if err := copyFile(prevBin, h.path(h.Binary), 0o755); err != nil {
		rb = append(rb, "program: "+err.Error())
	}
	_ = step(2*time.Minute, "systemctl", "start", "rmmzit-server")
	if format == "deb" && ictx.Err() != nil {
		// dpkg was stopped half-way: let it finish (after the old version
		// is back), or every later apt run, OS updates too, refuses until
		// someone does it by hand.
		if err := step(5*time.Minute, "env", "DEBIAN_FRONTEND=noninteractive", noNeedrestart, "dpkg", "--configure", "-a"); err != nil {
			h.logf("rollback: dpkg --configure -a: %v", err)
		}
	}
	res.Status, res.RolledBack = "rolled-back", !restartAt.IsZero()
	res.Message = fmt.Sprintf("the update to %s failed (%v); version %s is running again", req.Version, ierr, installed)
	if len(rb) > 0 {
		res.Status = "failed"
		res.Message += "; the rollback was incomplete: " + strings.Join(rb, "; ")
	}
	return res
}

// noNeedrestart keeps needrestart (Ubuntu) out of the installation of our own
// package: it could restart the console or this helper in the middle of it.
const noNeedrestart = "NEEDRESTART_SUSPEND=1"

func (h *Helper) installedVersion(ctx context.Context) string {
	out, err := h.Run(ctx, h.path(h.Binary), "-version")
	if err != nil {
		return "0.0.0"
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return "0.0.0"
	}
	return f[len(f)-1]
}

// env reads the console's configuration file (KEY=value lines).
func (h *Helper) env() map[string]string {
	out := map[string]string{}
	f, err := os.Open(h.path(h.EnvFile)) // #nosec G304 -- the console's configuration
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// pgEnv turns a postgres:// URL into libpq variables, so the password is
// not on a command line (other users can read those).
func pgEnv(dbURL string) ([]string, error) {
	u, err := url.Parse(dbURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("RMMZIT_DB is not a postgres:// URL")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host, port = u.Host, "5432"
	}
	pass, _ := u.User.Password()
	env := []string{"PGHOST=" + host, "PGPORT=" + port, "PGUSER=" + u.User.Username(), "PGPASSWORD=" + pass,
		"PGDATABASE=" + strings.TrimPrefix(u.Path, "/"), "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if m := u.Query().Get("sslmode"); m != "" {
		env = append(env, "PGSSLMODE="+m)
	}
	return env, nil
}

func (h *Helper) dumpDB(ctx context.Context, dbURL, path string) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "pg_dump", "-Fc", "-f", path) // #nosec G204 -- fixed program, our own path
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_dump: %v: %s", err, lastLines(string(out), 3))
	}
	return os.Chmod(path, 0o600)
}

func (h *Helper) restoreDB(ctx context.Context, dbURL, path string) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	var db string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PGDATABASE="); ok {
			db = v
		}
	}
	// First everything the console's database user owns goes, also tables
	// that migrations of the newer version added (pg_restore --clean drops
	// only what is in the dump, and the next update would then fail on
	// them); then the dump goes back as it was.
	drop := exec.CommandContext(ctx, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-d", db, "-c", "DROP OWNED BY CURRENT_USER") // #nosec G204 -- fixed program and statement
	drop.Env = env
	args := []string{"--no-owner", "-d", db, path}
	if out, err := drop.CombinedOutput(); err != nil {
		// Not possible here: fall back to dropping what the dump holds.
		h.logf("rollback: DROP OWNED failed (%v: %s), restoring with --clean", err, lastLines(string(out), 2))
		args = append([]string{"--clean", "--if-exists"}, args...)
	}
	cmd := exec.CommandContext(ctx, "pg_restore", args...) // #nosec G204 -- fixed program, our own path
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_restore: %v: %s", err, lastLines(string(out), 3))
	}
	// What waited in the dump may have run while the update was tried. The
	// database is back either way, so an error here is only logged.
	after := exec.CommandContext(ctx, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-d", db, "-c", store.AfterRollbackSQL) // #nosec G204 -- fixed program and statement
	after.Env = env
	if out, err := after.CombinedOutput(); err != nil {
		h.logf("rollback: cancelling the work that waited: %v: %s", err, lastLines(string(out), 3))
	}
	return nil
}

// pruneExcept removes the packages of earlier updates.
func pruneExcept(dir, keep string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if e.Type().IsRegular() && e.Name() != keep {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// prune keeps the three newest database backups and programs.
func (h *Helper) prune(dir string) {
	for _, prefix := range []string{"rmmzit-server-", "rmmzit-"} {
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			n := e.Name()
			isProg := strings.HasPrefix(n, "rmmzit-server-")
			if strings.HasPrefix(n, prefix) && isProg == (prefix == "rmmzit-server-") {
				names = append(names, n)
			}
		}
		sort.Slice(names, func(i, j int) bool {
			a, _ := os.Stat(filepath.Join(dir, names[i]))
			b, _ := os.Stat(filepath.Join(dir, names[j]))
			return a != nil && b != nil && a.ModTime().After(b.ModTime())
		})
		for i, n := range names {
			if i >= 3 {
				_ = os.Remove(filepath.Join(dir, n))
			}
		}
	}
}

// healthy waits until the console of the new version answers (since: when
// it was restarted).
func (h *Helper) healthy(ctx context.Context, version string, since time.Time) error {
	if h.Healthy != nil {
		return h.Healthy(ctx)
	}
	// Migrations of a large database can take a while before the console
	// answers.
	wait := 5 * time.Minute
	if h.healthWait > 0 {
		wait = h.healthWait
	}
	poll := min(2*time.Second, wait/5)
	deadline := time.Now().Add(wait)
	var last error
	for time.Now().Before(deadline) {
		var info ServerInfo
		// The console user writes server.json: read it with the same care
		// as a request (no link, no pipe, small).
		if b, err := readConsoleFile(filepath.Join(h.dir(), ServerFile), ServerFile); err == nil && json.Unmarshal(b, &info) == nil && info.Version == version {
			if last = ConsoleAnswers(ctx, info.MgmtListen); last == nil {
				return nil
			}
		} else {
			last = errNotStarted
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(poll):
		}
	}
	if errors.Is(last, errNotStarted) {
		// Say why: the server's own start error (a refused flag, a broken
		// configuration) from its journal since the restart.
		if cause := h.startError(ctx, since); cause != "" {
			last = fmt.Errorf("%w: %s", errNotStarted, cause)
		}
	}
	return fmt.Errorf("the console did not come back: %v", last)
}

// LoopbackListen is the extra address on this machine itself for a console
// bound to one address ("" when it is not needed).
func LoopbackListen(mgmt string) string {
	host, port, err := net.SplitHostPort(mgmt)
	if err != nil {
		return ""
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.IsUnspecified() || a.Unmap().IsLoopback() {
		return ""
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// consoleAddrs are the addresses to ask a console that listens on mgmt:
// first the one it is bound to (its allow-list may refuse this machine),
// then this machine's own.
func consoleAddrs(mgmt string) []string {
	host, port, err := net.SplitHostPort(mgmt)
	if err != nil {
		return nil
	}
	var out []string
	if a, err := netip.ParseAddr(host); err == nil && !a.IsUnspecified() {
		out = append(out, net.JoinHostPort(host, port))
	}
	for _, h := range []string{"127.0.0.1", "::1"} {
		if x := net.JoinHostPort(h, port); !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// ConsoleAnswers checks that the console listening on mgmt shows its
// sign-in page.
func ConsoleAnswers(ctx context.Context, mgmt string) error {
	tr := &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}} // #nosec G402 -- the local console, only checked for an answer
	hc := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	var first error
	for _, addr := range consoleAddrs(mgmt) {
		u := url.URL{Scheme: "https", Host: addr, Path: "/login"}
		if h, p, err := net.SplitHostPort(addr); err == nil && strings.Contains(h, "%") {
			u.Host = net.JoinHostPort(h, p) // a zone; String escapes it
		}
		err := func() error {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if err != nil {
				return err
			}
			resp, err := hc.Do(req) // #nosec G704 -- an address of this machine
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("the console answered HTTP %d", resp.StatusCode)
			}
			return nil
		}()
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	if first == nil {
		first = fmt.Errorf("bad console address %q", mgmt)
	}
	return first
}

var errNotStarted = errors.New("the new version did not start")

// startError returns the last error lines the console logged since its
// restart, as one short line ("" when there are none or journalctl is
// missing, e.g. in a container).
func (h *Helper) startError(ctx context.Context, since time.Time) string {
	jctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()
	out, err := h.Run(jctx, "journalctl", "-u", "rmmzit-server", "--since", fmt.Sprintf("@%d", since.Unix()), "--no-pager", "-q", "-o", "cat", "-n", "500")
	if err != nil {
		return ""
	}
	return lastErrors(string(out))
}

// errLevel is a log line of level ERROR (slog text: "time=… level=ERROR …").
var errLevel = regexp.MustCompile(`^(?:time=\S+ )?level=ERROR(?: |$)`)

// lastErrors picks the last distinct error lines of a journal ("error:"
// from the console's start, level=ERROR from its log; else the last few
// lines), as one line of at most 300 characters.
func lastErrors(journal string) string {
	var all, errs []string
	for _, l := range strings.Split(journal, "\n") {
		l = strings.Join(strings.FieldsFunc(l, func(r rune) bool { return r < 0x20 || r == 0x7f || r == ' ' }), " ")
		if l == "" {
			continue
		}
		all = append(all, l)
		if strings.HasPrefix(l, "error:") || errLevel.MatchString(l) {
			errs = append(errs, l)
		}
	}
	pick := errs
	if len(pick) == 0 {
		pick = all
	}
	// systemd restarts the console every few seconds: the same error comes
	// many times. Keep the last two different ones, oldest first.
	var keep []string
	for i := len(pick) - 1; i >= 0 && len(keep) < 2; i-- {
		if !slices.Contains(keep, pick[i]) {
			keep = append([]string{pick[i]}, keep...)
		}
	}
	s := strings.Join(keep, " | ")
	if r := []rune(s); len(r) > 300 {
		s = string(r[:297]) + "..."
	}
	return s
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- fixed paths
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) // #nosec G302 G304 -- fixed paths, a program
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// errInstallTimeout is the cause when the installation took too long.
var errInstallTimeout = errors.New("the package installation did not finish in time")

// installTimeout is how long installing the package and restarting the
// console may take (tests shorten it).
func (h *Helper) installTimeout() time.Duration {
	if h.InstallTimeout > 0 {
		return h.InstallTimeout
	}
	return 15 * time.Minute
}

// rollbackRestoreTime is how long the database restore of a rollback may
// take (the helper unit's TimeoutStopSec leaves room for it).
const rollbackRestoreTime = 30 * time.Minute

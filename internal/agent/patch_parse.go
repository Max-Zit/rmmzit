package agent

import "strings"

// Pure helpers for the Linux update code, kept free of build tags so the
// tests run on every OS.

// dnfUpdate is one line of `dnf check-update`.
type dnfUpdate struct {
	Name, Arch, Version, Repo string
}

// parseDnfCheckUpdate reads the output of `dnf -q check-update` (dnf4 and
// dnf5 print the same three columns: name.arch, version, repository). It
// stops at the "Obsoleting Packages" section (its lines repeat packages or
// name installed ones), joins a long name that dnf put alone on a line with
// the version and repository on the next line, skips installed packages
// (repository "@...") and lists every name.arch once. Other lines are ignored.
func parseDnfCheckUpdate(out string) []dnfUpdate {
	var list []dnfUpdate
	seen := map[string]bool{}
	pending := "" // a long name.arch waiting for its version and repository
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(l)), "obsoleting packages") {
			break
		}
		f := strings.Fields(l)
		indented := l != "" && (l[0] == ' ' || l[0] == '\t')
		switch {
		case pending != "" && indented && len(f) == 2:
			f = append([]string{pending}, f...)
		case indented:
			f = nil // an obsoleted package or something else we do not know
		case len(f) == 1:
			pending = f[0]
			continue
		}
		pending = ""
		if len(f) != 3 || strings.HasPrefix(f[2], "@") {
			continue
		}
		dot := strings.LastIndex(f[0], ".")
		if dot <= 0 || dot == len(f[0])-1 || seen[f[0]] {
			continue
		}
		seen[f[0]] = true
		list = append(list, dnfUpdate{Name: f[0][:dot], Arch: f[0][dot+1:], Version: f[1], Repo: f[2]})
	}
	return list
}

// parseHeld reads "apt-mark showhold": one package a line, some with their
// architecture (name:arch).
func parseHeld(out string) map[string]bool {
	held := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if name, _, _ := strings.Cut(l, ":"); name != "" && !strings.Contains(l, " ") { // (not a message)
			held[name] = true
		}
	}
	return held
}

// withoutHeld splits packages into those to update and those on hold.
func withoutHeld(ids []string, held map[string]bool) (todo, kept []string) {
	for _, id := range ids {
		if held[id] {
			kept = append(kept, id)
		} else {
			todo = append(todo, id)
		}
	}
	return todo, kept
}

// needsRestartingVerdict reads the result of `needs-restarting -r`: exit
// code 0 means no restart is needed. Exit code 1 means a restart is needed
// only when the tool says so ("Reboot is required", LANG=C is forced): dnf
// and Python errors end with code 1 too. Anything else (the tool failed,
// was killed after the time limit, code 1 without that line) counts as
// unknown, so no automatic restart happens.
func needsRestartingVerdict(code int, out string, err error) (reboot, known bool) {
	if err != nil {
		return false, false
	}
	switch {
	case code == 0:
		return false, true
	case code == 1 && strings.Contains(out, "Reboot is required"):
		return true, true
	}
	return false, false
}

// statfsBytes turns statfs counts into bytes: the block counts are in
// fragment size units (f_frsize); old kernels report 0 there, then the
// block size is used.
func statfsBytes(blocks, avail, frsize, bsize uint64) (size, free uint64) {
	unit := frsize
	if unit == 0 {
		unit = bsize
	}
	return blocks * unit, avail * unit
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " / ")
}

// aptProblem reads the output of "apt-get update" (LANG=C): what went wrong
// ("" for nothing) and whether the package lists can be used. They can when
// at least one source answered; a broken third-party source must not hide
// the updates of the others.
func aptProblem(out string, code int) (problem string, usable bool) {
	answered, failed := 0, 0
	var msgs []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "Hit"), strings.HasPrefix(l, "Get:"), strings.HasPrefix(l, "Get "):
			answered++
		case strings.HasPrefix(l, "Err"):
			failed++
		case strings.HasPrefix(l, "E: "), strings.HasPrefix(l, "W: Failed to fetch"), strings.HasPrefix(l, "W: GPG error"):
			msgs = append(msgs, l)
		}
	}
	bad := false
	for _, m := range msgs {
		bad = bad || strings.Contains(m, "Failed to fetch")
	}
	if code == 0 && failed == 0 && !bad {
		return "", true
	}
	if len(msgs) > 3 {
		msgs = msgs[:3]
	}
	problem = strings.Join(msgs, " / ")
	if problem == "" {
		problem = lastLines(out, 3)
	}
	return problem, answered > 0
}

// dnfProblem finds the sources dnf left out ("" for none).
func dnfProblem(out string) string {
	var msgs []string
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimSpace(l)
		if strings.Contains(l, "ignoring this repo") || strings.HasPrefix(l, "Failed to download metadata") || strings.HasPrefix(l, "Error: Failed to download metadata") {
			msgs = append(msgs, l)
		}
	}
	if len(msgs) > 3 {
		msgs = msgs[:3]
	}
	return strings.Join(msgs, " / ")
}

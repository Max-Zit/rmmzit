// licenses writes THIRD_PARTY_LICENSES.md: every module linked into the
// given RMMZit programs with its license text, read from the Go module
// cache. It fails when a license is not known to be compatible with the
// AGPL-3.0, so a new dependency is checked before a release.
//
//	go run ./tools/licenses -out THIRD_PARTY_LICENSES.md dist/rmmzit-server-X-linux-amd64 dist/rmmzit-agent-X-windows-amd64.exe …
package main

import (
	"bytes"
	"debug/buildinfo"
	_ "embed"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

// kinds maps a phrase of the license text to its name; all are compatible
// with the AGPL-3.0.
var kinds = []struct{ phrase, name string }{
	{"Apache License", "Apache-2.0"},
	{"Mozilla Public License", "MPL-2.0"},
	{"Redistribution and use in source and binary forms", "BSD"},
	{"Permission is hereby granted, free of charge", "MIT"},
	{"Permission to use, copy, modify, and", "ISC"},
	{"public domain", "Public domain"},
}

// refusedPhrases mark licenses that are not free software or that limit
// selling or commercial use, also as a rider on a permissive license (a
// Business Source License that later changes to the Apache License, the
// Commons Clause on top of one). A text with one of them is never accepted.
var refusedPhrases = []string{
	"business source license", "busl-1", "server side public license", "server-side public license", "sspl",
	"commons clause", "right to sell the software", "elastic license", "functional source license",
	"polyform", "fair source", "confluent community license", "sustainable use license",
	"non-commercial", "noncommercial", "shall be used for good, not evil",
}

// mplGNU is the MPL 2.0 definition of "Secondary License", which names the
// GNU licenses without putting the code under them.
const mplGNU = "\"secondary license\" means either the gnu general public license, version 2.0, the gnu lesser general public license, version 2.1, the gnu affero general public license, version 3.0, or any later versions of those licenses."

// refused reports a text that must be checked by hand: a restriction, or a
// GNU license (also next to a permissive one: GPL-2.0-only code cannot ship
// with AGPL-3.0 code, and a dual license needs a choice written down).
func refused(text string) bool {
	t := strings.ToLower(strings.Join(strings.Fields(text), " "))
	for _, p := range refusedPhrases {
		if strings.Contains(t, p) {
			return true
		}
	}
	t = strings.ReplaceAll(t, mplGNU, "")
	return strings.Contains(t, "general public license") || strings.Contains(t, "gpl")
}

func detect(text string) string {
	if refused(text) {
		return ""
	}
	for _, k := range kinds {
		if strings.Contains(text, k.phrase) {
			if k.name == "BSD" && strings.Contains(text, "Neither the name") {
				return "BSD-3-Clause"
			}
			if k.name == "BSD" {
				return "BSD-2-Clause"
			}
			return k.name
		}
	}
	return ""
}

// licenseText finds the license file of a module directory.
func licenseText(dir string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		n := strings.ToUpper(e.Name())
		if !e.IsDir() && (strings.HasPrefix(n, "LICENSE") || strings.HasPrefix(n, "LICENCE") || strings.HasPrefix(n, "COPYING")) {
			b, err := os.ReadFile(filepath.Join(dir, e.Name())) // #nosec G304 -- module cache
			return string(b), err
		}
	}
	// Some modules state it in the README only.
	for _, name := range []string{"README.md", "README"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err == nil { // #nosec G304 -- module cache
			return string(b), nil
		}
	}
	return "", fmt.Errorf("no license file in %s", dir)
}

// lucideLicense is the license of the Lucide icons (with the Feather part),
// which the console's and the agent window's icons follow.
//
//go:embed notices/lucide.txt
var lucideLicense string

// extraNotices returns what a module asks to be passed on besides its
// license: its NOTICE file (Apache-2.0 §4d) and the licenses of files it
// carries from others (the WebView2 SDK's loader DLL).
func extraNotices(path, dir string) string {
	var b strings.Builder
	for _, name := range []string{"NOTICE", "NOTICE.txt", "NOTICE.md"} {
		if t, err := os.ReadFile(filepath.Join(dir, name)); err == nil { // #nosec G304 -- module cache
			fmt.Fprintf(&b, "NOTICE of %s:\n\n```\n%s\n```\n\n", path, strings.TrimSpace(string(t)))
			break
		}
	}
	if path == "github.com/jchv/go-webview2" {
		if t, err := os.ReadFile(filepath.Join(dir, "webviewloader", "sdk", "LICENSE.txt")); err == nil { // #nosec G304 -- module cache
			fmt.Fprintf(&b, "WebView2Loader.dll (Microsoft WebView2 SDK), carried by %s:\n\n```\n%s\n```\n\n", path, strings.TrimSpace(string(t)))
		}
	}
	return b.String()
}

func modCache() string { return goEnv("GOMODCACHE") }

func goEnv(name string) string {
	out, err := exec.Command("go", "env", name).Output() // #nosec G204 -- fixed command
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	return strings.TrimSpace(string(out))
}

// escapePath applies the module cache case encoding (!x for X).
func escapePath(p string) string {
	var b strings.Builder
	for _, r := range p {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + 'a' - 'A')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func main() {
	out := flag.String("out", "THIRD_PARTY_LICENSES.md", "file to write")
	flag.Parse()
	if flag.NArg() == 0 {
		fmt.Fprintln(os.Stderr, "usage: licenses -out FILE BINARY…")
		os.Exit(2)
	}
	mods := map[string]string{}
	goVersion := ""
	for _, bin := range flag.Args() {
		bi, err := buildinfo.ReadFile(bin)
		if err != nil {
			fmt.Fprintln(os.Stderr, bin+":", err)
			os.Exit(1)
		}
		goVersion = bi.GoVersion
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			mods[d.Path] = d.Version
		}
	}
	paths := make([]string, 0, len(mods))
	for p := range mods {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	cache := modCache()
	var b bytes.Buffer
	b.WriteString("# Third-party licenses\n\nRMMZit is licensed under the GNU Affero General Public License v3.0 (see LICENSE).\n")
	b.WriteString("Its programs contain the following components under their own licenses, all compatible with the AGPL-3.0.\n\n")
	b.WriteString("| Component | Version | License |\n|---|---|---|\n")
	b.WriteString("| Go standard library and runtime | " + goVersion + " | BSD-3-Clause |\n")
	type entry struct{ path, version, kind, text, notice string }
	var list []entry
	failed := false
	for _, p := range paths {
		dir := filepath.Join(cache, escapePath(p)+"@"+mods[p])
		text, err := licenseText(dir)
		kind := detect(text)
		if err != nil || kind == "" {
			fmt.Fprintf(os.Stderr, "%s %s: license not recognized (%v); check it by hand\n", p, mods[p], err)
			failed = true
			continue
		}
		list = append(list, entry{p, mods[p], kind, text, extraNotices(p, dir)})
		fmt.Fprintf(&b, "| %s | %s | %s |\n", p, mods[p], kind)
	}
	inner, files := linkedParts(mods)
	for _, f := range inFile {
		if !files[filepath.Join(cache, escapePath(f.mod)+"@"+mods[f.mod], filepath.FromSlash(f.file))] {
			fmt.Fprintf(os.Stderr, "%s/%s is no longer built into the programs: check it and update inFile\n", f.mod, f.file)
			failed = true
		}
	}
	b.WriteString("\nOther components:\n\n")
	b.WriteString("- PostgreSQL (PostgreSQL License) is the database; with the development option `--dev-embedded-db` the server downloads PostgreSQL binaries (Zonky embedded-postgres-binaries, Apache-2.0) and runs them.\n")
	b.WriteString("- The Windows installer is built with WiX Toolset 5.0.2 (MS-RL) and carries unmodified WiX parts: the WixUI standard dialogs, their texts and icons (the banner and the side picture are RMMZit's own), and the custom-action library of the Util extension (closing the tray program and setting the service's recovery during the installation). The installed agent does not use WiX. See \"WiX Toolset\" below.\n")
	b.WriteString("- The agent's window loads the Microsoft Edge WebView2 runtime through WebView2Loader.dll of the Microsoft WebView2 SDK (BSD-3-Clause), which github.com/jchv/go-webview2 carries; its license follows that module's.\n")
	b.WriteString("- Many icons of the console and of the agent's window are drawn after Lucide (ISC), some of which come from Feather (MIT); see \"Icons\" below.\n\n")
	goroot := goEnv("GOROOT")
	if t, err := os.ReadFile(filepath.Join(goroot, "LICENSE")); err == nil { // #nosec G304 -- Go installation
		b.WriteString("## Go standard library and runtime\n\n```\n" + strings.TrimSpace(string(t)) + "\n```\n\n")
	}
	for _, e := range list {
		fmt.Fprintf(&b, "## %s %s (%s)\n\n```\n%s\n```\n\n", e.path, e.version, e.kind, strings.TrimSpace(e.text))
		b.WriteString(e.notice)
	}
	// License files inside modules, between a linked package and the
	// module root (code a module carries from another project).
	for _, n := range inner {
		t, err := os.ReadFile(n.file) // #nosec G304 -- module cache
		kind := detect(string(t))
		if err != nil || kind == "" {
			fmt.Fprintf(os.Stderr, "%s/%s: license not recognized (%v); check it by hand\n", n.mod, n.rel, err)
			failed = true
			continue
		}
		fmt.Fprintf(&b, "## %s %s, %s (%s)\n\n```\n%s\n```\n\n", n.mod, mods[n.mod], n.rel, kind, strings.TrimSpace(string(t)))
	}
	// Notices written into single source files instead of a license file.
	for _, f := range inFile {
		src, _ := os.ReadFile(filepath.Join(cache, escapePath(f.mod)+"@"+mods[f.mod], filepath.FromSlash(f.file))) // #nosec G304 -- module cache
		text := fileNotice(string(src))
		if text == "" || detect(text) == "" {
			fmt.Fprintf(os.Stderr, "%s/%s: no recognized notice in the file any more; check it by hand\n", f.mod, f.file)
			failed = true
			continue
		}
		fmt.Fprintf(&b, "## %s %s, file %s (%s)\n\n%s\n\n```\n%s\n```\n\n", f.mod, mods[f.mod], f.file, detect(text), f.about, text)
	}
	b.WriteString("## Icons: Lucide (ISC) and Feather (MIT)\n\n```\n" + strings.TrimSpace(lucideLicense) + "\n```\n\n")
	b.WriteString("## WiX Toolset 5.0.2 (MS-RL), in the Windows agent installer only\n\n" + wixParts + "\n\n```\n" + strings.TrimSpace(msrlLicense) + "\n```\n")
	// LF everywhere (some license files have CRLF), so CI can compare it
	// with the committed file.
	if err := os.WriteFile(*out, bytes.ReplaceAll(b.Bytes(), []byte("\r\n"), []byte("\n")), 0o644); err != nil { // #nosec G306 -- a public document
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("%s: %d modules\n", *out, len(list))
	if failed {
		os.Exit(1)
	}
}

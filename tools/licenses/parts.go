package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

//go:embed notices/ms-rl.txt
var msrlLicense string

// wixParts names what of WiX the agent MSI carries (packaging/windows/
// agent.wxs with the UI and Util extensions of build-msi.ps1). The MS-RL
// asks for its text and the source of these files.
const wixParts = `The agent installer (rmmzit-agent-*.msi) is built with WiX Toolset 5.0.2 and carries these WiX parts, unmodified: from WixToolset.UI.wixext the standard dialogs (progress, files in use, disk space, error, cancel and closing pages), their texts and the information, warning and folder icons; from WixToolset.Util.wixext the custom-action library Wix4UtilCA (closes the tray program, sets the recovery options of the service). The RMMZit programs contain no WiX code; the other packages carry no WiX parts. Copyright (c) .NET Foundation and contributors. Source code: https://github.com/wixtoolset/wix/tree/v5.0.2 (dialogs in src/ext/UI, custom actions in src/ext/Util).`

// inFile lists notices written at the top of single source files of linked
// modules, which the module's own license file does not cover. The notice is
// copied from the file each run; a file that is no longer linked fails.
var inFile = []struct{ mod, file, about string }{
	{"github.com/lib/pq", "scram/scram.go", "SCRAM sign-in of the PostgreSQL driver (the server, through embedded-postgres); lib/pq itself is MIT."},
	{"github.com/jchv/go-webview2", "pkg/edge/guid.go", "Adapted from go-ole, as the file says (the Windows tray program)."},
}

// targets are the builds of the release programs (tools/release/build.sh).
var targets = []struct{ goos, goarch, pkg string }{
	{"linux", "amd64", "./cmd/rmmzit-server"}, {"windows", "amd64", "./cmd/rmmzit-server"},
	{"windows", "amd64", "./cmd/rmmzit-agent"}, {"linux", "amd64", "./cmd/rmmzit-agent"}, {"linux", "arm64", "./cmd/rmmzit-agent"},
	{"windows", "amd64", "./cmd/rmmzit-tray"},
}

type innerLicense struct{ mod, rel, file string }

// linkedParts lists the packages built into the release programs: license
// files between a linked package (or a folder it embeds from) and its
// module root, and every linked Go file.
func linkedParts(mods map[string]string) ([]innerLicense, map[string]bool) {
	inner := map[string]innerLicense{}
	files := map[string]bool{}
	for _, t := range targets {
		cmd := exec.Command("go", "list", "-deps", "-json=Dir,Module,GoFiles,EmbedFiles", t.pkg) // #nosec G204 -- fixed packages
		cmd.Env = append(os.Environ(), "GOOS="+t.goos, "GOARCH="+t.goarch, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			fmt.Fprintln(os.Stderr, "go list", t.goos, t.pkg+":", err)
			os.Exit(1)
		}
		dec := json.NewDecoder(bytes.NewReader(out))
		for dec.More() {
			var p struct {
				Dir                 string
				Module              *struct{ Path, Dir string }
				GoFiles, EmbedFiles []string
			}
			if err := dec.Decode(&p); err != nil {
				fmt.Fprintln(os.Stderr, "go list:", err)
				os.Exit(1)
			}
			if p.Module == nil || p.Module.Dir == "" || mods[p.Module.Path] == "" {
				continue
			}
			for _, f := range p.GoFiles {
				files[filepath.Join(p.Dir, f)] = true
			}
			dirs := below(p.Dir, p.Module.Dir)
			for _, e := range p.EmbedFiles {
				dirs = append(dirs, below(filepath.Join(p.Dir, filepath.Dir(e)), p.Module.Dir)...)
			}
			for _, d := range dirs {
				if f := licenseFile(d); f != "" {
					rel, _ := filepath.Rel(p.Module.Dir, f)
					inner[f] = innerLicense{p.Module.Path, filepath.ToSlash(rel), f}
				}
			}
		}
	}
	list := make([]innerLicense, 0, len(inner))
	for _, n := range inner {
		// go-webview2's loader DLL license is printed with the module.
		if n.mod == "github.com/jchv/go-webview2" && strings.HasPrefix(n.rel, "webviewloader/") {
			continue
		}
		list = append(list, n)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].mod+"/"+list[i].rel < list[j].mod+"/"+list[j].rel })
	return list, files
}

// below lists dir and its parents up to, not including, the module root.
func below(dir, root string) []string {
	root = filepath.Clean(root)
	var out []string
	for d := filepath.Clean(dir); strings.HasPrefix(d, root+string(filepath.Separator)); d = filepath.Dir(d) {
		out = append(out, d)
	}
	return out
}

// licenseFile is the license file of one folder ("" for none).
func licenseFile(dir string) string {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		n := strings.ToUpper(e.Name())
		if !e.IsDir() && (strings.HasPrefix(n, "LICENSE") || strings.HasPrefix(n, "LICENCE") || strings.HasPrefix(n, "COPYING")) {
			return filepath.Join(dir, e.Name())
		}
	}
	return ""
}

// fileNotice returns the license notice of a Go source file: its leading
// "//" comment, else the first /* */ block, when it names a copyright.
func fileNotice(src string) string {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	var lines []string
	for _, l := range strings.Split(src, "\n") {
		if !strings.HasPrefix(l, "//") {
			break
		}
		lines = append(lines, strings.TrimPrefix(strings.TrimPrefix(l, "//"), " "))
	}
	text := strings.TrimSpace(strings.Join(lines, "\n"))
	if !strings.Contains(strings.ToLower(text), "copyright") {
		text = ""
		if i := strings.Index(src, "/*"); i >= 0 {
			if j := strings.Index(src[i:], "*/"); j > 0 {
				text = strings.TrimSpace(src[i+2 : i+j])
			}
		}
	}
	if !strings.Contains(strings.ToLower(text), "copyright") {
		return ""
	}
	return text
}

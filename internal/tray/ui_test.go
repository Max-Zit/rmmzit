package tray

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The window script must not hide its own helpers (t, $, esc, …) behind a
// parameter or local name: ago(t) did that, so t("just now") threw inside
// render() and the window stayed half-updated while offline (#35).
func TestUIScriptNoShadowedHelpers(t *testing.T) {
	b, err := os.ReadFile("ui.html")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	i, j := strings.Index(src, "<script>"), strings.Index(src, "</script>")
	if i < 0 || j < i {
		t.Fatal("no script in ui.html")
	}
	script := src[i+len("<script>") : j]

	// Top-level names: declarations at the start of a line.
	globals := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^(?:const|let|var|function|async function)\s+([\w$]+)`).FindAllStringSubmatch(script, -1) {
		globals[m[1]] = true
	}
	for _, g := range []string{"t", "$", "esc", "ago", "render"} {
		if !globals[g] {
			t.Fatalf("helper %q not found; the test needs updating", g)
		}
	}

	ident := regexp.MustCompile(`[\w$]+`)
	var local []string
	// function f(a, b) / async function f(a)
	for _, m := range regexp.MustCompile(`function\s*[\w$]*\s*\(([^)]*)\)`).FindAllStringSubmatch(script, -1) {
		local = append(local, ident.FindAllString(m[1], -1)...)
	}
	// (a, b) => and a =>
	for _, m := range regexp.MustCompile(`\(([^()]*)\)\s*=>`).FindAllStringSubmatch(script, -1) {
		local = append(local, ident.FindAllString(m[1], -1)...)
	}
	for _, m := range regexp.MustCompile(`([\w$]+)\s*=>`).FindAllStringSubmatch(script, -1) {
		local = append(local, m[1])
	}
	// catch (e)
	for _, m := range regexp.MustCompile(`catch\s*\(([\w$]+)\)`).FindAllStringSubmatch(script, -1) {
		local = append(local, m[1])
	}
	// Indented (= inner) declarations.
	for _, m := range regexp.MustCompile(`(?m)^[ \t]+(?:const|let|var)\s+([\w$]+)`).FindAllStringSubmatch(script, -1) {
		local = append(local, m[1])
	}
	if len(local) == 0 {
		t.Fatal("no parameters found; the test needs updating")
	}
	for _, n := range local {
		if globals[n] {
			t.Errorf("ui.html: %q is a top-level name and is reused as a parameter or local", n)
		}
	}
}

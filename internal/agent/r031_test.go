package agent

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Findings of the check before 0.31.

// winget names its columns in the language of Windows.
func TestWingetTableLocalized(t *testing.T) {
	for lang, head := range map[string]string{
		"de": "Name          ID           Version  Verfügbar  Quelle",
		"fr": "Nom           ID           Version  Disponible Source",
		"ru": "Имя           ИД           Версия   Доступно   Источник",
	} {
		got := parseWingetTable("  -\r" + head + "\n---------------------------------------------------\n7-Zip (x64)   7zip.7zip    24.08    24.09      winget\nEditor        Some.Editor  1.0                 winget\n2 Aktualisierungen verfügbar.\n")
		if len(got) != 2 || got[0].ID != "7zip.7zip" || got[0].Version != "24.08" || got[0].Available != "24.09" || got[1].Available != "" {
			t.Errorf("%s: %+v", lang, got)
		}
	}
	// Wide characters take two places on the console.
	ja := parseWingetTable("名前            ID              バージョン 利用可能\n--------------------------------------------------\nサクラエディタ  sakura.editor   2.4.2      2.4.3\n7-Zip           7zip.7zip       24.09\n")
	if len(ja) != 2 || ja[0].Name != "サクラエディタ" || ja[0].ID != "sakura.editor" || ja[0].Version != "2.4.2" || ja[0].Available != "2.4.3" || ja[1].Version != "24.09" {
		t.Errorf("ja: %+v", ja)
	}
	got := parseWingetTable("Name     Id          Version  Match        Source\n-------------------------------------------------\nVLC      VideoLAN.VLC 3.0.21  Moniker: vlc2 winget\n")
	if len(got) != 1 || got[0].Version != "3.0.21" || got[0].Available != "" {
		t.Errorf("search: %+v", got)
	}
}

func TestHeldPackages(t *testing.T) {
	held := parseHeld("docker-ce\nlinux-image-amd64:amd64\n\nE: something went wrong\n")
	if !reflect.DeepEqual(held, map[string]bool{"docker-ce": true, "linux-image-amd64": true}) {
		t.Fatalf("%v", held)
	}
	todo, kept := withoutHeld([]string{"bash", "docker-ce", "curl"}, held)
	if !reflect.DeepEqual(todo, []string{"bash", "curl"}) || !reflect.DeepEqual(kept, []string{"docker-ce"}) {
		t.Fatalf("%v %v", todo, kept)
	}
}

// The blocking rules stand first: isolationActive looks for them there.
func TestIsolationBlocksFirst(t *testing.T) {
	rules := wfpRules(NetPolicy{Servers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:8444")}, DNS: []netip.Addr{netip.MustParseAddr("192.0.2.53")}}, true)
	for i, r := range rules {
		if r.Permit == (i < wfpBlocks) {
			t.Fatalf("rule %d %q: permit %v", i, r.Name, r.Permit)
		}
	}
}

func TestSweepRuns(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	keep := map[string]bool{"scripts/run-new.ps1": true, "scripts/mine.ps1": true, "packages/fresh": true}
	for name, k := range map[string]bool{"scripts/run-old.ps1": false, "scripts/run-new.ps1": true, "scripts/mine.ps1": true, "packages/dead": false, "packages/fresh": true} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !k || name == "scripts/mine.ps1" {
			if err := os.Chtimes(p, old, old); err != nil {
				t.Fatal(err)
			}
		}
	}
	sweepRuns(dir)
	for _, name := range []string{"scripts/run-old.ps1", "scripts/run-new.ps1", "scripts/mine.ps1", "packages/dead", "packages/fresh"} {
		_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
		if (err == nil) != keep[name] {
			t.Errorf("%s: %v", name, err)
		}
	}
}

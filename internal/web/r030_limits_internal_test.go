package web

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestLimitListing(t *testing.T) {
	ok := func(l proto.FSListing) bool { return limitListing(&l) == nil }
	if ok(proto.FSListing{}) || ok(proto.FSListing{Path: strings.Repeat("a", fsMaxPath+1)}) ||
		ok(proto.FSListing{Path: "/", Entries: []proto.FSEntry{{Name: strings.Repeat("a", fsMaxName+1)}}}) {
		t.Fatal("a bad list was taken")
	}
	l := proto.FSListing{Path: "/", Entries: make([]proto.FSEntry, fsMaxEntries+7)}
	l.Entries[0] = proto.FSEntry{Name: "a", Owner: strings.Repeat("š", fsMaxField), Target: "/b"}
	if err := limitListing(&l); err != nil || len(l.Entries) != fsMaxEntries || !l.Truncated {
		t.Fatal(err, len(l.Entries), l.Truncated)
	}
	if o := l.Entries[0].Owner; len(o) > fsMaxField+3 || strings.Contains(o, "\uFFFD") || l.Entries[0].Target != "/b" {
		t.Fatalf("owner %d bytes, target %q", len(o), l.Entries[0].Target)
	}
	if d := limitDrives(make([]proto.FSDrive, 1000)); len(d) != fsMaxDrives {
		t.Fatal(len(d))
	}
}

func TestCrumbsOfDeepPaths(t *testing.T) {
	for _, p := range []string{strings.Repeat("/a", 16000), `C:` + strings.Repeat(`\a`, 16000)} {
		if n := len(crumbs(p)); n < 50 || n > fsMaxCrumbs+1 {
			t.Fatalf("%d crumbs", n)
		}
	}
	if c := crumbs(`C:\Users\Ana`); len(c) != 3 || c[2].Path != `C:\Users\Ana` {
		t.Fatalf("%+v", c)
	}
}

// The list of skipped files stays small and says how many there were.
func TestZipSkippedList(t *testing.T) {
	var b bytes.Buffer
	j := &zipJob{zw: zip.NewWriter(&b)}
	for range zipMaxFailed + 25 {
		j.skip("x")
	}
	j.writeSkipped()
	_ = j.zw.Close()
	r, err := zip.NewReader(bytes.NewReader(b.Bytes()), int64(b.Len()))
	if err != nil || len(r.File) != 1 {
		t.Fatal(err)
	}
	f, _ := r.File[0].Open()
	out, _ := io.ReadAll(f)
	if !strings.HasSuffix(string(out), "… and 25 more\r\n") || strings.Count(string(out), "x\r\n") != zipMaxFailed {
		t.Fatalf("%d bytes, ends %q", len(out), out[len(out)-30:])
	}
}

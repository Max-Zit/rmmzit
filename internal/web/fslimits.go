package web

import (
	"context"
	"errors"
	"strconv"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
)

// What an agent says about its files is limited when it is read: a changed
// agent must not make the console build pages or archives without end.

const (
	fsMaxEntries = 5000  // as the agent sends at most
	fsMaxPath    = 32767 // the longest path of Windows
	fsMaxName    = 1024
	fsMaxField   = 1024 // owner, group, mode, target of a link
	fsMaxCrumbs  = 100
	fsMaxDrives  = 200
	zipMaxFailed = 5000 // lines of the list of skipped files
)

var errBadListing = errors.New("the agent sent a list that is not valid")

// listFolder asks an agent for a folder.
func (s *Server) listFolder(ctx context.Context, deviceID int64, issuer, path string) (proto.FSListing, error) {
	var l proto.FSListing
	if err := s.call(ctx, deviceID, issuer, proto.KindFSList, proto.FSPath{Path: path}, &l, fsTimeout); err != nil {
		return proto.FSListing{}, err
	}
	return l, limitListing(&l)
}

func limitListing(l *proto.FSListing) error {
	if l.Path == "" || len(l.Path) > fsMaxPath {
		return errBadListing
	}
	if len(l.Entries) > fsMaxEntries {
		l.Entries, l.Truncated = l.Entries[:fsMaxEntries:fsMaxEntries], true
	}
	for i := range l.Entries {
		e := &l.Entries[i]
		if len(e.Name) > fsMaxName {
			return errBadListing // a cut name would be another file
		}
		for _, f := range []*string{&e.Mode, &e.Owner, &e.Group, &e.Attrs} {
			*f = cutText(*f, fsMaxField)
		}
		e.Target = cutText(e.Target, fsMaxField)
	}
	return nil
}

func limitDrives(d []proto.FSDrive) []proto.FSDrive {
	if len(d) > fsMaxDrives {
		d = d[:fsMaxDrives:fsMaxDrives]
	}
	for i := range d {
		for _, f := range []*string{&d[i].Path, &d[i].Label, &d[i].Type} {
			*f = cutText(*f, fsMaxField)
		}
	}
	return d
}

func cutText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// skip notes a file that is not in the archive.
func (j *zipJob) skip(line string) {
	j.skipped++
	if len(j.failed) < zipMaxFailed {
		j.failed = append(j.failed, line)
	}
}

// writeSkipped puts the list of skipped files into the archive.
func (j *zipJob) writeSkipped() {
	if j.skipped == 0 {
		return
	}
	f, err := j.zw.Create("_rmmzit-skipped.txt")
	if err != nil {
		return
	}
	for _, p := range j.failed {
		_, _ = f.Write([]byte(p + "\r\n"))
	}
	if n := j.skipped - len(j.failed); n > 0 {
		_, _ = f.Write([]byte("… and " + strconv.Itoa(n) + " more\r\n"))
	}
}

package web

import (
	"archive/zip"
	"context"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Download a folder as one ZIP file (built while it is sent).

const (
	zipMaxFiles = 50000
	zipMaxDepth = 32
)

type zipJob struct {
	s      *Server
	r      *http.Request
	d      *store.Device
	zw     *zip.Writer
	files  int // and folders
	bytes  int64
	failed []string
	// skipped counts all, failed has the first zipMaxFailed.
	skipped int
}

func (s *Server) handleFolderZip(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	_ = r.ParseForm()
	r, done := s.watched(r, d.ID)
	defer done()
	if paths := r.Form["path"]; len(paths) > 1 {
		s.zipSelection(w, r, d, paths)
		return
	}
	dir := r.FormValue("path")
	top, err := s.listFolder(r.Context(), d.ID, s.issuer(r), dir)
	if err != nil {
		s.redirect(w, r, s.filesURL(d, winParent(dir)), err.Error())
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	name := winBase(top.Path)
	if name == "" || len(name) == 2 && name[1] == ':' {
		name = "drive-" + string(top.Path[0])
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + ".zip"}))
	w.Header().Set("Cache-Control", "no-store")
	j := &zipJob{s: s, r: r, d: d, zw: zip.NewWriter(w)}
	j.folder(r.Context(), top, "", 0)
	j.writeSkipped()
	_ = j.zw.Close()
	s.audit(r, "file.download.folder", "device:"+strconv.FormatInt(d.ID, 10), "downloaded folder %s as ZIP from %q: %d files, %d bytes, %d skipped%s",
		top.Path, d.Hostname, j.files, j.bytes, j.skipped, cutShort(r))
}

// folder adds the entries of one listing under prefix.
func (j *zipJob) folder(ctx context.Context, l proto.FSListing, prefix string, depth int) {
	for _, e := range l.Entries {
		if ctx.Err() != nil {
			return
		}
		if !zipEntryName(e.Name) {
			j.skip(strconv.Quote(e.Name) + " in " + l.Path + " (not a valid name)")
			continue
		}
		full := winJoin(l.Path, e.Name)
		rel := prefix + e.Name
		if e.Link {
			j.skip(full + " (link, not followed)")
			continue
		}
		if e.Dir {
			if depth >= zipMaxDepth {
				j.skip(full + " (too deep)")
				continue
			}
			if j.files >= zipMaxFiles {
				j.skip(full + " (file limit reached)")
				continue
			}
			j.files++
			sub, err := j.s.listFolder(ctx, j.d.ID, j.s.issuer(j.r), full)
			if err != nil {
				j.skip(full + " (" + err.Error() + ")")
				continue
			}
			_, _ = j.zw.CreateHeader(&zip.FileHeader{Name: rel + "/", Modified: e.Modified})
			j.folder(ctx, sub, rel+"/", depth+1)
			continue
		}
		if j.files >= zipMaxFiles {
			j.skip(full + " (file limit reached)")
			continue
		}
		j.file(ctx, full, rel, e)
	}
	if l.Truncated {
		j.skip(l.Path + " (only the first 5000 entries)")
	}
}

// file copies one file into the archive in chunks.
func (j *zipJob) file(ctx context.Context, full, rel string, e proto.FSEntry) {
	h := &zip.FileHeader{Name: rel, Method: zip.Deflate, Modified: e.Modified}
	var off int64
	var out interface{ Write([]byte) (int, error) }
	for {
		var c proto.FSReadResult
		if err := j.s.call(ctx, j.d.ID, j.s.issuer(j.r), proto.KindFSRead, proto.FSRead{Path: full, Offset: off, Length: proto.FSChunk}, &c, fsTimeout); err != nil {
			j.skip(full + " (" + err.Error() + ")")
			return // a partly written entry stays as far as it got
		}
		if out == nil {
			w, err := j.zw.CreateHeader(h)
			if err != nil {
				return
			}
			out = w
			j.files++
		}
		if _, err := out.Write(c.Data); err != nil {
			return
		}
		off += int64(len(c.Data))
		j.bytes += int64(len(c.Data))
		if c.EOF || len(c.Data) == 0 {
			return
		}
	}
}

// zipSelection sends several files and folders (copied together on the
// remote computer) as one ZIP: each parent folder is listed once and the
// chosen entries are taken from it.
func (s *Server) zipSelection(w http.ResponseWriter, r *http.Request, d *store.Device, paths []string) {
	if len(paths) > proto.MaxClipFiles {
		paths = paths[:proto.MaxClipFiles]
	}
	want := map[string]map[string]bool{} // parent → names
	var parents []string
	for _, p := range paths {
		parent, name := winParent(p), winBase(p)
		if parent == "" || name == "" {
			continue
		}
		if want[parent] == nil {
			want[parent] = map[string]bool{}
			parents = append(parents, parent)
		}
		want[parent][strings.ToLower(name)] = true
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": d.Hostname + "-files.zip"}))
	w.Header().Set("Cache-Control", "no-store")
	j := &zipJob{s: s, r: r, d: d, zw: zip.NewWriter(w)}
	for _, parent := range parents {
		l, err := s.listFolder(r.Context(), d.ID, s.issuer(r), parent)
		if err != nil {
			j.skip(parent + " (" + err.Error() + ")")
			continue
		}
		sel := proto.FSListing{Path: l.Path}
		for _, e := range l.Entries {
			if want[parent][strings.ToLower(e.Name)] {
				sel.Entries = append(sel.Entries, e)
			}
		}
		j.folder(r.Context(), sel, "", 0)
	}
	j.writeSkipped()
	_ = j.zw.Close()
	s.audit(r, "file.download.folder", "device:"+strconv.FormatInt(d.ID, 10), "downloaded %d copied items as ZIP from %q: %d files, %d bytes, %d skipped%s",
		len(paths), d.Hostname, j.files, j.bytes, j.skipped, cutShort(r))
}

// cutShort notes in the audit log that a download did not reach its end.
func cutShort(r *http.Request) string {
	if r.Context().Err() != nil {
		return " (ended early)"
	}
	return ""
}

// zipEntryName: one path element as the agent listed it. Names come from
// the device, so a separator, "." or ".." (a path out of the folder when
// someone unpacks the archive) or a control character is refused.
func zipEntryName(n string) bool {
	if n == "" || n == "." || n == ".." || len(n) > 1024 || strings.ContainsAny(n, `/\`) {
		return false
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

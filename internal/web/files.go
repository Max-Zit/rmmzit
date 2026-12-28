package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// File manager: browse, download, upload, rename and delete files of a
// device through its agent, without a remote desktop session. Every
// operation needs the technician role and is written to the audit log.

const (
	fsTimeout = 60 * time.Second
	// maxUpload limits one uploaded file.
	maxUpload = 4 << 30
)

// Paths of managed machines are Windows paths (C:\…) or, on Linux agents,
// POSIX paths (/…); the server may run on another system, so path/filepath
// cannot be used for them.
func isPosix(p string) bool { return strings.HasPrefix(p, "/") }

func winParent(p string) string {
	if isPosix(p) {
		p = strings.TrimRight(p, "/")
		i := strings.LastIndex(p, "/")
		switch {
		case p == "":
			return "" // the root has no parent
		case i == 0:
			return "/"
		}
		return p[:i]
	}
	p = strings.TrimRight(p, `\`)
	i := strings.LastIndex(p, `\`)
	if i < 0 {
		return ""
	}
	if i == 2 && p[1] == ':' { // C:\x → C:\
		return p[:3]
	}
	return p[:i]
}

func winJoin(dir, name string) string {
	if isPosix(dir) {
		return strings.TrimRight(dir, "/") + "/" + name
	}
	return strings.TrimRight(dir, `\`) + `\` + name
}

func winBase(p string) string {
	p = strings.TrimRight(p, `\/`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// validName checks a file or folder name typed in the console.
func validName(n string) error {
	n = strings.TrimSpace(n)
	if n == "" || n == "." || n == ".." || len(n) > 255 || strings.ContainsAny(n, "\\/:*?\"<>|\x00") || strings.TrimRight(n, ". ") != n {
		return errors.New("not a valid file name")
	}
	return nil
}

type crumb struct{ Name, Path string }

// crumbs are the folders of a path, the first fsMaxCrumbs of them.
func crumbs(p string) []crumb {
	var out []crumb
	if isPosix(p) {
		out = append(out, crumb{Name: "/", Path: "/"})
		acc := ""
		for _, part := range strings.Split(strings.Trim(p, "/"), "/") {
			if part == "" {
				continue
			}
			if len(out) > fsMaxCrumbs {
				break
			}
			acc += "/" + part
			out = append(out, crumb{Name: part, Path: acc})
		}
		return out
	}
	parts := strings.Split(strings.TrimRight(p, `\`), `\`)
	acc := ""
	for i, part := range parts {
		if part == "" {
			continue
		}
		if len(out) > fsMaxCrumbs {
			break
		}
		if i == 0 {
			acc = part + `\`
		} else {
			acc = winJoin(acc, part)
		}
		out = append(out, crumb{Name: part, Path: acc})
	}
	return out
}

type filesData struct {
	D       *store.Device
	Path    string
	Parent  string
	Crumbs  []crumb
	Drives  []proto.FSDrive
	List    *proto.FSListing
	Err     string
	Offline bool
	// Perms: mode and owner can be set (Linux or macOS, new agent);
	// PermsOld: they could after an agent update.
	Perms, PermsOld bool
}

// Join is the full path of an entry.
func (d *filesData) Join(name string) string { return winJoin(d.Path, name) }

// Octal turns an ls-style mode ("-rwsr-xr-x") into its octal value
// ("4755"; "0644" without special bits), "" when it is not one.
func (d *filesData) Octal(mode string) string {
	if len(mode) != 10 {
		return ""
	}
	var v, special int
	for i := range 9 {
		c := mode[i+1]
		bit := 1 << (8 - i)
		switch {
		case c == '-':
		case c == "rwxrwxrwx"[i]:
			v |= bit
		case i%3 == 2 && (c == 's' || c == 't'):
			v |= bit
			special |= 1 << (2 - i/3)
		case i%3 == 2 && (c == 'S' || c == 'T'):
			special |= 1 << (2 - i/3)
		default:
			return ""
		}
	}
	return fmt.Sprintf("%d%03o", special, v)
}

// Owner is the owner shown in the listing: user:group (Linux, macOS) or
// the account (Windows).
func (d *filesData) Owner(e proto.FSEntry) string {
	if e.Group != "" {
		return e.Owner + ":" + e.Group
	}
	return e.Owner
}

// deviceForFiles loads the device and checks the role.
func (s *Server) deviceForFiles(w http.ResponseWriter, r *http.Request) *store.Device {
	d := s.deviceFor(w, r)
	if d == nil {
		return nil
	}
	if !userFrom(r).CanWrite() {
		s.forbidden(w, r)
		return nil
	}
	return d
}

func (s *Server) issuer(r *http.Request) string { return userFrom(r).Username }

func (s *Server) handleFiles(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	fd := &filesData{D: d, Path: strings.TrimSpace(r.FormValue("path"))}
	if !d.IsWindows() {
		fd.PermsOld = tooOldFor(d, proto.FSChmodVersion)
		fd.Perms = !fd.PermsOld
	}
	lang := s.lang(r, userFrom(r))
	if fd.Path == "" {
		var drives []proto.FSDrive
		err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSDrives, nil, &drives, fsTimeout)
		fd.Drives = limitDrives(drives)
		s.fsError(fd, lang, err)
	} else {
		l, err := s.listFolder(r.Context(), d.ID, s.issuer(r), fd.Path)
		if err == nil {
			fd.List, fd.Path = &l, l.Path
			s.audit(r, "file.list", "device:"+strconv.FormatInt(d.ID, 10), "listed %s on %q", l.Path, d.Hostname)
		}
		s.fsError(fd, lang, err)
		fd.Parent, fd.Crumbs = winParent(fd.Path), crumbs(fd.Path)
	}
	s.render(w, r, http.StatusOK, "files", &Page{Title: d.Hostname, Nav: "devices", Data: fd})
}

func (s *Server) fsError(fd *filesData, lang string, err error) {
	if err == nil {
		return
	}
	if errors.Is(err, ErrOffline) {
		fd.Offline = true
	}
	fd.Err = translate(lang, err.Error())
}

func (s *Server) filesURL(d *store.Device, path string) string {
	return "/devices/" + strconv.FormatInt(d.ID, 10) + "/files?path=" + url.QueryEscape(path)
}

// fsDone redirects back to the folder with a message.
func (s *Server) fsDone(w http.ResponseWriter, r *http.Request, d *store.Device, dir string, err error, ok string) {
	if err != nil {
		s.redirect(w, r, s.filesURL(d, dir), err.Error())
		return
	}
	s.redirect(w, r, s.filesURL(d, dir), ok)
}

// watched gives a request that ends when its user loses access to the
// device (signed out, disabled, another role or customer): a large transfer
// may take hours.
func (s *Server) watched(r *http.Request, deviceID int64) (*http.Request, func()) {
	return s.watchedFor(r, deviceID, (*store.User).CanWrite)
}

// watchedFor is watched for users that must be allowed (device 0: none).
func (s *Server) watchedFor(r *http.Request, deviceID int64, allowed func(*store.User) bool) (*http.Request, func()) {
	ctx, cancel := context.WithCancel(r.Context())
	r = r.WithContext(ctx)
	go s.watchAccess(ctx, cancel, r, deviceID, allowed)
	return r, cancel
}

func (s *Server) handleFileDownload(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	p := r.FormValue("path")
	// Large files take longer than the server's default write timeout.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r, done := s.watched(r, d.ID)
	defer done()
	var first proto.FSReadResult
	if err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSRead, proto.FSRead{Path: p, Length: proto.FSChunk}, &first, fsTimeout); err != nil {
		s.redirect(w, r, s.filesURL(d, winParent(p)), err.Error())
		return
	}
	s.audit(r, "file.download", "device:"+strconv.FormatInt(d.ID, 10), "downloaded %s (%d bytes) from %q", p, first.Size, d.Hostname)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": winBase(p)}))
	w.Header().Set("Content-Length", strconv.FormatInt(first.Size, 10))
	w.Header().Set("Cache-Control", "no-store")
	if _, err := w.Write(first.Data); err != nil {
		return
	}
	off := int64(len(first.Data))
	for !first.EOF && off < first.Size {
		var c proto.FSReadResult
		if err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSRead, proto.FSRead{Path: p, Offset: off, Length: proto.FSChunk}, &c, fsTimeout); err != nil {
			s.log.Warn("download interrupted", "device", d.ID, "path", p, "err", err)
			return // the browser sees a short download
		}
		if len(c.Data) == 0 {
			break
		}
		if _, err := w.Write(c.Data); err != nil {
			return
		}
		off += int64(len(c.Data))
		first.EOF = c.EOF
	}
}

func (s *Server) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	r, done := s.watched(r, d.ID)
	defer done()
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+1<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "bad upload", http.StatusBadRequest)
		return
	}
	var dir string
	overwrite := false
	var mode, custom, owner string
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			s.redirect(w, r, s.filesURL(d, dir), "No file was chosen.")
			return
		}
		if err != nil {
			http.Error(w, "bad upload", http.StatusBadRequest)
			return
		}
		switch part.FormName() {
		case "dir":
			b, _ := io.ReadAll(io.LimitReader(part, 4096))
			dir = string(b)
			continue
		case "mode", "mode_custom", "owner":
			// The form puts these before the file.
			b, _ := io.ReadAll(io.LimitReader(part, 128))
			switch part.FormName() {
			case "mode":
				mode = string(b)
			case "mode_custom":
				custom = string(b)
			default:
				owner = string(b)
			}
			continue
		case "overwrite":
			overwrite = true
			continue
		case "file":
		default:
			continue
		}
		name := winBase(strings.ReplaceAll(part.FileName(), "/", `\`))
		if dir == "" || validName(name) != nil {
			s.redirect(w, r, s.filesURL(d, dir), "Choose a folder and a file with a valid name.")
			return
		}
		mode, owner, err := permArgs(d, mode, custom, owner)
		if err != nil {
			s.redirect(w, r, s.filesURL(d, dir), err.Error())
			return
		}
		target := winJoin(dir, name)
		n, err := s.uploadTo(r, d, target, part, overwrite, mode, owner)
		if err != nil {
			s.audit(r, "file.upload.failed", "device:"+strconv.FormatInt(d.ID, 10), "upload of %s to %q failed after %d bytes: %v", target, d.Hostname, n, err)
			s.redirect(w, r, s.filesURL(d, dir), "Upload failed: "+err.Error())
			return
		}
		s.audit(r, "file.upload", "device:"+strconv.FormatInt(d.ID, 10), "uploaded %s (%d bytes) to %q%s", target, n, d.Hostname, permNote(mode, owner))
		s.redirect(w, r, s.filesURL(d, dir), "File uploaded.")
		return
	}
}

// uploadTo sends a file to the agent in chunks.
func (s *Server) uploadTo(r *http.Request, d *store.Device, target string, src io.Reader, overwrite bool, mode, owner string) (int64, error) {
	buf := make([]byte, proto.FSChunk)
	var off int64
	for {
		n, rerr := io.ReadFull(src, buf)
		if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
			return off, rerr
		}
		if off+int64(n) > maxUpload {
			return off, fmt.Errorf("the file is larger than %d GB", maxUpload>>30)
		}
		final := rerr != nil
		if err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSWrite,
			proto.FSWrite{Path: target, Offset: off, Data: buf[:n], Final: final, Overwrite: overwrite, Mode: mode, Owner: owner}, nil, fsTimeout); err != nil {
			return off, err
		}
		off += int64(n)
		if final {
			return off, nil
		}
	}
}

func (s *Server) handleFileMkdir(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	dir, name := r.FormValue("dir"), strings.TrimSpace(r.FormValue("name"))
	if err := validName(name); err != nil {
		s.fsDone(w, r, d, dir, err, "")
		return
	}
	p := winJoin(dir, name)
	err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSMkdir, proto.FSPath{Path: p}, nil, fsTimeout)
	s.auditTry(r, err, "file.mkdir", "device:"+strconv.FormatInt(d.ID, 10), "created folder %s on %q", p, d.Hostname)
	s.fsDone(w, r, d, dir, err, "Folder created.")
}

func (s *Server) handleFileRename(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	from, name := r.FormValue("path"), strings.TrimSpace(r.FormValue("name"))
	dir := winParent(from)
	if err := validName(name); err != nil {
		s.fsDone(w, r, d, dir, err, "")
		return
	}
	to := winJoin(dir, name)
	err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSRename, proto.FSRename{From: from, To: to}, nil, fsTimeout)
	s.auditTry(r, err, "file.rename", "device:"+strconv.FormatInt(d.ID, 10), "renamed %s to %s on %q", from, to, d.Hostname)
	s.fsDone(w, r, d, dir, err, "Renamed.")
}

func (s *Server) handleFileDelete(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	p := r.FormValue("path")
	rec := r.FormValue("recursive") == "1"
	err := s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSDelete, proto.FSPath{Path: p, Recursive: rec}, nil, 5*time.Minute)
	s.auditTry(r, err, "file.delete", "device:"+strconv.FormatInt(d.ID, 10), "deleted %s (recursive %v) on %q", p, rec, d.Hostname)
	s.fsDone(w, r, d, winParent(p), err, "Deleted.")
}

// Permissions and owner (Linux and macOS agents from proto.FSChmodVersion).

// permPresets are the modes offered in the upload and permission forms.
var permPresets = []string{"0600", "0640", "0644", "0700", "0750", "0755"}

// permArgs reads mode and owner from a form: mode is a preset, "" (keep)
// or "custom" with the octal value in custom.
func permArgs(d *store.Device, mode, custom, owner string) (string, string, error) {
	mode, owner = strings.TrimSpace(mode), strings.TrimSpace(owner)
	if mode == "custom" {
		if mode = strings.TrimSpace(custom); mode == "" {
			return "", "", errors.New("permissions must be 3 or 4 octal digits, such as 0644")
		}
	}
	if mode == "" && owner == "" {
		return "", "", nil
	}
	if d.IsWindows() {
		return "", "", uiErr("Permissions can be set on Linux and macOS only.")
	}
	if tooOldFor(d, proto.FSChmodVersion) {
		// Older agents would ignore them without a word.
		return "", "", uiErr("Update the agent to 0.23 or newer to set permissions.")
	}
	if mode != "" {
		if _, err := proto.ParseFSMode(mode); err != nil {
			return "", "", err
		}
	}
	if owner != "" {
		if _, _, err := proto.SplitFSOwner(owner); err != nil {
			return "", "", err
		}
	}
	return mode, owner, nil
}

// permNote is the audit text of a mode and owner.
func permNote(mode, owner string) string {
	s := ""
	if mode != "" {
		s += ", mode " + mode
	}
	if owner != "" {
		s += ", owner " + owner
	}
	return s
}

func (s *Server) handleFileChmod(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	p := r.FormValue("path")
	dir := winParent(p)
	// The form fills in the current owner: only a changed one is sent, so
	// a change of the mode alone never looks the owner up again.
	owner := changedOwner(r.FormValue("owner"), r.FormValue("owner_was"))
	mode, owner, err := permArgs(d, r.FormValue("mode"), r.FormValue("mode_custom"), owner)
	if err == nil && mode == "" && owner == "" {
		err = uiErr("Choose permissions or an owner.")
	}
	if err != nil {
		s.fsDone(w, r, d, dir, err, "")
		return
	}
	err = s.call(r.Context(), d.ID, s.issuer(r), proto.KindFSChmod, proto.FSChmod{Path: p, Mode: mode, Owner: owner}, nil, fsTimeout)
	s.auditTry(r, err, "file.chmod", "device:"+strconv.FormatInt(d.ID, 10), "changed permissions of %s on %q%s", p, d.Hostname, permNote(mode, owner))
	s.fsDone(w, r, d, dir, err, "Permissions changed.")
}

// changedOwner keeps of owner ("user:group", "user" or ":group") only the
// part(s) that differ from was, the "user:group" the form filled in; "" when
// nothing changed. So an unchanged name the console would refuse (such as
// "domain users" or CORP\x from a directory) is never sent back.
func changedOwner(owner, was string) string {
	owner, was = strings.TrimSpace(owner), strings.TrimSpace(was)
	if owner == was {
		return ""
	}
	user, group, colon := strings.Cut(owner, ":")
	wasUser, wasGroup, ok := strings.Cut(was, ":")
	if !ok || colon && group == "" {
		return owner // nothing to compare with, or invalid: checked as typed
	}
	if user == wasUser {
		user = ""
	}
	if group == wasGroup {
		group = ""
	}
	switch {
	case group == "":
		return user
	case user == "":
		return ":" + group
	}
	return user + ":" + group
}

// permFields feeds the permission fields of the upload and permission
// forms.
type permFields struct {
	P       *Page
	Keep    string // label of the "do not change" choice
	Presets []string
	Sel     string // chosen preset, "custom" or ""
	Custom  string
	Owner   string
}

// UploadPerms are the fields of the upload form.
func (d *filesData) UploadPerms(p *Page) permFields {
	return permFields{P: p, Keep: "Keep / default", Presets: permPresets}
}

// ChmodPerms are the fields of an entry's permission form, filled in
// with its mode and owner. A mode with setuid, setgid or sticky bits is
// not filled in: those cannot be set from the console.
func (d *filesData) ChmodPerms(p *Page, e proto.FSEntry) permFields {
	f := permFields{P: p, Keep: "Do not change", Presets: permPresets}
	if o := d.Octal(e.Mode); strings.HasPrefix(o, "0") {
		if slices.Contains(permPresets, o) {
			f.Sel = o
		} else {
			f.Sel, f.Custom = "custom", o
		}
	}
	if e.Group != "" {
		f.Owner = e.Owner + ":" + e.Group
	}
	return f
}

// Chmodable: the entry is a plain file or folder (never a device or pipe:
// the agent refuses those, the form is not offered).
func (d *filesData) Chmodable(e proto.FSEntry) bool {
	return e.Mode == "" || e.Mode[0] == '-' || e.Mode[0] == 'd'
}

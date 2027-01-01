// Package backup writes and restores backups of an RMMZit server: the
// database and the files of the data directory a new server needs to take
// over (the secret key of the stored passwords, the agent and console
// certificates with their keys, the software library).
//
// A backup is a gzip-compressed tar file with manifest.json first, then
// database.czdb (see store.Dump), then the files under files/. With a
// passphrase the whole file is encrypted (see crypt.go).
package backup

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Manifest describes a backup.
type Manifest struct {
	Format        int       `json:"format"`
	Product       string    `json:"product"`
	ServerVersion string    `json:"server_version"`
	Created       time.Time `json:"created"`
	Files         []string  `json:"files"`
}

const (
	manifestName = "manifest.json"
	databaseName = "database.czdb"
	filesPrefix  = "files/"
	// manifestProduct names the product in backups: the name from before
	// RMMZit, so a backup can also go back to a console of that time.
	manifestProduct = "ControlZit"
	// Ext is the file name ending of backups; LegacyExt the one from before
	// the rename to RMMZit.
	Ext       = ".rzb"
	LegacyExt = ".czb"
)

// DataFiles are the parts of the data directory a backup holds.
var DataFiles = []string{"secret.key", "tls", "library"}

// Dumper writes the database (store.Store).
type Dumper interface {
	Dump(ctx context.Context, w io.Writer) error
}

// Create writes a backup to w. The database is dumped to a temporary file
// in tmpDir first (tar needs the size).
func Create(ctx context.Context, db Dumper, dataDir, tmpDir, serverVersion, passphrase string, w io.Writer) (*Manifest, error) {
	tmp, err := os.CreateTemp(tmpDir, "db-*.tmp")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	bw := bufio.NewWriterSize(tmp, 1<<20)
	if err := db.Dump(ctx, bw); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := bw.Flush(); err != nil {
		return nil, err
	}
	// Opened before the list is written: an installer that is deleted from the
	// library meanwhile is in the backup or not, but does not break it.
	files, open, err := openDataFiles(dataDir)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, f := range open {
			_ = f.Close()
		}
	}()
	m := &Manifest{Format: 1, Product: manifestProduct, ServerVersion: serverVersion, Created: time.Now().UTC(), Files: files}

	out := w
	var enc io.WriteCloser
	if passphrase != "" {
		if enc, err = newEncWriter(w, passphrase); err != nil {
			return nil, err
		}
		out = enc
	}
	gz, _ := gzip.NewWriterLevel(out, gzip.BestSpeed)
	tw := tar.NewWriter(gz)
	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := addBytes(tw, manifestName, raw, m.Created); err != nil {
		return nil, err
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if err := addFile(tw, databaseName, tmp); err != nil {
		return nil, err
	}
	for i, rel := range files {
		if err := addFile(tw, filesPrefix+rel, open[i]); err != nil {
			return nil, err
		}
	}
	if err := tw.Close(); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	if enc != nil {
		if err := enc.Close(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// openDataFiles lists and opens the files of dataFiles.
func openDataFiles(dataDir string) (files []string, open []*os.File, err error) {
	list, err := dataFiles(dataDir)
	if err != nil {
		return nil, nil, err
	}
	for _, rel := range list {
		f, err := os.Open(filepath.Join(dataDir, filepath.FromSlash(rel))) // #nosec G304 -- files of our own data directory
		if errors.Is(err, fs.ErrNotExist) && strings.HasPrefix(rel, "library/") {
			continue
		}
		if err != nil {
			for _, f := range open {
				_ = f.Close()
			}
			return nil, nil, err
		}
		files, open = append(files, rel), append(open, f)
	}
	return files, open, nil
}

// dataFiles lists the regular files of DataFiles (slash paths relative to
// the data directory).
func dataFiles(dataDir string) ([]string, error) {
	var out []string
	for _, top := range DataFiles {
		root := filepath.Join(dataDir, top)
		if _, err := os.Lstat(root); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.Type().IsRegular() {
				return nil // directories are implied; links are not followed
			}
			if top == "library" && strings.HasPrefix(d.Name(), ".upload-") {
				return nil // an upload that is not complete
			}
			rel, err := filepath.Rel(dataDir, p)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func addBytes(tw *tar.Writer, name string, b []byte, mod time.Time) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(b)), ModTime: mod, Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err := tw.Write(b)
	return err
}

func addFile(tw *tar.Writer, name string, f *os.File) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.CopyN(tw, f, st.Size())
	return err
}

// open returns the tar reader of a backup, decrypting it when needed.
//
// The second reader is the uncompressed stream under the archive: read to
// its end, it checks the checksum (gzip) and the integrity (encryption).
func open(r io.Reader, passphrase string) (*tar.Reader, io.Reader, error) {
	br := bufio.NewReader(r)
	head, _ := br.Peek(len(encMagic))
	var in io.Reader = br
	if string(head) == encMagic {
		if passphrase == "" {
			return nil, nil, errors.New("this backup is encrypted; give its passphrase")
		}
		_, _ = br.Discard(len(encMagic))
		dr, err := newDecReader(br, passphrase)
		if err != nil {
			return nil, nil, err
		}
		in = dr
	} else if passphrase != "" {
		// Somebody may have put another file in its place.
		return nil, nil, errors.New("this file is not encrypted, but a passphrase was given: it is not the encrypted backup it should be. If you know that this backup was made without a passphrase, restore it without one")
	}
	gz, err := gzip.NewReader(in)
	if err != nil {
		if errors.Is(err, ErrPassphrase) {
			return nil, nil, err
		}
		return nil, nil, errors.New("not an RMMZit backup")
	}
	return tar.NewReader(gz), gz, nil
}

// readManifest reads the first entry.
func readManifest(tr *tar.Reader) (*Manifest, error) {
	h, err := tr.Next()
	if err != nil || h.Name != manifestName || h.Size > 1<<20 {
		if errors.Is(err, ErrPassphrase) {
			return nil, err
		}
		return nil, errors.New("not an RMMZit backup")
	}
	var m Manifest
	if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&m); err != nil || m.Product != manifestProduct && m.Product != "RMMZit" {
		return nil, errors.New("not an RMMZit backup")
	}
	if m.Format != 1 {
		return nil, fmt.Errorf("backup format %d is not known to this version", m.Format)
	}
	return &m, nil
}

// Inspect reads the manifest of a backup (and checks the passphrase).
func Inspect(r io.Reader, passphrase string) (*Manifest, error) {
	tr, _, err := open(r, passphrase)
	if err != nil {
		return nil, err
	}
	return readManifest(tr)
}

// RestoreDB restores a database dump (store.RestoreDump).
type RestoreDB func(ctx context.Context, r io.Reader) error

// Restore puts a backup back. The whole backup is read and checked first
// (the database into a staging file, the files into a staging folder in
// dataDir, the encryption's integrity check at the end), then the database
// is restored (one transaction), then the files move into place. So a
// damaged or cut backup changes nothing, and never leaves a new database
// next to an old secret key. The server must not run meanwhile.
func Restore(ctx context.Context, r io.Reader, passphrase, dataDir string, restoreDB RestoreDB) (*Manifest, error) {
	tr, stream, err := open(r, passphrase)
	if err != nil {
		return nil, err
	}
	m, err := readManifest(tr)
	if err != nil {
		return nil, err
	}
	h, err := tr.Next()
	if err != nil || h.Name != databaseName {
		return nil, errors.New("the backup has no database")
	}
	stage := filepath.Join(dataDir, ".restore-tmp")
	if err := os.RemoveAll(stage); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stage, 0o700); err != nil {
		return nil, err
	}
	defer os.RemoveAll(stage)
	dbFile := filepath.Join(stage, "database")
	if err := writeFile(dbFile, tr); err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	filesDir := filepath.Join(stage, "files")
	var rels []string
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if strings.Contains(h.Name, "..") {
			return nil, fmt.Errorf("the backup holds an unexpected entry %q", h.Name)
		}
		rel, ok := strings.CutPrefix(h.Name, filesPrefix)
		if !ok || h.Typeflag != tar.TypeReg || !safeRel(rel) {
			return nil, fmt.Errorf("the backup holds an unexpected entry %q", h.Name)
		}
		if err := writeFile(filepath.Join(filesDir, filepath.FromSlash(rel)), tr); err != nil {
			return nil, err
		}
		rels = append(rels, rel)
	}
	// The archive ends before the stream does: only its very end tells
	// whether the bytes are the ones that were written.
	if _, err := io.Copy(io.Discard, stream); err != nil { // #nosec G110 -- counted nowhere, kept nowhere
		return nil, fmt.Errorf("the backup is damaged: %w", err)
	}
	// Everything read and checked: now the database, then the files.
	f, err := os.Open(dbFile) // #nosec G304 -- our staging file
	if err != nil {
		return nil, err
	}
	err = restoreDB(ctx, f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	for _, rel := range rels {
		dst := filepath.Join(dataDir, filepath.FromSlash(rel))
		if inside, err := filepath.Rel(dataDir, dst); err != nil || strings.HasPrefix(inside, "..") {
			return nil, fmt.Errorf("the backup holds an unexpected entry %q", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := os.Rename(filepath.Join(filesDir, filepath.FromSlash(rel)), dst); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// safeRel accepts a clean relative slash path inside one of DataFiles.
func safeRel(rel string) bool {
	if rel == "" || path.Clean(rel) != rel || path.IsAbs(rel) || strings.HasPrefix(rel, "../") || rel == ".." || strings.Contains(rel, "\\") {
		return false
	}
	top, _, _ := strings.Cut(rel, "/")
	for _, d := range DataFiles {
		if top == d {
			return true
		}
	}
	return false
}

func writeFile(dst string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	tmp := dst + ".restore"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- checked by safeRel
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, r); err != nil { // #nosec G110 -- our own backup; sizes come from its tar headers
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

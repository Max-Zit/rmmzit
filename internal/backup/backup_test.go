package backup

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeDB string

func (f fakeDB) Dump(_ context.Context, w io.Writer) error {
	_, err := io.WriteString(w, string(f))
	return err
}

func TestCreateRestore(t *testing.T) {
	for _, pass := range []string{"", "correct horse battery"} {
		src := t.TempDir()
		_ = os.WriteFile(filepath.Join(src, "secret.key"), []byte("KEY"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "tls"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "tls", "agent.key"), []byte("AGENT"), 0o600)
		_ = os.MkdirAll(filepath.Join(src, "logs"), 0o700)
		_ = os.WriteFile(filepath.Join(src, "logs", "server.log"), []byte("not in a backup"), 0o600)
		big := strings.Repeat("database rows ", 20000) // several encryption chunks
		var buf bytes.Buffer
		m, err := Create(context.Background(), fakeDB(big), src, t.TempDir(), "0.11.0", pass, &buf)
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Files) != 2 {
			t.Fatalf("files %v", m.Files)
		}
		if pass != "" {
			if bytes.Contains(buf.Bytes(), []byte("AGENT")) || !bytes.HasPrefix(buf.Bytes(), []byte(encMagic)) {
				t.Fatal("not encrypted")
			}
			if _, err := Inspect(bytes.NewReader(buf.Bytes()), "wrong"); !errors.Is(err, ErrPassphrase) {
				t.Fatalf("wrong passphrase: %v", err)
			}
			// A cut backup (the end, with the files and the integrity check,
			// missing) must not touch the database or the files at all.
			old := t.TempDir()
			_ = os.WriteFile(filepath.Join(old, "secret.key"), []byte("OLD"), 0o600)
			dbCalled := false
			_, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()[:buf.Len()-100]), pass, old, func(_ context.Context, r io.Reader) error {
				dbCalled = true
				return nil
			})
			if err == nil || dbCalled {
				t.Fatalf("a cut file restored (error %v, database restored %v)", err, dbCalled)
			}
			if b, _ := os.ReadFile(filepath.Join(old, "secret.key")); string(b) != "OLD" {
				t.Fatal("a cut backup changed the files")
			}
			if _, err := os.Stat(filepath.Join(old, ".restore-tmp")); err == nil {
				t.Fatal("staging folder left behind")
			}
		}
		dst := t.TempDir()
		var gotDB string
		m2, err := Restore(context.Background(), bytes.NewReader(buf.Bytes()), pass, dst, func(_ context.Context, r io.Reader) error {
			b, err := io.ReadAll(r)
			gotDB = string(b)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if gotDB != big || m2.ServerVersion != "0.11.0" {
			t.Fatal("database or manifest differ")
		}
		if b, _ := os.ReadFile(filepath.Join(dst, "tls", "agent.key")); string(b) != "AGENT" {
			t.Fatal("tls file not restored")
		}
		if _, err := os.Stat(filepath.Join(dst, "logs")); err == nil {
			t.Fatal("logs restored")
		}
	}
}

func TestSafeRel(t *testing.T) {
	for p, ok := range map[string]bool{"secret.key": true, "tls/agent.key": true, "library/a/b.msi": true,
		"../etc/passwd": false, "tls/../../x": false, "/etc/passwd": false, "logs/x": false, "tls\\x": false, "": false} {
		if safeRel(p) != ok {
			t.Errorf("safeRel(%q) = %v", p, !ok)
		}
	}
}

// With a passphrase only the encrypted backup is taken.
func TestPassphraseWantsEncryption(t *testing.T) {
	plain := bytes.NewReader([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0})
	if _, err := Inspect(plain, "secret"); err == nil || !strings.Contains(err.Error(), "not encrypted") {
		t.Fatal(err)
	}
}

// A backup without a passphrase whose bytes changed on the disk is refused
// before anything is replaced: tar alone does not notice.
func TestDamagedPlainBackup(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "secret.key"), []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := Create(context.Background(), fakeDB("dump"), src, t.TempDir(), "1", "", &buf); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	b[len(b)-6] ^= 1 // in the checksum at the end
	called := false
	_, err := Restore(context.Background(), bytes.NewReader(b), "", dst, func(context.Context, io.Reader) error { called = true; return nil })
	if err == nil || called {
		t.Fatalf("a damaged backup was restored: %v", err)
	}
}

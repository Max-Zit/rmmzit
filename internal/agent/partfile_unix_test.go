//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

func writeChunk(t *testing.T, p string, off int64, data string, final bool) error {
	t.Helper()
	raw, _ := json.Marshal(proto.FSWrite{Path: p, Offset: off, Data: []byte(data), Final: final, Overwrite: true})
	_, err := fsWrite(context.Background(), raw)
	return err
}

// A link a user put where the part file goes never leads the agent to
// write through it, and a part file swapped between chunks stops the
// upload.
func TestUploadPartFileGuard(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(dir, "shadow")
	_ = os.WriteFile(victim, []byte("SECRET"), 0o600)
	target := filepath.Join(dir, "report.pdf")
	if err := os.Symlink(victim, target+partSuffix); err != nil {
		t.Skip("no symlinks:", err)
	}
	if err := writeChunk(t, target, 0, "hello ", false); err != nil {
		t.Fatal(err)
	}
	if err := writeChunk(t, target, 6, "world", true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "SECRET" {
		t.Fatalf("the link's target was written: %q", b)
	}
	if b, _ := os.ReadFile(target); string(b) != "hello world" {
		t.Fatalf("upload: %q", b)
	}

	// Swapped between chunks for a link of the same size.
	t2 := filepath.Join(dir, "tool.sh")
	if err := writeChunk(t, t2, 0, "abc", false); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(t2 + partSuffix)
	other := filepath.Join(dir, "other")
	_ = os.WriteFile(other, []byte("xyz"), 0o600)
	_ = os.Symlink(other, t2+partSuffix)
	if err := writeChunk(t, t2, 3, "def", true); err == nil {
		t.Fatal("a swapped part file was used")
	}
	if b, _ := os.ReadFile(other); string(b) != "xyz" {
		t.Fatalf("the swapped link's target was written: %q", b)
	}
}

// Downloading a named pipe is refused at once instead of waiting forever
// for a writer.
func TestReadRefusesFIFO(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() {
		raw, _ := json.Marshal(proto.FSRead{Path: p, Length: 10})
		_, err := fsRead(context.Background(), raw)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a pipe was read")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the download waits on the pipe")
	}
}

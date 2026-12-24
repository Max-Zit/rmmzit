package backup

import (
	"context"
	"net"
	"testing"
	"time"
)

// A server that takes the connection and stays silent does not hold the
// backup for good.
func TestSFTPSilentServer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	old := handshakeLimit
	handshakeLimit = 300 * time.Millisecond
	defer func() { handshakeLimit = old }()
	c := SFTP{Host: "127.0.0.1", Port: l.Addr().(*net.TCPAddr).Port, User: "u", Password: "p"}
	start := time.Now()
	if _, err := TestSFTP(context.Background(), c); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(start))
	}
	handshakeLimit = time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := TestSFTP(ctx, c); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("cancelled: %v after %v", err, time.Since(start))
	}
}

// Two consoles in one folder: each prunes only its own backups.
func TestPruneOwnConsole(t *testing.T) {
	if !ourBackupName("rmmzit-backup-1a2b3c4d-20261204-101010.rzb", "rmmzit-backup-1a2b3c4d-") {
		t.Error("own backup not recognised")
	}
	for _, n := range []string{"rmmzit-backup-99999999-20261204-101010.rzb", "rmmzit-backup-20261204-101010.rzb"} {
		if ourBackupName(n, "rmmzit-backup-1a2b3c4d-") {
			t.Errorf("%s would be deleted", n)
		}
	}
}

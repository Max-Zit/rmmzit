package helper

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// apt ends before it unpacks anything (its lock, a dependency): the console
// has been working all the time, so neither it nor the database is touched.
func TestUpdateNotInstalled(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_DB=postgres://cz:pw@localhost/cz\nRMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Restore = func(context.Context, string, string) error { t.Error("the database was put back"); return nil }
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" && strings.Contains(strings.Join(args, " "), "apt-get") {
			return nil, errors.New("could not get lock")
		}
		return fs.run(ctx, name, args...)
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "rolled-back" || r.RolledBack || !strings.Contains(r.Message, "nothing was changed") || !strings.Contains(r.Message, "could not get lock") {
		t.Fatalf("result %+v", r)
	}
	if fs.ran("systemctl stop rmmzit-server") {
		t.Fatal("the console was stopped")
	}
}

// The database cannot be put back: it is as the new program left it, so the
// old program must not start on it.
func TestRollbackWithoutDatabase(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_DB=postgres://cz:pw@localhost/cz\nRMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	h.Restore = func(context.Context, string, string) error { return errors.New("connection refused") }
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" {
			_ = os.WriteFile(filepath.Join(h.Root, "usr/bin/rmmzit-server"), []byte("new program"), 0o755)
		}
		return fs.run(ctx, name, args...)
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "failed" || !strings.Contains(r.Message, "connection refused") || !strings.Contains(r.Message, ".dump") {
		t.Fatalf("result %+v", r)
	}
	if b, _ := os.ReadFile(filepath.Join(h.Root, "usr/bin/rmmzit-server")); string(b) != "new program" {
		t.Fatalf("program: %q", b)
	}
}

// The real restore: everything or nothing.
func TestRestoreDBOneTransaction(t *testing.T) {
	for _, p := range []string{"pg_dump", "pg_restore", "psql"} {
		if _, err := exec.LookPath(p); err != nil {
			t.Skip("needs the PostgreSQL programs")
		}
	}
	url := os.Getenv("RMMZIT_TEST_RESTORE_DB") // an empty database on a server the installed programs fit
	if url == "" {
		// As an ordinary role that owns the database, like on a real server:
		// what a superuser owns cannot be dropped.
		url = testdb.URL(t)
		a, err := pgx.Connect(context.Background(), url)
		if err != nil {
			t.Fatal(err)
		}
		_, err = a.Exec(context.Background(), `CREATE ROLE restorer LOGIN PASSWORD 'test-only'; ALTER DATABASE `+pgx.Identifier{a.Config().Database}.Sanitize()+` OWNER TO restorer`)
		_ = a.Close(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		url = strings.Replace(url, "postgres:postgres@", "restorer:test-only@", 1)
	}
	ctx := context.Background()
	c, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	do := func(q string) {
		t.Helper()
		if _, err := c.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	count := func(q string) (n int) {
		t.Helper()
		if err := c.QueryRow(ctx, q).Scan(&n); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return n
	}
	do(`CREATE TABLE things(id int PRIMARY KEY, name text)`)
	do(`INSERT INTO things SELECT n, repeat('x', 200) FROM generate_series(1, 5000) n`)
	h := &Helper{Log: t.Logf}
	dump := filepath.Join(t.TempDir(), "x.dump")
	if err := h.dumpDB(ctx, url, dump); err != nil {
		t.Skip("pg_dump does not fit this server: ", err)
	}
	// The newer version adds a table and changes the other one.
	do(`CREATE TABLE added(id int REFERENCES things(id))`)
	do(`DELETE FROM things WHERE id > 10`)
	// A damaged dump: the database stays as it is.
	b, _ := os.ReadFile(dump)
	bad := dump + ".bad"
	_ = os.WriteFile(bad, b[:len(b)*2/3], 0o600)
	if err := h.restoreDB(ctx, url, bad); err == nil {
		t.Fatal("a damaged dump was restored")
	}
	if n := count(`SELECT count(*) FROM things`); n != 10 || count(`SELECT count(*) FROM pg_tables WHERE tablename='added'`) != 1 {
		t.Fatalf("the database was changed: %d", n)
	}
	if err := h.restoreDB(ctx, url, dump); err != nil {
		t.Fatal(err)
	}
	if n := count(`SELECT count(*) FROM things`); n != 5000 || count(`SELECT count(*) FROM pg_tables WHERE tablename='added'`) != 0 {
		t.Fatalf("after the restore: %d", n)
	}
}

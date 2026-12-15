package store_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Migration 028: tokens of directory accounts made before 0.22 without an
// end (or with a later one) end within 90 days; local accounts keep theirs.
func TestDirectoryTokenCapMigration(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	s, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	local, err2 := s.CreateUser(ctx, store.NewUser{Username: "loc", Password: "long enough password", Role: store.RoleAdmin})
	if err2 != nil {
		t.Fatal(err2)
	}
	dir, err := s.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "ldap", Username: "pera", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	soon := time.Now().Add(10 * 24 * time.Hour)
	ins := func(user int64, name string, exp *time.Time) {
		if _, err := db.Exec(ctx, `INSERT INTO api_tokens(user_id, name, role, token_hash, created_at, expires_at) VALUES($1,$2,'admin',$3,now(),$4)`, user, name, "h-"+name, exp); err != nil {
			t.Fatal(err)
		}
	}
	far := time.Now().AddDate(1, 0, 0)
	ins(dir.ID, "dir-none", nil)
	ins(dir.ID, "dir-year", &far)
	ins(dir.ID, "dir-soon", &soon)
	ins(local.ID, "local-none", nil)
	sqlText, err := os.ReadFile("migrations/028_directory_token_cap.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, string(sqlText)); err != nil {
		t.Fatal(err)
	}
	limit := time.Now().Add(91 * 24 * time.Hour)
	for name, want := range map[string]string{"dir-none": "capped", "dir-year": "capped", "dir-soon": "kept", "local-none": "none"} {
		var exp *time.Time
		if err := db.QueryRow(ctx, `SELECT expires_at FROM api_tokens WHERE name=$1`, name).Scan(&exp); err != nil {
			t.Fatal(err)
		}
		switch {
		case want == "none" && exp != nil, want == "capped" && (exp == nil || exp.After(limit)), want == "kept" && (exp == nil || exp.Sub(soon).Abs() > time.Second):
			t.Fatalf("%s: expires %v, want %s", name, exp, want)
		}
	}
}

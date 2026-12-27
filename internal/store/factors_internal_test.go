package store

import (
	"bytes"
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Migration 045: the authenticator app an account has goes on working, also
// its guard against a second use, and nothing is left of a set-up that was
// never confirmed.
func TestFactorMigration(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	old := &Store{}
	if err := old.UseSecretKey(bytes.Repeat([]byte{7}, 32)); err != nil {
		t.Fatal(err)
	}
	secret := auth.NewTOTPSecret()
	tx, err := db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateTx(ctx, tx, 44); err != nil {
		t.Fatal(err)
	}
	ins := func(name string, enabled bool, sealed string, step int64) {
		if _, err := tx.Exec(ctx, `INSERT INTO users(username, password_hash, role, totp_enabled, totp_secret, totp_last_step, recovery_codes) VALUES($1,'','admin',$2,$3,$4,'{a,b}')`, name, enabled, sealed, step); err != nil {
			t.Fatal(err)
		}
	}
	ins("ana", true, old.box.seal("users.totp_secret", secret), 59000000)
	ins("never", false, old.box.seal("users.totp_secret", auth.NewTOTPSecret()), 0)
	ins("broken", true, "", 0)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.box = old.box
	for name, apps := range map[string]int{"ana": 1, "never": 0, "broken": 0} {
		u, err := s.UserByName(ctx, name)
		if err != nil {
			t.Fatal(err)
		}
		tf, err := s.GetTwoFactor(ctx, u.ID)
		if err != nil || len(tf.Apps) != apps || tf.Enabled != (apps > 0) || u.TOTPEnabled != tf.Enabled || len(tf.Codes) != 2 {
			t.Fatalf("%s: %+v %v", name, tf, err)
		}
		if name != "ana" {
			continue
		}
		a := tf.Apps[0]
		if a.Secret != secret || a.LastStep != 59000000 || a.CreatedAt != nil || a.LastUsedAt == nil {
			t.Fatalf("app %+v", a)
		}
		if ok, _ := s.UseTOTPStep(ctx, u.ID, a.ID, 59000000); ok {
			t.Fatal("a code used before the update is good again")
		}
	}
}

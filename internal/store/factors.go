package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/auth"
)

// The second factors of an account: authenticator apps (at least one once
// two-factor sign-in is set up; users.totp_enabled says so), security keys
// and passkeys that stand in for a code, and the recovery codes.

const (
	// MaxAuthenticators: every app adds a chance to guess a code.
	MaxAuthenticators = 5
	MaxSecurityKeys   = 10
	maxFactorName     = 60
	// sealTOTP is the purpose the secrets are sealed with, also those that
	// were made when an account had one app only.
	sealTOTP = "users.totp_secret"
)

var (
	// ErrLimit: the account has as many as possible.
	ErrLimit = fmt.Errorf("as many as possible already")
	// ErrLastAuthenticator: the only app of an account stays.
	ErrLastAuthenticator = fmt.Errorf("the only authenticator app")
	// ErrSessionEnded: the session of the request ended meanwhile (signed
	// out, password changed, second factor reset).
	ErrSessionEnded = fmt.Errorf("the session ended")
	// ErrFactorSet: two-factor sign-in was set up meanwhile.
	ErrFactorSet = errors.New("two-factor sign-in is already set up")
)

// Authenticator is an authenticator app of a user.
type Authenticator struct {
	ID         int64
	Name       string
	Secret     string // decrypted
	LastStep   int64
	CreatedAt  *time.Time // nil: older than 0.31
	LastUsedAt *time.Time
}

// SecurityKey is a security key or passkey of a user.
type SecurityKey struct {
	ID         int64
	Name       string
	CredID     string // base64url
	PublicKey  []byte
	Alg        int
	SignCount  uint32
	RPID       string // the host name it was made for
	CreatedAt  time.Time
	LastUsedAt *time.Time
}

// TwoFactor is a user's second factor state.
type TwoFactor struct {
	Enabled bool
	Apps    []Authenticator
	Codes   []string // hashes of unused recovery codes
}

// FactorName cleans the name of an app or a key.
func FactorName(name string) string {
	r := []rune(CleanDeviceName(name))
	if len(r) > maxFactorName {
		r = r[:maxFactorName]
	}
	return strings.TrimSpace(string(r))
}

// GetTwoFactor loads the second factor state with the decrypted secrets.
func (s *Store) GetTwoFactor(ctx context.Context, userID int64) (TwoFactor, error) {
	var t TwoFactor
	if err := s.db.QueryRow(ctx, `SELECT totp_enabled, recovery_codes FROM users WHERE id=$1`, userID).Scan(&t.Enabled, &t.Codes); err != nil {
		return t, notFound(err)
	}
	rows, err := s.db.Query(ctx, `SELECT id, name, secret, last_step, created_at, last_used_at FROM authenticators WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return t, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Authenticator
		var sealed string
		if err := rows.Scan(&a.ID, &a.Name, &sealed, &a.LastStep, &a.CreatedAt, &a.LastUsedAt); err != nil {
			return t, err
		}
		if a.Secret, err = s.box.open(sealTOTP, sealed); err != nil {
			return t, err
		}
		t.Apps = append(t.Apps, a)
	}
	return t, rows.Err()
}

// lockFactors locks the account for a change of its factors and checks that
// the session it comes from still exists. It reports whether two-factor
// sign-in is set up.
func lockFactors(ctx context.Context, tx pgx.Tx, userID int64, session string, now time.Time) (bool, error) {
	var enabled, disabled bool
	if err := tx.QueryRow(ctx, `SELECT totp_enabled, disabled FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&enabled, &disabled); err != nil {
		return false, notFound(err)
	}
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM sessions WHERE token_hash=$1 AND user_id=$2 AND expires_at>$3 FOR SHARE`, session, userID, now).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && disabled {
		return false, ErrSessionEnded
	}
	return enabled, err
}

func (s *Store) insertApp(ctx context.Context, tx pgx.Tx, userID int64, name, secret string, step int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO authenticators(user_id, name, secret, last_step, created_at, last_used_at) VALUES($1,$2,$3,$4,$5,$5)`,
		userID, FactorName(name), s.box.seal(sealTOTP, secret), step, s.now())
	return err
}

// EnableTOTP sets up two-factor sign-in: the first app, whose secret was
// confirmed by a code (step), and the hashes of new recovery codes.
func (s *Store) EnableTOTP(ctx context.Context, userID int64, session, name, secret string, step int64, recoveryHashes []string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	enabled, err := lockFactors(ctx, tx, userID, session, s.now())
	if err != nil {
		return err
	}
	if enabled {
		return ErrFactorSet
	}
	if err := s.insertApp(ctx, tx, userID, name, secret, step); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET totp_enabled=true, recovery_codes=$2 WHERE id=$1`, userID, recoveryHashes); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AddAuthenticator adds a further app whose secret was confirmed by a code.
func (s *Store) AddAuthenticator(ctx context.Context, userID int64, session, name, secret string, step int64) error {
	return s.changeFactors(ctx, userID, session, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM authenticators WHERE user_id=$1`, userID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxAuthenticators {
			return ErrLimit
		}
		return s.insertApp(ctx, tx, userID, name, secret, step)
	})
}

// changeFactors runs change on a locked account that has two-factor
// sign-in, in one transaction.
func (s *Store) changeFactors(ctx context.Context, userID int64, session string, change func(pgx.Tx) error) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	enabled, err := lockFactors(ctx, tx, userID, session, s.now())
	if err != nil {
		return err
	}
	if !enabled { // reset meanwhile: the first app comes with EnableTOTP
		return ErrSessionEnded
	}
	if err := change(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RemoveAuthenticator removes an app, never the last one.
func (s *Store) RemoveAuthenticator(ctx context.Context, userID int64, session string, id int64) error {
	return s.changeFactors(ctx, userID, session, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM authenticators WHERE user_id=$1 AND id=$2`, userID, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM authenticators WHERE user_id=$1`, userID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrLastAuthenticator
		}
		return nil
	})
}

// UseTOTPStep records the last accepted step of an app; it fails when
// another request used the same or a later step meanwhile (no replay).
func (s *Store) UseTOTPStep(ctx context.Context, userID, appID, step int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE authenticators SET last_step=$3, last_used_at=$4 WHERE user_id=$1 AND id=$2 AND last_step<$3`, userID, appID, step, s.now())
	return err == nil && tag.RowsAffected() == 1, err
}

// RenameFactor names an app or (key) a security key.
func (s *Store) RenameFactor(ctx context.Context, userID int64, key bool, id int64, name string) error {
	q := `UPDATE authenticators SET name=$3 WHERE user_id=$1 AND id=$2`
	if key {
		q = `UPDATE security_keys SET name=$3 WHERE user_id=$1 AND id=$2`
	}
	tag, err := s.db.Exec(ctx, q, userID, id, FactorName(name))
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// SecurityKeys lists the security keys and passkeys of a user.
func (s *Store) SecurityKeys(ctx context.Context, userID int64) ([]SecurityKey, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, cred_id, public_key, alg, sign_count, rp_id, created_at, last_used_at FROM security_keys WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SecurityKey
	for rows.Next() {
		var k SecurityKey
		if err := rows.Scan(&k.ID, &k.Name, &k.CredID, &k.PublicKey, &k.Alg, &k.SignCount, &k.RPID, &k.CreatedAt, &k.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// AddSecurityKey registers a key (ErrConflict: it is registered already).
func (s *Store) AddSecurityKey(ctx context.Context, userID int64, session string, k SecurityKey) error {
	return s.changeFactors(ctx, userID, session, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM security_keys WHERE user_id=$1`, userID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxSecurityKeys {
			return ErrLimit
		}
		_, err := tx.Exec(ctx, `INSERT INTO security_keys(user_id, name, cred_id, public_key, alg, sign_count, rp_id, created_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
			userID, FactorName(k.Name), k.CredID, k.PublicKey, k.Alg, int64(k.SignCount), k.RPID, s.now())
		if isUnique(err) {
			return ErrConflict
		}
		return err
	})
}

// UseSecurityKey records a use and the new signature counter; false when
// another request used the same or a later counter meanwhile.
func (s *Store) UseSecurityKey(ctx context.Context, userID, id int64, count uint32) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE security_keys SET sign_count=$3, last_used_at=$4 WHERE user_id=$1 AND id=$2 AND (sign_count<$3 OR sign_count=0 AND $3=0)`,
		userID, id, int64(count), s.now())
	return err == nil && tag.RowsAffected() == 1, err
}

// RemoveSecurityKey removes a key.
func (s *Store) RemoveSecurityKey(ctx context.Context, userID int64, session string, id int64) error {
	return s.changeFactors(ctx, userID, session, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM security_keys WHERE user_id=$1 AND id=$2`, userID, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// UseRecoveryCode consumes a recovery code.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, code string) (bool, error) {
	h := auth.HashRecoveryCode(code)
	tag, err := s.db.Exec(ctx, `UPDATE users SET recovery_codes=array_remove(recovery_codes,$2) WHERE id=$1 AND $2=ANY(recovery_codes)`, userID, h)
	return err == nil && tag.RowsAffected() == 1, err
}

// SetRecoveryCodes replaces the recovery codes.
func (s *Store) SetRecoveryCodes(ctx context.Context, userID int64, session string, hashes []string) error {
	return s.changeFactors(ctx, userID, session, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE users SET recovery_codes=$2 WHERE id=$1`, userID, hashes)
		return err
	})
}

// ResetTwoFactor removes every second factor (an administrator does this
// for a user who lost the phone); the user sets it up again at the next
// sign-in.
func (s *Store) ResetTwoFactor(ctx context.Context, userID int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := resetAccess(ctx, tx, userID, s.now()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// resetAccess ends everything somebody could still come in with who has the
// account now: second factors, sessions, API tokens, FullZit connections,
// and the work that waits.
func resetAccess(ctx context.Context, tx pgx.Tx, userID int64, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE users SET totp_enabled=false, recovery_codes='{}', known_epoch=known_epoch+1 WHERE id=$1`, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	for _, q := range []string{`DELETE FROM authenticators WHERE user_id=$1`, `DELETE FROM security_keys WHERE user_id=$1`, `DELETE FROM sessions WHERE user_id=$1`} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	if err := deleteTokensOf(ctx, tx, userID); err != nil {
		return err
	}
	return cancelWorkOf(ctx, tx, userID, now)
}

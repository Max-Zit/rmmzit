package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/max-zit/rmmzit/internal/auth"
)

// Session stages.
const (
	StageMFA  = "mfa"  // password verified, second factor pending
	StageFull = "full" // signed in
)

// MFATimeout is how long a password-verified sign-in waits for the code.
const MFATimeout = 5 * time.Minute

// Session is a sign-in.
type Session struct {
	Hash      string
	UserID    int64
	Stage     string
	CreatedAt time.Time
	LastSeen  time.Time
	ExpiresAt time.Time
	IP        string
	UserAgent string
	// Epoch of the user when the password was checked (PromoteSession
	// without a first step).
	Epoch int64
}

// CreateSession starts a session and returns the cookie value.
func (s *Store) CreateSession(ctx context.Context, userID int64, stage string, life time.Duration, ip, ua string) (string, *Session, error) {
	return createSession(ctx, s.db, s.now(), userID, stage, life, ip, ua)
}

// CreateSessionFor starts a session for a user whose sign-in was just
// checked. ErrSessionEnded: a new password, a reset or the end of the
// account came in between (its epoch went up).
func (s *Store) CreateSessionFor(ctx context.Context, u *User, stage string, life time.Duration, ip, ua string) (string, *Session, error) {
	return s.createSessionAt(ctx, u.ID, u.Epoch, stage, life, ip, ua)
}

func (s *Store) createSessionAt(ctx context.Context, userID, epoch int64, stage string, life time.Duration, ip, ua string) (string, *Session, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	// The lock waits for a change of the account that is on its way.
	var ok bool
	err = tx.QueryRow(ctx, `SELECT known_epoch=$2 AND NOT disabled FROM users WHERE id=$1 FOR SHARE`, userID, epoch).Scan(&ok)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", nil, err
	}
	if !ok {
		return "", nil, ErrSessionEnded
	}
	tok, x, err := createSession(ctx, tx, s.now(), userID, stage, life, ip, ua)
	if err != nil {
		return "", nil, err
	}
	return tok, x, tx.Commit(ctx)
}

// liveSession reports ErrSessionEnded when a session of a user is gone.
func liveSession(ctx context.Context, tx pgx.Tx, userID int64, hash string) error {
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=$1 AND user_id=$2)`, hash, userID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return ErrSessionEnded
	}
	return nil
}

func createSession(ctx context.Context, db interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}, now time.Time, userID int64, stage string, life time.Duration, ip, ua string) (string, *Session, error) {
	tok := auth.RandomToken(32)
	if len(ua) > 300 {
		ua = ua[:300]
	}
	x := &Session{Hash: auth.HashToken("session", tok), UserID: userID, Stage: stage, CreatedAt: now, LastSeen: now, ExpiresAt: now.Add(life), IP: ip, UserAgent: ua}
	_, err := db.Exec(ctx, `INSERT INTO sessions(token_hash, user_id, stage, created_at, last_seen, expires_at, ip, user_agent) VALUES($1,$2,$3,$4,$4,$5,$6,$7)`,
		x.Hash, userID, stage, now, x.ExpiresAt, ip, ua)
	return tok, x, err
}

// SessionByToken loads a session by cookie value; expired or idle sessions
// are deleted and reported as ErrNotFound. idle 0 disables the idle check.
func (s *Store) SessionByToken(ctx context.Context, tok string, idle time.Duration) (*Session, error) {
	if tok == "" {
		return nil, ErrNotFound
	}
	x := &Session{Hash: auth.HashToken("session", tok)}
	err := s.db.QueryRow(ctx, `SELECT user_id, stage, created_at, last_seen, expires_at, ip, user_agent FROM sessions WHERE token_hash=$1`, x.Hash).
		Scan(&x.UserID, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent)
	if err != nil {
		return nil, notFound(err)
	}
	now := s.now()
	if now.After(x.ExpiresAt) || (idle > 0 && x.Stage == StageFull && now.Sub(x.LastSeen) > idle) {
		_ = s.DeleteSession(ctx, x.Hash)
		return nil, ErrNotFound
	}
	return x, nil
}

// TouchSession updates the last activity (at most once a minute).
func (s *Store) TouchSession(ctx context.Context, x *Session) error {
	now := s.now()
	if now.Sub(x.LastSeen) < time.Minute {
		return nil
	}
	x.LastSeen = now
	_, err := s.db.Exec(ctx, `UPDATE sessions SET last_seen=$2 WHERE token_hash=$1`, x.Hash, now)
	return err
}

// PromoteSession turns a second-factor-pending sign-in into a full session
// under a NEW token (the pre-auth token must not become a session token).
func (s *Store) PromoteSession(ctx context.Context, x *Session, life time.Duration) (string, error) {
	if x.Hash == "" { // the password alone was enough: there is no first step
		tok, _, err := s.createSessionAt(ctx, x.UserID, x.Epoch, StageFull, life, x.IP, x.UserAgent)
		return tok, err
	}
	// Exactly one sign-in becomes one session, and only while it still
	// exists: a reset or a new password deletes it, also at this moment.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1 AND user_id=$2 AND expires_at>$3`, x.Hash, x.UserID, s.now())
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() != 1 {
		return "", ErrSessionEnded
	}
	tok, _, err := createSession(ctx, tx, s.now(), x.UserID, StageFull, life, x.IP, x.UserAgent)
	if err != nil {
		return "", err
	}
	return tok, tx.Commit(ctx)
}

// DeleteSession signs a session out.
func (s *Store) DeleteSession(ctx context.Context, hash string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE token_hash=$1`, hash)
	return err
}

// UserSessions lists the sessions of a user.
func (s *Store) UserSessions(ctx context.Context, userID int64) ([]Session, error) {
	rows, err := s.db.Query(ctx, `SELECT token_hash, stage, created_at, last_seen, expires_at, ip, user_agent FROM sessions WHERE user_id=$1 AND stage='full' ORDER BY last_seen DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Session
	for rows.Next() {
		x := Session{UserID: userID}
		if err := rows.Scan(&x.Hash, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// PurgeSessions deletes expired sessions.
func (s *Store) PurgeSessions(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sessions WHERE expires_at < $1`, s.now())
	return err
}

// SessionByHash returns a session by its hash while it has not expired
// (for long-lived connections that re-check the session they started with).
func (s *Store) SessionByHash(ctx context.Context, hash string) (*Session, error) {
	x := &Session{Hash: hash}
	err := s.db.QueryRow(ctx, `SELECT user_id, stage, created_at, last_seen, expires_at, ip, user_agent FROM sessions WHERE token_hash=$1`, hash).
		Scan(&x.UserID, &x.Stage, &x.CreatedAt, &x.LastSeen, &x.ExpiresAt, &x.IP, &x.UserAgent)
	if err != nil {
		return nil, notFound(err)
	}
	if s.now().After(x.ExpiresAt) {
		return nil, ErrNotFound
	}
	return x, nil
}

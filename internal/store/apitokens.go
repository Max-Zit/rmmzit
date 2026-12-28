package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
)

// TokenPrefix starts every API token.
const TokenPrefix = "czt_"

// APIToken is a personal API token (the secret is shown only once).
type APIToken struct {
	ID         int64
	UserID     int64
	Name       string
	Role       string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	LastUsedAt *time.Time
	// RunAsUser: the token may run scripts as the user signed in on a
	// Windows device (chosen when it is made, never changed later).
	RunAsUser bool
	// ConnectionID and ConnectionKind: the token belongs to a FullZit
	// connection (connections.go); it ends when the account it acts as is
	// no longer an administrator.
	ConnectionID   *int64
	ConnectionKind string
	// SourceAddress: the token works only from these addresses and networks
	// (with a space between them); "" = from everywhere.
	SourceAddress string
	// ManageAD: an action token of a connection that may manage domain
	// accounts.
	ManageAD bool
	// CreateAD: ... that may ask for new domain accounts.
	CreateAD bool
	// LanPassage: an action token of a connection that may open network
	// passages.
	LanPassage bool
}

const tokenCols = `id, user_id, name, role, created_at, expires_at, last_used_at, run_as_user, connection_id, connection_kind, source_address, manage_ad, create_ad, lan_passage` // #nosec G101 -- column names

func scanToken(row interface{ Scan(...any) error }) (*APIToken, error) {
	var t APIToken
	if err := row.Scan(&t.ID, &t.UserID, &t.Name, &t.Role, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.RunAsUser,
		&t.ConnectionID, &t.ConnectionKind, &t.SourceAddress, &t.ManageAD, &t.CreateAD, &t.LanPassage); err != nil {
		return nil, notFound(err)
	}
	return &t, nil
}

// APITokenOptions are the choices made when a token is created.
type APITokenOptions struct {
	RunAsUser bool // may run scripts as the signed-in user (needs a technician or administrator role)
	// SourceAddress limits it to addresses and networks (checked before,
	// with a space between them; "": everywhere).
	SourceAddress string
	// Session is the hash of the session it is made in, which must still
	// exist ("": not made in a browser).
	Session string
}

var roleRank = map[string]int{RoleReadOnly: 1, RoleTechnician: 2, RoleAdmin: 3}

// CreateAPIToken makes a token for a user; days 0 means it never expires.
// MaxDirectoryTokenDays is the longest validity of an API token of an
// account of Active Directory / LDAP or single sign-on.
const MaxDirectoryTokenDays = 90

func (s *Store) CreateAPIToken(ctx context.Context, u *User, name, role string, days int) (string, *APIToken, error) {
	return s.CreateAPITokenWith(ctx, u, name, role, days, APITokenOptions{})
}

// CreateAPITokenWith is CreateAPIToken with the options of the token.
func (s *Store) CreateAPITokenWith(ctx context.Context, u *User, name, role string, days int, opt APITokenOptions) (string, *APIToken, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "" || len(name) > 100:
		return "", nil, errors.New("name the token (for example the tool that uses it)")
	case !ValidRole(role):
		return "", nil, errors.New("choose a role")
	case roleRank[role] > roleRank[u.Role]:
		return "", nil, errors.New("a token cannot have more rights than your own role")
	case days < 0 || days > 3650:
		return "", nil, errors.New("the validity must be 0 (no end) to 3650 days")
	case u.Source != "" && u.Source != "local" && (days == 0 || days > MaxDirectoryTokenDays):
		// The directory decides who may still sign in; RMMZit learns of a
		// person who left only at a sign-in, so their tokens end by
		// themselves.
		return "", nil, errors.New("tokens of Active Directory / LDAP or single sign-on accounts are valid for 1 to 90 days")
	case opt.RunAsUser && roleRank[role] < roleRank[RoleTechnician]:
		return "", nil, errors.New("only a technician or administrator token can run scripts as the signed-in user")
	}
	t := &APIToken{UserID: u.ID, Name: name, Role: role, CreatedAt: s.now(), RunAsUser: opt.RunAsUser, SourceAddress: opt.SourceAddress}
	if days > 0 {
		e := t.CreatedAt.AddDate(0, 0, days)
		t.ExpiresAt = &e
	}
	secret := TokenPrefix + auth.RandomToken(32)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	if opt.Session != "" {
		// A reset of the account that is on its way deletes all tokens; a
		// token made after it must not come out of a session it ended.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR SHARE`, u.ID); err != nil {
			return "", nil, err
		}
		if err := liveSession(ctx, tx, u.ID, opt.Session); err != nil {
			return "", nil, err
		}
	}
	err = tx.QueryRow(ctx, `INSERT INTO api_tokens(user_id, name, role, token_hash, created_at, expires_at, run_as_user, source_address) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		t.UserID, t.Name, t.Role, auth.HashToken("api", secret), t.CreatedAt, t.ExpiresAt, t.RunAsUser, t.SourceAddress).Scan(&t.ID)
	if err != nil {
		return "", nil, err
	}
	return secret, t, tx.Commit(ctx)
}

// APITokens lists the tokens of a user.
func (s *Store) APITokens(ctx context.Context, userID int64) ([]APIToken, error) {
	rows, err := s.db.Query(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// APITokenByID loads a token.
func (s *Store) APITokenByID(ctx context.Context, id int64) (*APIToken, error) {
	return scanToken(s.db.QueryRow(ctx, `SELECT `+tokenCols+` FROM api_tokens WHERE id=$1`, id))
}

// DeleteAPIToken removes a token of a user. A token of a FullZit connection
// ends the whole connection.
func (s *Store) DeleteAPIToken(ctx context.Context, userID, id int64) error {
	conn, err := s.db.Exec(ctx, `DELETE FROM fullzit_connections WHERE id=(SELECT connection_id FROM api_tokens WHERE id=$1 AND user_id=$2)`, id, userID)
	if err != nil || conn.RowsAffected() > 0 {
		return err
	}
	tag, err := s.db.Exec(ctx, `DELETE FROM api_tokens WHERE id=$1 AND user_id=$2`, id, userID)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// TokenExpired reports whether secret is a token that exists but has run
// out (TokenUser refused it). It changes nothing.
func (s *Store) TokenExpired(ctx context.Context, secret string) bool {
	if !strings.HasPrefix(secret, TokenPrefix) || len(secret) > 200 {
		return false
	}
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM api_tokens WHERE token_hash=$1 AND expires_at IS NOT NULL AND expires_at <= $2`,
		auth.HashToken("api", secret), s.now()).Scan(&n)
	return err == nil && n > 0
}

// TokenUser authenticates a token: the user it acts as, with the token's
// role if that is lower than the user's, and the token.
func (s *Store) TokenUser(ctx context.Context, secret string) (*User, *APIToken, error) {
	if !strings.HasPrefix(secret, TokenPrefix) || len(secret) > 200 {
		return nil, nil, ErrNotFound
	}
	t, err := scanToken(s.db.QueryRow(ctx, `UPDATE api_tokens SET last_used_at=$2 WHERE token_hash=$1 AND (expires_at IS NULL OR expires_at > $2)
		RETURNING `+tokenCols, auth.HashToken("api", secret), s.now()))
	if err != nil {
		return nil, nil, err
	}
	u, err := s.UserByID(ctx, t.UserID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, nil, err // the database, not the token
	}
	if err == nil && t.ConnectionID != nil && (u.Disabled || !u.IsAdmin()) {
		// The approver may no longer allow it: the connection ends for good.
		_ = s.EndConnection(ctx, *t.ConnectionID)
		return nil, nil, ErrNotFound
	}
	if err != nil || u.Disabled {
		return nil, nil, ErrNotFound
	}
	if roleRank[t.Role] < roleRank[u.Role] {
		// An administrator's token with a lower role still sees every customer.
		if u.IsAdmin() {
			u.AllCustomers = true
		}
		u.Role = t.Role
	}
	return u, t, nil
}

// TokenExists reports whether the API token id is not deleted (it may have
// expired: work queued before that still runs). A token of a FullZit
// connection also needs an approver who is still an active administrator.
func (s *Store) TokenExists(ctx context.Context, id int64) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_tokens t JOIN users u ON u.id=t.user_id
		WHERE t.id=$1 AND (t.connection_id IS NULL OR (u.role='admin' AND NOT u.disabled)))`, id).Scan(&ok)
	return ok, err
}

// TokenManagesAD reports whether the token id may manage domain accounts
// (create: make new ones) now: ordinary tokens may (their role decides), a token of a FullZit
// connection only with that right.
func (s *Store) TokenManagesAD(ctx context.Context, id int64, create bool) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT COALESCE((SELECT connection_id IS NULL OR CASE WHEN $2 THEN create_ad ELSE manage_ad END FROM api_tokens WHERE id=$1), false)`, id, create).Scan(&ok)
	return ok, err
}

// RunAsUserTokenValid reports whether the token id may still run scripts
// as the signed-in user: it exists, has not expired, has that option, and
// its account is enabled with a technician or administrator role (the
// lower of the token's and the account's). A task queued by a token is
// checked again with this when it runs.
func (s *Store) RunAsUserTokenValid(ctx context.Context, id int64) (bool, error) {
	var tokRole, userRole string
	var expires *time.Time
	var runAsUser, disabled, conn bool
	err := s.db.QueryRow(ctx, `SELECT t.role, t.expires_at, t.run_as_user, u.role, u.disabled, t.connection_id IS NOT NULL FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1`, id).
		Scan(&tokRole, &expires, &runAsUser, &userRole, &disabled, &conn)
	if errors.Is(notFound(err), ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if conn && userRole != RoleAdmin {
		return false, nil
	}
	role := min(roleRank[tokRole], roleRank[userRole])
	return runAsUser && !disabled && role >= roleRank[RoleTechnician] && (expires == nil || expires.After(s.now())), nil
}

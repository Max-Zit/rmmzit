package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/auth"
)

// The kinds of the tokens of a FullZit connection.
const (
	ConnRead   = "read"
	ConnAction = "action"
)

// ConnectionDays is how long the tokens of a connection are valid; for an
// approver of a directory MaxDirectoryTokenDays counts.
const ConnectionDays = 365

// Connection is a FullZit that an administrator connected.
type Connection struct {
	ID        int64
	Origin    string // https://host[:port]
	Name      string
	UserID    int64
	Approver  string
	CreatedAt time.Time
	RenewedAt time.Time
	ExpiresAt time.Time
	Address   string // the tokens are limited to it ("" = not limited)
	LastUsed  *time.Time
	Actions   bool // it has an action token
	RunAsUser bool // ... that may run scripts as the signed-in user
	ManageAD  bool // ... that may manage domain accounts
	CreateAD  bool // ... that may ask for new domain accounts
	// LanPassage: ... that may open network passages (passages.go).
	LanPassage bool
	// AddressSet: an administrator entered Address.
	AddressSet bool
}

// ConnectionGrant is what an administrator allowed.
type ConnectionGrant struct {
	Origin     string
	Name       string
	TokenName  string
	Approver   int64
	Actions    bool
	RunAsUser  bool
	ManageAD   bool
	CreateAD   bool
	Address    string
	LanPassage bool
	AddressSet bool
}

// ErrNotAllowed: the approver may not (or no longer) connect a FullZit.
var ErrNotAllowed = fmt.Errorf("the approver is not an active %s", RoleAdmin)

const connCols = `c.id, c.origin, c.name, c.user_id, u.username, c.created_at, c.renewed_at, c.expires_at, c.address,
	(SELECT max(t.last_used_at) FROM api_tokens t WHERE t.connection_id=c.id),
	a.id IS NOT NULL, COALESCE(a.run_as_user, false), COALESCE(a.manage_ad, false), COALESCE(a.create_ad, false), COALESCE(a.lan_passage, false), c.address_set`

const connFrom = ` FROM fullzit_connections c JOIN users u ON u.id=c.user_id
	LEFT JOIN api_tokens a ON a.connection_id=c.id AND a.connection_kind='action'`

func scanConn(row interface{ Scan(...any) error }) (*Connection, error) {
	var c Connection
	if err := row.Scan(&c.ID, &c.Origin, &c.Name, &c.UserID, &c.Approver, &c.CreatedAt, &c.RenewedAt, &c.ExpiresAt, &c.Address,
		&c.LastUsed, &c.Actions, &c.RunAsUser, &c.ManageAD, &c.CreateAD, &c.LanPassage, &c.AddressSet); err != nil {
		return nil, notFound(err)
	}
	return &c, nil
}

// Connections lists the connected FullZits.
func (s *Store) Connections(ctx context.Context) ([]Connection, error) {
	rows, err := s.db.Query(ctx, `SELECT `+connCols+connFrom+` ORDER BY c.origin`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Connection
	for rows.Next() {
		c, err := scanConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// ConnectionByOrigin is the connection of a FullZit address (ErrNotFound:
// the address is not known).
func (s *Store) ConnectionByOrigin(ctx context.Context, origin string) (*Connection, error) {
	return scanConn(s.db.QueryRow(ctx, `SELECT `+connCols+connFrom+` WHERE c.origin=$1`, origin))
}

// ConnectionByID is a connection by its ID.
func (s *Store) ConnectionByID(ctx context.Context, id int64) (*Connection, error) {
	return scanConn(s.db.QueryRow(ctx, `SELECT `+connCols+connFrom+` WHERE c.id=$1`, id))
}

// Connect makes or renews the connection of g.Origin and its tokens. A
// renewal keeps the token records (their queued work, idempotency keys and
// approvals stay) and gives them new secrets, dates, rights and approver.
// known reports whether the address was connected before.
func (s *Store) Connect(ctx context.Context, g ConnectionGrant) (c *Connection, readSecret, actionSecret string, known bool, err error) {
	fail := func(err error) (*Connection, string, string, bool, error) { return nil, "", "", false, err }
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7263005)`); err != nil {
		return fail(err)
	}
	// The approver as they are now, not as they were at Allow.
	var role, source string
	var disabled bool
	err = tx.QueryRow(ctx, `SELECT role, COALESCE(source, ''), disabled FROM users WHERE id=$1 FOR SHARE`, g.Approver).Scan(&role, &source, &disabled)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (disabled || role != RoleAdmin) {
		return fail(ErrNotAllowed)
	}
	if err != nil {
		return fail(err)
	}
	days := ConnectionDays
	if source != "" && source != "local" {
		days = MaxDirectoryTokenDays
	}
	now := s.now()
	expires := now.AddDate(0, 0, days)
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO fullzit_connections(origin, name, user_id, created_at, renewed_at, expires_at, address, address_set) VALUES($1,$2,$3,$4,$4,$5,$6,$7)
		ON CONFLICT (origin) DO UPDATE SET name=EXCLUDED.name, user_id=EXCLUDED.user_id, renewed_at=EXCLUDED.renewed_at, expires_at=EXCLUDED.expires_at, address=EXCLUDED.address, address_set=EXCLUDED.address_set
		RETURNING id, (xmax <> 0)`, g.Origin, g.Name, g.Approver, now, expires, g.Address, g.AddressSet).Scan(&id, &known)
	if err != nil {
		return fail(err)
	}
	put := func(kind, tokRole string, runAsUser, manageAD, createAD, lan bool) (string, error) {
		secret := TokenPrefix + auth.RandomToken(32)
		_, err := tx.Exec(ctx, `INSERT INTO api_tokens(user_id, name, role, token_hash, created_at, expires_at, run_as_user, manage_ad, connection_id, connection_kind, source_address, lan_passage, create_ad)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (connection_id, connection_kind) WHERE connection_id IS NOT NULL
			DO UPDATE SET user_id=EXCLUDED.user_id, name=EXCLUDED.name, role=EXCLUDED.role, token_hash=EXCLUDED.token_hash, created_at=EXCLUDED.created_at,
				expires_at=EXCLUDED.expires_at, run_as_user=EXCLUDED.run_as_user, manage_ad=EXCLUDED.manage_ad, source_address=EXCLUDED.source_address, lan_passage=EXCLUDED.lan_passage, create_ad=EXCLUDED.create_ad`,
			g.Approver, g.TokenName, tokRole, auth.HashToken("api", secret), now, expires, runAsUser, manageAD, id, kind, g.Address, lan, createAD)
		return secret, err
	}
	if readSecret, err = put(ConnRead, RoleReadOnly, false, false, false, false); err != nil {
		return fail(err)
	}
	if g.Actions {
		if actionSecret, err = put(ConnAction, RoleTechnician, g.RunAsUser, g.ManageAD, g.CreateAD, g.LanPassage); err != nil {
			return fail(err)
		}
	} else if _, err = tx.Exec(ctx, `DELETE FROM api_tokens WHERE connection_id=$1 AND connection_kind='action'`, id); err != nil {
		return fail(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fail(err)
	}
	c, err = s.ConnectionByID(ctx, id)
	if err != nil {
		return fail(err)
	}
	return c, readSecret, actionSecret, known, nil
}

// SetConnectionAddress limits the tokens of a connection to addresses
// ("": no limit).
func (s *Store) SetConnectionAddress(ctx context.Context, id int64, address string) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE fullzit_connections SET address=$2, address_set=true WHERE id=$1`, id, address)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE api_tokens SET source_address=$2 WHERE connection_id=$1`, id, address)
		return err
	})
}

// EndConnection deletes a connection with its tokens; what they queued ends
// too (work of a deleted token does not run).
func (s *Store) EndConnection(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM fullzit_connections WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// LanPassage is a passage through the agent of a device to one address and
// port in its network.
type LanPassage struct {
	ID         int64
	DeviceID   int64
	Device     string // its name (lists)
	SiteID     int64  // where the device was when it was asked for
	CustomerID int64
	Customer   string
	Site       string
	TokenID    int64
	CreatedBy  string
	Address    string
	Port       int
	Minutes    int
	Reason     string
	Status     string // pending_approval, open, ended, refused
	// Approved: an administrator allowed this address (else it is the
	// default gateway of the device, which the agent checks).
	Approved   bool
	ApprovedBy string
	CreatedAt  time.Time
	ExpiresAt  time.Time // of the request while it waits
	EndedAt    *time.Time
	EndReason  string
	// What went through it.
	Connections        int
	BytesTo, BytesFrom int64
}

// Active reports a passage that waits or is open.
func (p *LanPassage) Active() bool { return p.Status == StatusPending || p.Status == PassageOpen }

// Passage states besides StatusPending.
const (
	PassageOpen    = "open"
	PassageEnded   = "ended"
	PassageRefused = "refused"
)

// ErrTooMany: the limit of passages is reached.
var ErrTooMany = errors.New("too many at once")

const lanCols = `p.id, p.device_id, ` + DeviceLabel + `, p.site_id, p.customer_id, c.name, x.name, p.token_id, p.created_by, p.address, p.port, p.minutes, p.reason,
	p.status, p.approved, p.approved_by, p.created_at, p.expires_at, p.ended_at, p.end_reason, p.connections, p.bytes_to, p.bytes_from`

const lanFrom = ` FROM lan_passages p JOIN devices d ON d.id=p.device_id JOIN sites x ON x.id=d.site_id JOIN customers c ON c.id=x.customer_id `

func scanPassage(row interface{ Scan(...any) error }) (*LanPassage, error) {
	var p LanPassage
	err := row.Scan(&p.ID, &p.DeviceID, &p.Device, &p.SiteID, &p.CustomerID, &p.Customer, &p.Site, &p.TokenID, &p.CreatedBy, &p.Address, &p.Port, &p.Minutes, &p.Reason,
		&p.Status, &p.Approved, &p.ApprovedBy, &p.CreatedAt, &p.ExpiresAt, &p.EndedAt, &p.EndReason, &p.Connections, &p.BytesTo, &p.BytesFrom)
	return &p, notFound(err)
}

// AddPassage stores a passage unless the customer has maxActive already.
func (s *Store) AddPassage(ctx context.Context, p *LanPassage, maxActive int) error {
	return pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// Counted and stored one at a time.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7263006)`); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM lan_passages WHERE customer_id=$1 AND status IN ('pending_approval', 'open') AND expires_at > $2`, p.CustomerID, s.now()).Scan(&n); err != nil {
			return err
		}
		if n >= maxActive {
			return ErrTooMany
		}
		p.CreatedAt = s.now()
		return tx.QueryRow(ctx, `INSERT INTO lan_passages(device_id, site_id, customer_id, token_id, created_by, address, port, minutes, reason, status, created_at, expires_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id`, p.DeviceID, p.SiteID, p.CustomerID, p.TokenID, p.CreatedBy, p.Address, p.Port, p.Minutes, p.Reason,
			p.Status, p.CreatedAt, p.ExpiresAt).Scan(&p.ID)
	})
}

// Passage loads a passage.
func (s *Store) Passage(ctx context.Context, id int64) (*LanPassage, error) {
	return scanPassage(s.db.QueryRow(ctx, `SELECT `+lanCols+lanFrom+`WHERE p.id=$1`, id))
}

// Passages lists passages, active ones first: of a device (0: all).
func (s *Store) Passages(ctx context.Context, deviceID int64, limit int) ([]LanPassage, error) {
	rows, err := s.db.Query(ctx, `SELECT `+lanCols+lanFrom+`WHERE ($1::bigint=0 OR p.device_id=$1)
		ORDER BY p.status IN ('pending_approval', 'open') DESC, p.id DESC LIMIT $2`, deviceID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LanPassage
	for rows.Next() {
		p, err := scanPassage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// ApprovePassage opens a waiting passage; its minutes start now.
func (s *Store) ApprovePassage(ctx context.Context, id int64, by string) (bool, error) {
	now := s.now()
	tag, err := s.db.Exec(ctx, `UPDATE lan_passages SET status='open', approved=true, approved_by=$2, expires_at=$3::timestamptz + make_interval(mins => minutes)
		WHERE id=$1 AND status='pending_approval' AND expires_at > $3`, id, by, now)
	return tag.RowsAffected() == 1, err
}

// EndPassage ends a passage that waits or is open (status PassageEnded or
// PassageRefused); it reports whether it did.
func (s *Store) EndPassage(ctx context.Context, id int64, status, reason string) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE lan_passages SET status=$2, end_reason=$3, ended_at=$4 WHERE id=$1 AND status IN ('pending_approval', 'open')`, id, status, reason, s.now())
	return tag.RowsAffected() == 1, err
}

// PassagesOver lists the passages whose time is over but that have no end yet.
func (s *Store) PassagesOver(ctx context.Context) ([]LanPassage, error) {
	rows, err := s.db.Query(ctx, `SELECT `+lanCols+lanFrom+`WHERE p.status IN ('pending_approval', 'open') AND p.expires_at <= $1`, s.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LanPassage
	for rows.Next() {
		p, err := scanPassage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

// PassagesKept is how long ended passages are listed (the audit log has
// them as long as it is kept).
const PassagesKept = 180 * 24 * time.Hour

// PurgePassages deletes old ended passages.
func (s *Store) PurgePassages(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM lan_passages WHERE status IN ('ended', 'refused') AND ended_at < $1`, s.now().Add(-PassagesKept))
	return err
}

// WaitingPassages counts the passages that wait for an administrator.
func (s *Store) WaitingPassages(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM lan_passages WHERE status='pending_approval' AND expires_at > $1`, s.now()).Scan(&n)
	return n, err
}

// CountPassage adds a connection and bytes to a passage; it returns how
// many connections it has had.
func (s *Store) CountPassage(ctx context.Context, id int64, conns int, to, from int64) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `UPDATE lan_passages SET connections=connections+$2, bytes_to=bytes_to+$3, bytes_from=bytes_from+$4 WHERE id=$1 RETURNING connections`, id, conns, to, from).Scan(&n)
	return n, notFound(err)
}

// SiteLanUntil is until when passages into the network of a site are
// allowed (nil: they are not).
func (s *Store) SiteLanUntil(ctx context.Context, siteID int64) (*time.Time, error) {
	var t *time.Time
	err := s.db.QueryRow(ctx, `SELECT lan_passage_until FROM sites WHERE id=$1`, siteID).Scan(&t)
	if err != nil {
		return nil, notFound(err)
	}
	if t != nil && !t.After(s.now()) {
		return nil, nil
	}
	return t, nil
}

// SetSiteLanUntil allows passages into a site's network until t (nil: no
// longer).
func (s *Store) SetSiteLanUntil(ctx context.Context, siteID int64, t *time.Time) error {
	tag, err := s.db.Exec(ctx, `UPDATE sites SET lan_passage_until=$2 WHERE id=$1`, siteID, t)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// LanTokenStill reports whether a token still exists, is valid, may open
// passages, is tied to an address and acts for an active administrator.
func (s *Store) LanTokenStill(ctx context.Context, id int64) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM api_tokens t JOIN users u ON u.id=t.user_id WHERE t.id=$1 AND t.lan_passage AND t.source_address<>''
		AND (t.expires_at IS NULL OR t.expires_at > $2) AND NOT u.disabled AND u.role='admin')`, id, s.now()).Scan(&ok)
	return ok, err
}

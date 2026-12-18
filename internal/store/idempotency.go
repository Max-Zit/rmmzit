package store

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Idempotency-Key of the API: the first call with a key reserves it; a
// repeat with the same key from the same token within IdempotencyTTL gets
// the stored answer.

// IdempotencyTTL is how long an answer is kept for a repeat.
const IdempotencyTTL = 24 * time.Hour

// idemStale is when a reservation whose call never finished (the server
// stopped in between) may be taken over.
const idemStale = 10 * time.Minute

// Idempotent is the state of a key that another call holds.
type Idempotent struct {
	SameRequest bool   // the same method, path and body
	Pending     bool   // the first call still runs
	Status      int    // its answer (when not pending)
	Body        []byte // its answer (when not pending)
}

// ReserveIdempotency reserves key for a call. It returns nil when the
// caller holds the key now (a new key, or an expired or abandoned one),
// else the state of the earlier call.
func (s *Store) ReserveIdempotency(ctx context.Context, tokenID int64, key string, hash []byte) (*Idempotent, error) {
	now := s.now()
	var mine bool
	err := s.db.QueryRow(ctx, `INSERT INTO api_idempotency(token_id, key, request_hash, status, body, created_at) VALUES($1,$2,$3,0,NULL,$4)
		ON CONFLICT (token_id, key) DO UPDATE SET request_hash=EXCLUDED.request_hash, status=0, body=NULL, created_at=EXCLUDED.created_at
		WHERE api_idempotency.created_at <= $5 OR (api_idempotency.status=0 AND api_idempotency.created_at <= $6)
		RETURNING true`, tokenID, key, hash, now, now.Add(-IdempotencyTTL), now.Add(-idemStale)).Scan(&mine)
	if err == nil {
		return nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var x Idempotent
	var h []byte
	if err := s.db.QueryRow(ctx, `SELECT request_hash, status, COALESCE(body, ''::bytea) FROM api_idempotency WHERE token_id=$1 AND key=$2`, tokenID, key).
		Scan(&h, &x.Status, &x.Body); err != nil {
		return nil, notFound(err)
	}
	x.SameRequest, x.Pending = bytes.Equal(h, hash), x.Status == 0
	return &x, nil
}

// FinishIdempotency stores the answer of the call that holds key.
func (s *Store) FinishIdempotency(ctx context.Context, tokenID int64, key string, status int, body []byte) error {
	_, err := s.db.Exec(ctx, `UPDATE api_idempotency SET status=$3, body=$4 WHERE token_id=$1 AND key=$2 AND status=0`, tokenID, key, status, body)
	return err
}

// ReleaseIdempotency frees a key whose call failed on the server side, so
// a retry runs it again.
func (s *Store) ReleaseIdempotency(ctx context.Context, tokenID int64, key string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM api_idempotency WHERE token_id=$1 AND key=$2 AND status=0`, tokenID, key)
	return err
}

// PurgeIdempotency deletes answers older than IdempotencyTTL.
func (s *Store) PurgeIdempotency(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM api_idempotency WHERE created_at <= $1`, s.now().Add(-IdempotencyTTL))
	return err
}

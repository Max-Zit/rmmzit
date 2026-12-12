package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/max-zit/rmmzit/internal/store"
)

// Only a token that does not match is ErrTokenInvalid (the console counts
// it against the address); a database error is not.
func TestEnrollDeviceErrors(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	key := bytes.Repeat([]byte{7}, 32)
	if _, err := st.EnrollDevice(ctx, "no-such-token", key, "PC", "", "Windows 11", "0.21.0", "10.0.0.1"); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("wrong token: %v", err)
	}
	if _, err := st.Pool().Exec(ctx, `ALTER TABLE enrollment_tokens RENAME TO enrollment_tokens_gone`); err != nil {
		t.Fatal(err)
	}
	_, err := st.EnrollDevice(ctx, "no-such-token", key, "PC", "", "Windows 11", "0.21.0", "10.0.0.1")
	if err == nil || errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("database error reported as %v", err)
	}
}

package store

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/auth"
)

// Roles.
const (
	RoleAdmin      = "admin"      // everything, including users and settings
	RoleTechnician = "technician" // manage devices of the allowed customers
	RoleReadOnly   = "readonly"   // view the allowed customers
)

// ValidRole reports a known role.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleTechnician || r == RoleReadOnly }

// User is a console account.
type User struct {
	ID                 int64
	Username           string
	DisplayName        string
	Role               string
	AllCustomers       bool
	CustomerIDs        []int64
	TOTPEnabled        bool
	MustChangePassword bool
	Disabled           bool
	Lang               string
	CreatedAt          time.Time
	LastLoginAt        *time.Time
	// Source is local, ldap (Active Directory) or sso (single sign-on).
	Source string
	Email  string
	// UpdateHiddenVersion and UpdateHiddenUntil: the new-version notice this
	// administrator hid, and until when.
	UpdateHiddenVersion string
	UpdateHiddenUntil   *time.Time
}

// IsAdmin reports the admin role.
func (u *User) IsAdmin() bool { return u.Role == RoleAdmin }

// CanWrite reports whether the user may change things (not read-only).
func (u *User) CanWrite() bool { return u.Role == RoleAdmin || u.Role == RoleTechnician }

// SeesCustomer reports whether the user may see a customer.
func (u *User) SeesCustomer(id int64) bool {
	return u.Role == RoleAdmin || u.AllCustomers || slices.Contains(u.CustomerIDs, id)
}

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$`)

// ValidUsername checks the allowed characters of a username.
func ValidUsername(u string) error {
	if !usernameRE.MatchString(u) {
		return errors.New("the username must be 2–64 characters: letters, digits, dot, dash, underscore or @")
	}
	// Work and audit entries of the server itself carry this name.
	if strings.EqualFold(u, "system") {
		return errors.New("the username \"system\" is reserved")
	}
	return nil
}

// reservedName refuses names for new accounts that the work of the server
// itself carries ("policy <name>"); accounts that have one keep it.
func reservedName(u string) error {
	if strings.EqualFold(u, "policy") {
		return errors.New("the username \"policy\" is reserved")
	}
	return nil
}

const userCols = `id, username, display_name, role, all_customers, totp_enabled, must_change_password, disabled, lang, created_at, last_login_at, source, email, update_hidden_version, update_hidden_until`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.AllCustomers, &u.TOTPEnabled, &u.MustChangePassword,
		&u.Disabled, &u.Lang, &u.CreatedAt, &u.LastLoginAt, &u.Source, &u.Email, &u.UpdateHiddenVersion, &u.UpdateHiddenUntil)
	return u, err
}

func (s *Store) loadCustomers(ctx context.Context, u *User) error {
	rows, err := s.db.Query(ctx, `SELECT customer_id FROM user_customers WHERE user_id=$1 ORDER BY customer_id`, u.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	u.CustomerIDs = nil
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return err
		}
		u.CustomerIDs = append(u.CustomerIDs, id)
	}
	return rows.Err()
}

// UserCount is the number of accounts (0 = setup not done).
func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// NewUser describes an account to create.
type NewUser struct {
	Username, DisplayName, Password, Role string
	AllCustomers                          bool
	CustomerIDs                           []int64
	MustChangePassword                    bool
}

// CreateUser adds an account. The second factor is set up at the first sign-in.
func (s *Store) CreateUser(ctx context.Context, n NewUser) (*User, error) {
	n.Username = strings.TrimSpace(n.Username)
	if err := ValidUsername(n.Username); err != nil {
		return nil, err
	}
	if err := reservedName(n.Username); err != nil {
		return nil, err
	}
	if !ValidRole(n.Role) {
		return nil, errors.New("unknown role")
	}
	if err := auth.CheckPasswordPolicy(n.Password); err != nil {
		return nil, err
	}
	h, err := auth.HashPassword(n.Password)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO users(username, display_name, password_hash, role, all_customers, must_change_password)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING id`, n.Username, strings.TrimSpace(n.DisplayName), h, n.Role, n.AllCustomers, n.MustChangePassword).Scan(&id)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	for _, c := range n.CustomerIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO user_customers(user_id, customer_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, c); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

// UserByID loads an account.
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return u, s.loadCustomers(ctx, u)
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]*User, error) {
	rows, err := s.db.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY lower(username)`)
	if err != nil {
		return nil, err
	}
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, u := range out {
		if err := s.loadCustomers(ctx, u); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// CheckPassword verifies a sign-in. It returns ErrNotFound for unknown or
// disabled users and for a wrong password, and spends the same time in
// every case.
func (s *Store) CheckPassword(ctx context.Context, username, password string) (*User, error) {
	var id int64
	var hash string
	var disabled bool
	var source string
	err := s.db.QueryRow(ctx, `SELECT id, password_hash, disabled, source FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)).
		Scan(&id, &hash, &disabled, &source)
	if err == nil && source != "local" {
		auth.BurnTime(password)
		return nil, ErrNotFound // signs in through its directory
	}
	if err != nil {
		auth.BurnTime(password)
		return nil, notFound(err)
	}
	ok, err := auth.VerifyPassword(hash, password)
	if err != nil {
		return nil, err
	}
	if !ok || disabled {
		return nil, ErrNotFound
	}
	return s.UserByID(ctx, id)
}

// SetPassword changes a password and signs the user out everywhere else
// (keepSession is the hash of the session to keep, or "").
func (s *Store) SetPassword(ctx context.Context, userID int64, password string, mustChange bool, keepSession string) error {
	if err := auth.CheckPasswordPolicy(password); err != nil {
		return err
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// known_epoch: browsers known before no longer lift the username throttle.
	tag, err := tx.Exec(ctx, `UPDATE users SET password_hash=$2, must_change_password=$3, known_epoch=known_epoch+1 WHERE id=$1`, userID, h, mustChange)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2`, userID, keepSession); err != nil {
		return err
	}
	if keepSession == "" {
		// Set by an administrator (a lost or leaked password): the user's
		// API tokens end too, and what was queued with the account.
		if err := deleteTokensOf(ctx, tx, userID); err != nil {
			return err
		}
		if err := cancelWorkOf(ctx, tx, userID, s.now()); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// UpdateUser changes role, access and state of an account.
func (s *Store) UpdateUser(ctx context.Context, id int64, displayName, role string, allCustomers, disabled bool, customerIDs []int64) error {
	if !ValidRole(role) {
		return errors.New("unknown role")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Disabling an account also ends its known browsers (known_epoch).
	tag, err := tx.Exec(ctx, `UPDATE users SET display_name=$2, role=$3, all_customers=$4, disabled=$5,
		known_epoch=known_epoch+CASE WHEN $5 AND NOT disabled THEN 1 ELSE 0 END WHERE id=$1`,
		id, strings.TrimSpace(displayName), role, allCustomers, disabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_customers WHERE user_id=$1`, id); err != nil {
		return err
	}
	for _, c := range customerIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO user_customers(user_id, customer_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, c); err != nil {
			return err
		}
	}
	// A guard against removing the last way in.
	var admins int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return errors.New("at least one enabled administrator must remain")
	}
	if disabled {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
			return err
		}
		if err := cancelWorkOf(ctx, tx, id, s.now()); err != nil {
			return err
		}
	}
	if disabled || role != RoleAdmin {
		// FullZit connections need an active administrator behind them.
		if _, err := tx.Exec(ctx, `DELETE FROM fullzit_connections WHERE user_id=$1`, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SetLang stores the console language of a user.
func (s *Store) SetLang(ctx context.Context, userID int64, lang string) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET lang=$2 WHERE id=$1`, userID, lang)
	return err
}

// MarkLogin records a successful sign-in.
func (s *Store) MarkLogin(ctx context.Context, userID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET last_login_at=$2 WHERE id=$1`, userID, s.now())
	return err
}

// deleteTokensOf deletes the API tokens of a user and the FullZit
// connections they approved.
func deleteTokensOf(ctx context.Context, tx pgx.Tx, userID int64) error {
	if _, err := tx.Exec(ctx, `DELETE FROM fullzit_connections WHERE user_id=$1`, userID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM api_tokens WHERE user_id=$1`, userID)
	return err
}

// KnownEpoch returns the ID and the known-browser epoch of a username
// (ErrNotFound when there is none). The epoch goes up whenever the user's
// older "known browser" cookies must stop counting.
func (s *Store) KnownEpoch(ctx context.Context, username string) (id, epoch int64, err error) {
	err = s.db.QueryRow(ctx, `SELECT id, known_epoch FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)).Scan(&id, &epoch)
	return id, epoch, notFound(err)
}

// BumpKnownEpoch makes the user's older "known browser" cookies count as
// unknown (the user signed out everywhere).
func (s *Store) BumpKnownEpoch(ctx context.Context, userID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET known_epoch=known_epoch+1 WHERE id=$1`, userID)
	return err
}

// ErrOtherSource: the username belongs to an account of another source
// (a local account cannot be taken over by a directory sign-in).
var ErrOtherSource = errors.New("the account exists with another sign-in method")

// DirectoryUser is an account as a directory describes it at sign-in.
type DirectoryUser struct {
	Source       string // ldap or sso
	Username     string
	DisplayName  string
	Email        string
	Role         string
	AllCustomers bool
	CustomerIDs  []int64
}

// UpsertDirectoryUser creates a directory account at its first sign-in and
// refreshes its name, role and customers at every later one (the
// directory decides). Disabled accounts stay disabled.
func (s *Store) UpsertDirectoryUser(ctx context.Context, d DirectoryUser) (*User, error) {
	d.Username = strings.TrimSpace(d.Username)
	if err := ValidUsername(d.Username); err != nil {
		return nil, err
	}
	if !ValidRole(d.Role) || (d.Source != "ldap" && d.Source != "sso") {
		return nil, errors.New("bad directory account")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	var id int64
	var source string
	err = tx.QueryRow(ctx, `SELECT id, source FROM users WHERE lower(username)=lower($1) FOR UPDATE`, d.Username).Scan(&id, &source)
	switch {
	case err == nil && source != d.Source:
		return nil, ErrOtherSource
	case err == nil:
		_, err = tx.Exec(ctx, `UPDATE users SET display_name=$2, email=$3, role=$4, all_customers=$5 WHERE id=$1`,
			id, strings.TrimSpace(d.DisplayName), strings.TrimSpace(d.Email), d.Role, d.AllCustomers)
	case errors.Is(err, pgx.ErrNoRows):
		if err := reservedName(d.Username); err != nil {
			return nil, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO users(username, display_name, email, password_hash, role, all_customers, source)
			VALUES($1,$2,$3,'',$4,$5,$6) RETURNING id`, d.Username, strings.TrimSpace(d.DisplayName), strings.TrimSpace(d.Email), d.Role, d.AllCustomers, d.Source).Scan(&id)
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_customers WHERE user_id=$1`, id); err != nil {
		return nil, err
	}
	for _, c := range d.CustomerIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO user_customers(user_id, customer_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, id, c); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

// UserSource is the sign-in method of a username ("" when there is none).
func (s *Store) UserSource(ctx context.Context, username string) string {
	var src string
	_ = s.db.QueryRow(ctx, `SELECT source FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)).Scan(&src)
	return src
}

// HideUpdateNotice hides the notice of a new version for one user, until a
// time or a newer version.
func (s *Store) HideUpdateNotice(ctx context.Context, userID int64, version string, until time.Time) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET update_hidden_version=$2, update_hidden_until=$3 WHERE id=$1`, userID, version, until)
	return err
}

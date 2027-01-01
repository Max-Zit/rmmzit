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
	// SSOSubject: the person at the identity provider this account belongs
	// to ("" = not bound yet, or not a single sign-on account).
	SSOSubject string
	// RefusedAt: since when the directory no longer allows the account.
	RefusedAt *time.Time
	// Epoch goes up when older sign-ins must stop counting (a new password,
	// a reset): a sign-in that began before it makes no session.
	Epoch int64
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

const userCols = `id, username, display_name, role, all_customers, totp_enabled, must_change_password, disabled, lang, created_at, last_login_at, source, email, update_hidden_version, update_hidden_until, sso_subject, refused_at, known_epoch`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Role, &u.AllCustomers, &u.TOTPEnabled, &u.MustChangePassword,
		&u.Disabled, &u.Lang, &u.CreatedAt, &u.LastLoginAt, &u.Source, &u.Email, &u.UpdateHiddenVersion, &u.UpdateHiddenUntil, &u.SSOSubject, &u.RefusedAt, &u.Epoch)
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
	// First: the first administrator of a new server; refused with
	// ErrNotFirst when there is an account already.
	First bool
}

// ErrNotFirst: the server has an account already.
var ErrNotFirst = errors.New("the setup is already done")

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
	if n.First {
		// One at a time: the second one waits here and then sees the first.
		if _, err := tx.Exec(ctx, `LOCK TABLE users IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			return nil, err
		}
		var any bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users)`).Scan(&any); err != nil {
			return nil, err
		}
		if any {
			return nil, ErrNotFirst
		}
	}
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
	var id, epoch int64
	var hash string
	var disabled bool
	var source string
	err := s.db.QueryRow(ctx, `SELECT id, password_hash, disabled, source, known_epoch FROM users WHERE lower(username)=lower($1)`, strings.TrimSpace(username)).
		Scan(&id, &hash, &disabled, &source, &epoch)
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
	u, err := s.UserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	u.Epoch = epoch // of the password that was checked, not of a newer one
	return u, nil
}

// SetPassword changes a password and signs the user out everywhere else
// (keepSession is the hash of the session to keep, or ""). A user's own
// change needs that session still: one that ended meanwhile (an
// administrator set a new password) must not undo what ended it.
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
	if keepSession != "" {
		if err := liveSession(ctx, tx, userID, keepSession); err != nil {
			return err
		}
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
	// One at a time: two administrators who take the role from each other at
	// the same moment must not both see the other one as still there.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7263007)`); err != nil {
		return err
	}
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

// ErrOtherPerson: the username belongs to an account of somebody else at
// the identity provider (a name that was changed or given away again).
var ErrOtherPerson = errors.New("the account belongs to another person at the identity provider")

// DirectoryUser is an account as a directory describes it at sign-in.
type DirectoryUser struct {
	Source       string // ldap or sso
	Username     string
	DisplayName  string
	Email        string
	Role         string
	AllCustomers bool
	CustomerIDs  []int64
	// Issuer and Subject name the person for good (single sign-on; empty
	// when the provider sends nothing lasting).
	Issuer, Subject string
}

// directoryAccount finds and locks the account of a directory sign-in: that
// of the person (Subject), else the one with the username when it belongs to
// nobody else. ErrNotFound: there is none yet.
func directoryAccount(ctx context.Context, tx pgx.Tx, d *DirectoryUser) (id int64, role string, err error) {
	if d.Subject != "" {
		err = tx.QueryRow(ctx, `SELECT id, role FROM users WHERE source=$1 AND sso_issuer=$2 AND sso_subject=$3 FOR UPDATE`, d.Source, d.Issuer, d.Subject).Scan(&id, &role)
		if err == nil || !errors.Is(err, pgx.ErrNoRows) {
			return id, role, err
		}
	}
	var source, issuer, subject string
	err = tx.QueryRow(ctx, `SELECT id, role, source, sso_issuer, sso_subject FROM users WHERE lower(username)=lower($1) FOR UPDATE`, d.Username).
		Scan(&id, &role, &source, &issuer, &subject)
	switch {
	case err != nil:
		return 0, "", notFound(err)
	case source != d.Source:
		return 0, "", ErrOtherSource
	case subject != "" && issuer == d.Issuer && subject != d.Subject:
		// Another provider (the administrator changed it) has names of its
		// own: the account is bound anew.
		return 0, "", ErrOtherPerson
	}
	return id, role, nil
}

// RefuseDirectoryUser notes that the directory confirmed the person but
// does not allow them into RMMZit any more, and ends their sessions. The
// API tokens stay, but do not work until a sign-in is allowed again
// (Server.signInOff). It returns the account that had access until now
// (nil: none, or it was refused before).
func (s *Store) RefuseDirectoryUser(ctx context.Context, d DirectoryUser) (*User, error) {
	d.Username = strings.TrimSpace(d.Username)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	id, _, err := directoryAccount(ctx, tx, &d)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrOtherSource) || errors.Is(err, ErrOtherPerson) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET refused_at=$2, known_epoch=known_epoch+1 WHERE id=$1 AND refused_at IS NULL`, id, s.now())
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil || tag.RowsAffected() == 0 {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

// ForgetSSOSubject lets a single sign-on account be bound anew at the next
// sign-in with its username. That may be somebody else, so everything the
// person of until now could still come in with ends: sessions, second
// factors, API tokens, FullZit connections and work that waits.
func (s *Store) ForgetSSOSubject(ctx context.Context, id int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE users SET sso_issuer='', sso_subject='' WHERE id=$1 AND source='sso'`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err := resetAccess(ctx, tx, id, s.now()); err != nil {
		return err
	}
	return tx.Commit(ctx)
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
	id, role, err := directoryAccount(ctx, tx, &d)
	switch {
	case err == nil:
		// Without a subject (another provider that sends nothing lasting) the
		// binding to the old one stays.
		_, err = tx.Exec(ctx, `UPDATE users SET display_name=$2, email=$3, role=$4, all_customers=$5, refused_at=NULL,
			sso_issuer=CASE WHEN $7='' THEN sso_issuer ELSE $6 END, sso_subject=CASE WHEN $7='' THEN sso_subject ELSE $7 END WHERE id=$1`,
			id, strings.TrimSpace(d.DisplayName), strings.TrimSpace(d.Email), d.Role, d.AllCustomers, d.Issuer, d.Subject)
		if err == nil && d.Source == "sso" && role != d.Role {
			// Sessions that are open began with other rights.
			_, err = tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id)
		}
	case errors.Is(err, ErrNotFound):
		if err := reservedName(d.Username); err != nil {
			return nil, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO users(username, display_name, email, password_hash, role, all_customers, source, sso_issuer, sso_subject)
			VALUES($1,$2,$3,'',$4,$5,$6,$7,$8) RETURNING id`, d.Username, strings.TrimSpace(d.DisplayName), strings.TrimSpace(d.Email), d.Role, d.AllCustomers, d.Source, d.Issuer, d.Subject).Scan(&id)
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

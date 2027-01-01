package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/proto"
)

// Device is a managed machine.
type Device struct {
	ID           int64
	SiteID       int64
	Site         string
	CustomerID   int64
	Customer     string
	AgentID      string
	Hostname     string // what the console shows: Name, or the reported hostname
	Name         string // display name; empty = the hostname
	RealHostname string // the hostname the agent reports
	OS           string
	OSVersion    string
	OSBuild      string
	AgentVersion string
	LastUser     string
	BootTime     *time.Time
	RemoteIP     string
	// RemoteIPSince: since when the device connects from RemoteIP (nil: not
	// recorded yet).
	RemoteIPSince *time.Time
	EnrolledAt    time.Time
	LastSeenAt    *time.Time
	Connected     bool
	InventoryAt   *time.Time
	Inventory     *proto.Inventory
	LockedAt      *time.Time // locked (padlock): no removing, moving, renaming or device policy change
	LockedBy      string
	// Isolated: the agent blocks all network traffic but its channel to the
	// server, since IsolatedAt.
	Isolated   bool
	IsolatedAt *time.Time
	// DomainController as the agent reports it (nil: an agent before 0.28);
	// ADEnabled: an administrator switched the Active Directory actions on.
	DomainController *bool
	ADEnabled        bool
	// CustomerSince: when it moved here from another customer (nil: never).
	CustomerSince *time.Time
}

// Locked reports a locked device.
func (d *Device) Locked() bool { return d.LockedAt != nil }

// ErrDeviceLocked refuses a change to a locked device.
var ErrDeviceLocked = errors.New("the device is locked")

// Online reports a device seen within the window.
func (d *Device) Online(now time.Time, window time.Duration) bool {
	return d.Connected && d.LastSeenAt != nil && now.Sub(*d.LastSeenAt) < window
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.TrimSpace(s), "?")
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n-- // never cut a character in two
		}
		s = s[:n]
	}
	return s
}

// cleanHostname: a hostname as an agent reports it, without control and
// format characters (bidi overrides, zero-width marks) that could make
// one device look like another, at most 255 bytes.
func cleanHostname(h string) string {
	var b strings.Builder
	for _, r := range strings.ToValidUTF8(h, "") {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return clip(b.String(), 255)
}

// EnrollDevice consumes one use of an enrollment token and registers the
// agent key in the token's site, in one transaction.
func (s *Store) EnrollDevice(ctx context.Context, token string, pub []byte, hostname, name, osName, agentVersion, ip string) (*Device, error) {
	defer s.scopesChanged()
	if len(pub) != 32 {
		return nil, errors.New("bad agent key")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// The answer to an earlier try got lost: the same agent (the handshake
	// proved its key) asks again with the code it was enrolled with. It gets
	// its device; nothing is counted twice.
	var known int64
	err = tx.QueryRow(ctx, `SELECT d.id FROM devices d JOIN enrollment_tokens t ON t.id=d.token_id
		WHERE d.key_id=$1 AND d.public_key=$2 AND t.token_hash=$3 AND t.revoked_at IS NULL AND t.expires_at > $4`,
		proto.KeyID(pub), pub, auth.HashToken("enroll", token), s.now()).Scan(&known)
	if err == nil {
		_ = tx.Rollback(ctx) // gives its connection back before the next is taken
		return s.Device(ctx, known)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var siteID, tokenID int64
	err = tx.QueryRow(ctx, `UPDATE enrollment_tokens SET uses=uses+1
		WHERE token_hash=$1 AND revoked_at IS NULL AND expires_at > $2 AND uses < max_uses RETURNING site_id, id`,
		auth.HashToken("enroll", token), s.now()).Scan(&siteID, &tokenID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrTokenInvalid
	}
	if err != nil {
		return nil, err // a database error is no wrong token
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO devices(site_id, agent_id, hostname, name, os, key_id, public_key, token_id, agent_version, remote_ip, enrolled_at, remote_ip_since)
		VALUES($1, gen_random_uuid(), $2, $3, $4, $5, $6, $7, $8, $9, $10, $10) RETURNING id`,
		siteID, cleanHostname(hostname), CleanDeviceName(name), clip(osName, 200), proto.KeyID(pub), pub, tokenID, clip(agentVersion, 40), ip, s.now()).Scan(&id)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.Device(ctx, id)
}

// DeviceLabel is the SQL of the name the console shows for device d.
const DeviceLabel = `COALESCE(NULLIF(d.name, ''), d.hostname)`

const deviceCols = `d.id, d.site_id, x.name, x.customer_id, c.name, d.agent_id::text, ` + DeviceLabel + `, d.name, d.hostname, d.os, d.os_version, d.os_build,
	d.agent_version, d.last_user, d.boot_time, d.remote_ip, d.remote_ip_since, d.enrolled_at, d.last_seen_at, d.connected, d.inventory_at,
	d.locked_at, COALESCE(d.locked_by, ''), d.isolated, d.isolated_at, d.domain_controller, d.ad_enabled, d.customer_since`

const deviceFrom = ` FROM devices d JOIN sites x ON x.id=d.site_id JOIN customers c ON c.id=x.customer_id `

func scanDevice(row interface{ Scan(...any) error }, extra ...any) (*Device, error) {
	d := &Device{}
	dst := []any{&d.ID, &d.SiteID, &d.Site, &d.CustomerID, &d.Customer, &d.AgentID, &d.Hostname, &d.Name, &d.RealHostname, &d.OS, &d.OSVersion, &d.OSBuild,
		&d.AgentVersion, &d.LastUser, &d.BootTime, &d.RemoteIP, &d.RemoteIPSince, &d.EnrolledAt, &d.LastSeenAt, &d.Connected, &d.InventoryAt,
		&d.LockedAt, &d.LockedBy, &d.Isolated, &d.IsolatedAt, &d.DomainController, &d.ADEnabled, &d.CustomerSince}
	return d, row.Scan(append(dst, extra...)...)
}

// HiddenFrom reports whether something the device did at that time belongs
// to its former customer: only administrators see it.
func (d *Device) HiddenFrom(u *User, at time.Time) bool {
	return d.CustomerSince != nil && at.Before(*d.CustomerSince) && !u.IsAdmin()
}

// Device loads a device with its inventory.
func (s *Store) Device(ctx context.Context, id int64) (*Device, error) {
	var raw []byte
	d, err := scanDevice(s.db.QueryRow(ctx, `SELECT `+deviceCols+`, d.inventory`+deviceFrom+`WHERE d.id=$1`, id), &raw)
	if err != nil {
		return nil, notFound(err)
	}
	if raw != nil {
		d.Inventory = &proto.Inventory{}
		if err := json.Unmarshal(raw, d.Inventory); err != nil {
			d.Inventory = nil
		}
	}
	return d, nil
}

// DeviceByKey finds the device of an agent key.
func (s *Store) DeviceByKey(ctx context.Context, pub []byte) (*Device, error) {
	d, err := scanDevice(s.db.QueryRow(ctx, `SELECT `+deviceCols+deviceFrom+`WHERE d.key_id=$1`, proto.KeyID(pub)))
	return d, notFound(err)
}

// DeviceFilter selects devices.
type DeviceFilter struct {
	SiteID     int64
	CustomerID int64
	Query      string
	Limit      int
	Sort       string // a key of DeviceSorts; anything else: by customer, site and name
}

// DeviceSorts are the orders of the device list. The SQL comes only from
// this map, never from the request; the device ID keeps equal rows in a
// fixed order.
var DeviceSorts = map[string]string{
	"name":   `lower(` + DeviceLabel + `), d.id`,
	"-name":  `lower(` + DeviceLabel + `) DESC, d.id DESC`,
	"added":  `d.enrolled_at, d.id`,
	"-added": `d.enrolled_at DESC, d.id DESC`,
	"seen":   `d.last_seen_at NULLS FIRST, d.id`,
	"-seen":  `d.last_seen_at DESC NULLS LAST, d.id DESC`,
}

// deviceOrder is the order of the device list without a sort choice.
const deviceOrder = `lower(c.name), lower(x.name), lower(` + DeviceLabel + `)`

// Devices lists the devices the user may see.
func (s *Store) Devices(ctx context.Context, u *User, f DeviceFilter) ([]*Device, error) {
	if f.Limit <= 0 || f.Limit > 2000 {
		f.Limit = 500
	}
	order, ok := DeviceSorts[f.Sort]
	if !ok {
		order = deviceOrder
	}
	q := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(f.Query) + "%"
	rows, err := s.db.Query(ctx, `SELECT `+deviceCols+deviceFrom+`
		WHERE ($1 OR x.customer_id IN (SELECT customer_id FROM user_customers WHERE user_id=$2))
		  AND ($3::bigint = 0 OR d.site_id=$3) AND ($4::bigint = 0 OR x.customer_id=$4)
		  AND ($5 = '%%' OR d.hostname ILIKE $5 OR d.name ILIKE $5 OR d.last_user ILIKE $5 OR d.os ILIKE $5 OR c.name ILIKE $5)
		ORDER BY `+order+` LIMIT $6`,
		u.IsAdmin() || u.AllCustomers, u.ID, f.SiteID, f.CustomerID, q, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// AgentSeen records a hello or heartbeat; connected marks the channel state.
func (s *Store) AgentSeen(ctx context.Context, id int64, h *proto.Hello, ip string) error {
	return s.AgentSeenAt(ctx, id, h, ip, s.now())
}

// AgentSeenAt is AgentSeen with the time the message arrived.
func (s *Store) AgentSeenAt(ctx context.Context, id int64, h *proto.Hello, ip string, at time.Time) error {
	var boot *time.Time
	if h != nil && !h.BootTime.IsZero() {
		b := h.BootTime
		boot = &b
	}
	if h == nil {
		_, err := s.db.Exec(ctx, `UPDATE devices SET last_seen_at=$2, connected=true WHERE id=$1`, id, at)
		return err
	}
	_, err := s.db.Exec(ctx, `WITH d AS (UPDATE devices SET last_seen_at=$2, connected=true, remote_ip=$3,
		remote_ip_since=CASE WHEN remote_ip=$3 AND remote_ip_since IS NOT NULL THEN remote_ip_since ELSE $2 END, hostname=CASE WHEN $4<>'' THEN $4 ELSE hostname END,
		os=CASE WHEN $5<>'' THEN $5 ELSE os END, os_version=$6, os_build=$7, agent_version=$8, last_user=$9, boot_time=COALESCE($10, boot_time), domain_controller=$11 WHERE id=$1 RETURNING id)
		`+noteUser("$9", "$2"),
		id, at, ip, cleanHostname(h.Hostname), clip(h.OS, 200), clip(h.OSVersion, 60), clip(h.OSBuild, 60), clip(h.AgentVersion, 40), clip(h.LoggedOnUser, 200), boot, h.DomainController)
	return err
}

// AgentHeartbeat records a heartbeat.
func (s *Store) AgentHeartbeat(ctx context.Context, id int64, hb proto.Heartbeat) error {
	return s.AgentHeartbeatAt(ctx, id, hb, s.now())
}

// AgentHeartbeatAt is AgentHeartbeat with the time the message arrived.
func (s *Store) AgentHeartbeatAt(ctx context.Context, id int64, hb proto.Heartbeat, at time.Time) error {
	var boot *time.Time
	if !hb.BootTime.IsZero() {
		boot = &hb.BootTime
	}
	_, err := s.db.Exec(ctx, `WITH d AS (UPDATE devices SET last_seen_at=$2, connected=true, last_user=$3, boot_time=COALESCE($4, boot_time) WHERE id=$1 RETURNING id)
		`+noteUser("$3", "$2"),
		id, at, clip(hb.LoggedOnUser, 200), boot)
	return err
}

// AgentDisconnected marks the channel closed.
func (s *Store) AgentDisconnected(ctx context.Context, id int64) error {
	_, err := s.db.Exec(ctx, `UPDATE devices SET connected=false WHERE id=$1`, id)
	return err
}

// ResetConnected marks all agents disconnected (server start).
func (s *Store) ResetConnected(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `UPDATE devices SET connected=false WHERE connected`)
	return err
}

// SaveInventory stores the latest inventory of a device.
func (s *Store) SaveInventory(ctx context.Context, id int64, inv *proto.Inventory) error {
	raw, err := json.Marshal(inv)
	if err != nil {
		return err
	}
	osName := clip(inv.OS.Name, 200)
	_, err = s.db.Exec(ctx, `UPDATE devices SET inventory=$2, inventory_at=$3, os=CASE WHEN $4<>'' THEN $4 ELSE os END,
		os_version=CASE WHEN $5<>'' THEN $5 ELSE os_version END, os_build=CASE WHEN $6<>'' THEN $6 ELSE os_build END WHERE id=$1`,
		id, raw, s.now(), osName, clip(inv.OS.Version, 60), clip(inv.OS.Build, 60))
	return err
}

// MaxDeviceName is the longest display name, in characters.
const MaxDeviceName = 100

// CleanDeviceName trims a display name, turns control and format
// characters (also the invisible bidi ones) into spaces and shortens it to
// MaxDeviceName characters. Empty means: show the hostname.
func CleanDeviceName(name string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(name, "") {
		if n == MaxDeviceName {
			break
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			r = ' '
		}
		b.WriteRune(r)
		n++
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

// RenameDevice sets the display name of a device (empty = the hostname).
func (s *Store) RenameDevice(ctx context.Context, id int64, name string) error {
	tag, err := s.db.Exec(ctx, `UPDATE devices SET name=$2 WHERE id=$1 AND locked_at IS NULL`, id, CleanDeviceName(name))
	if err == nil && tag.RowsAffected() == 0 {
		return s.lockedOrMissing(ctx, id)
	}
	return err
}

// lockedOrMissing tells why a change to a device changed no row.
func (s *Store) lockedOrMissing(ctx context.Context, id int64) error {
	locked, err := s.DeviceLocked(ctx, id)
	if err != nil {
		return err
	}
	if locked {
		return ErrDeviceLocked
	}
	return ErrNotFound
}

// DeviceLocked reports whether a device is locked now.
func (s *Store) DeviceLocked(ctx context.Context, id int64) (bool, error) {
	var locked bool
	err := s.db.QueryRow(ctx, `SELECT locked_at IS NOT NULL FROM devices WHERE id=$1`, id).Scan(&locked)
	return locked, notFound(err)
}

// LockDevice locks (by user by) or unlocks a device; it reports whether
// the state changed.
func (s *Store) LockDevice(ctx context.Context, id int64, lock bool, by string) (bool, error) {
	q, args := `UPDATE devices SET locked_at=$2, locked_by=$3 WHERE id=$1 AND locked_at IS NULL`, []any{id, s.now(), by}
	if !lock {
		q, args = `UPDATE devices SET locked_at=NULL, locked_by=NULL WHERE id=$1 AND locked_at IS NOT NULL`, []any{id}
	}
	tag, err := s.db.Exec(ctx, q, args...)
	if err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		_, err := s.DeviceLocked(ctx, id) // ErrNotFound for a missing device
		return false, err
	}
	return true, nil
}

// SetIsolation records the isolation state of a device (from a task result
// or the agent's report). since is when it began (zero: now); a device that
// stays isolated keeps its start. It reports whether the state changed.
func (s *Store) SetIsolation(ctx context.Context, id int64, isolated bool, since time.Time) (bool, error) {
	q, args := `UPDATE devices SET isolated=false, isolated_at=NULL WHERE id=$1 AND isolated`, []any{id}
	if isolated {
		if since.IsZero() || since.After(s.now()) {
			since = s.now()
		}
		q, args = `UPDATE devices SET isolated=true, isolated_at=$2 WHERE id=$1 AND NOT isolated`, []any{id, since}
	}
	tag, err := s.db.Exec(ctx, q, args...)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// MoveDevice puts a device into another site. The policies of the old site
// and customer stop applying and those of the new ones apply; the device's
// own policy, its tags and fields stay with it. A device policy of another
// customer does not follow the device to a new customer (its technicians
// would control the device through it): it is removed, and its name is
// returned. Server-wide policies stay. What it did for the old customer
// (script runs, tasks) is for administrators from then on.
func (s *Store) MoveDevice(ctx context.Context, id, siteID int64) (dropped string, err error) {
	defer s.scopesChanged()
	now := s.now()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE devices SET site_id=$2,
		customer_since=CASE WHEN (SELECT customer_id FROM sites WHERE id=$2) <> (SELECT customer_id FROM sites WHERE id=site_id) THEN $3::timestamptz ELSE customer_since END
		WHERE id=$1 AND locked_at IS NULL AND EXISTS (SELECT 1 FROM sites WHERE id=$2)`, id, siteID, now)
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 0 {
		if locked, _ := s.DeviceLocked(ctx, id); locked {
			return "", ErrDeviceLocked
		}
		return "", ErrNotFound
	}
	// An alert about failed scripts quotes their output: the count begins
	// anew, and so do the script checks.
	for _, t := range []string{"script_streaks", "script_checks"} {
		if _, err := tx.Exec(ctx, `DELETE FROM `+t+` WHERE device_id=$1 AND (SELECT customer_since FROM devices WHERE id=$1) = $2`, id, now); err != nil { // #nosec G202 -- fixed names
			return "", err
		}
	}
	err = tx.QueryRow(ctx, `DELETE FROM policy_assignments a USING policies p
		WHERE a.target_type='device' AND a.target_id=$1 AND p.id=a.policy_id
		AND p.customer_id IS NOT NULL AND p.customer_id <> (SELECT customer_id FROM sites WHERE id=$2)
		RETURNING p.name`, id, siteID).Scan(&dropped)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	return dropped, tx.Commit(ctx)
}

// SameHostname counts, for each device the user may see, the other such
// devices that report the same hostname (case does not count): cloned or
// reinstalled machines show up this way.
func (s *Store) SameHostname(ctx context.Context, u *User) (map[int64]int, error) {
	rows, err := s.db.Query(ctx, `SELECT d.id, count(*) OVER (PARTITION BY lower(d.hostname)) - 1`+deviceFrom+`
		WHERE ($1 OR x.customer_id IN (SELECT customer_id FROM user_customers WHERE user_id=$2)) AND d.hostname <> ''`,
		u.IsAdmin() || u.AllCustomers, u.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		if n > 0 {
			out[id] = n
		}
	}
	return out, rows.Err()
}

// DeleteDevice removes a device; its agent can no longer connect. A
// locked device stays (ErrDeviceLocked).
func (s *Store) DeleteDevice(ctx context.Context, id int64, by string) (keptKeys int, err error) {
	n, err := s.deleteDevice(ctx, id, by, false)
	if errors.Is(err, ErrNotFound) {
		return 0, s.lockedOrMissing(ctx, id)
	}
	return n, err
}

// IsWindows reports whether the device runs Windows (unknown counts as
// Windows: every agent before the Linux one).
func (d *Device) IsWindows() bool {
	return d.OS == "" || strings.Contains(d.OS, "Windows")
}

// DeleteDeviceAnyway deletes a device even if it was locked meanwhile:
// its agent has already uninstalled itself (removeDevice checked the lock
// before asking it).
func (s *Store) DeleteDeviceAnyway(ctx context.Context, id int64, by string) (keptKeys int, err error) {
	n, err := s.deleteDevice(ctx, id, by, true)
	if errors.Is(err, ErrNotFound) {
		return 0, nil // gone already
	}
	return n, err
}

// AgentVersions are the ID, system and agent version of devices.
func (s *Store) AgentVersions(ctx context.Context, ids []int64) ([]Device, error) {
	rows, err := s.db.Query(ctx, `SELECT id, os, agent_version FROM devices WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		var d Device
		if err := rows.Scan(&d.ID, &d.OS, &d.AgentVersion); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

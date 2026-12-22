package web

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/store"
)

// apiVulnMax is the most findings one answer carries; "truncated" says
// there are more: ask again with cursor = next_cursor.
var apiVulnMax = 10000

// apiVulnJSON is a vulnerability found on a device.
type apiVulnJSON struct {
	DeviceID    int64     `json:"device_id"`
	CVE         string    `json:"cve"`     // the CVE ID (or the database's own ID when it names no CVE)
	VulnID      string    `json:"vuln_id"` // the ID in the database that reported it (NVD: the CVE; OSV: DEBIAN-CVE-…, UBUNTU-CVE-…)
	Product     string    `json:"product"`
	Version     string    `json:"version"`
	Score       float64   `json:"score"`  // CVSS base score, 0 = not known
	Vector      *string   `json:"vector"` // CVSS vector, null = not known
	Severity    string    `json:"severity"`
	FixVersion  *string   `json:"fix_version"` // the version that fixes it; "none" = no fix yet; null = not known
	Source      string    `json:"source"`      // nvd, osv
	FirstSeen   time.Time `json:"first_seen"`
	LastChanged time.Time `json:"last_changed"`
	KEV         bool      `json:"kev"`
	KEVDue      *string   `json:"kev_due"` // YYYY-MM-DD, null when not in KEV or without a date
}

func optStr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// changedSinceMargin is how much before changed_since findings are listed.
const changedSinceMargin = 5 * time.Minute

// apiVulns answers GET /api/v1/vulnerabilities?device=&min_score=&changed_since=:
// the findings on the devices the token may see, oldest change first.
func (s *Server) apiVulns(r *http.Request, u *store.User) (int, any, error) {
	q := r.URL.Query()
	f := store.VulnFilter{Limit: apiVulnMax + 1}
	if v := q.Get("device"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return 0, nil, apiErr(http.StatusBadRequest, "bad device")
		}
		d, err := s.store.Device(r.Context(), id)
		if err != nil {
			return 0, nil, err
		}
		if !u.SeesCustomer(d.CustomerID) {
			return 0, nil, store.ErrNotFound
		}
		f.DeviceID = id
	}
	if v := q.Get("min_score"); v != "" {
		x, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil || math.IsNaN(x) || x < 0 || x > 10 {
			return 0, nil, apiErr(http.StatusBadRequest, "min_score must be a number from 0 to 10")
		}
		f.MinScore = x
	}
	if v := q.Get("changed_since"); v != "" {
		t, err := time.Parse(time.RFC3339Nano, v)
		if err != nil {
			return 0, nil, apiErr(http.StatusBadRequest, "changed_since must be an RFC 3339 time, for example 2026-01-31T12:00:00Z")
		}
		// A little earlier: findings carry the time their scan began to
		// write, and a client that read in between would never get them.
		f.ChangedSince = t.Add(-changedSinceMargin)
	}
	if v := q.Get("cursor"); v != "" {
		c, ok := parseVulnCursor(v)
		if !ok {
			return 0, nil, apiErr(http.StatusBadRequest, "bad cursor; use the next_cursor of the previous answer")
		}
		f.After = c
	}
	list, err := s.store.VulnFindings(r.Context(), u, f)
	if err != nil {
		return 0, nil, err
	}
	kevAt, err := s.store.VulnSourceTime(r.Context(), kevSource)
	if err != nil {
		return 0, nil, err
	}
	truncated := len(list) > apiVulnMax
	if truncated {
		list = list[:apiVulnMax]
	}
	out := make([]apiVulnJSON, 0, len(list))
	for _, v := range list {
		if v.Score <= 0 {
			v.Vector = "" // a vector only with the score it gave
		}
		cve := cveOf(v.ID)
		if cve == "" {
			cve = v.ID
		}
		out = append(out, apiVulnJSON{DeviceID: v.DeviceID, CVE: cve, VulnID: v.ID, Product: v.Product, Version: v.Version, Score: math.Round(v.Score*10) / 10,
			Vector: optStr(v.Vector), Severity: v.Severity, FixVersion: optStr(v.Fix), Source: v.Source, FirstSeen: v.FirstSeen, LastChanged: v.LastChanged,
			KEV: v.KEV, KEVDue: optStr(v.KEVDue)})
	}
	var kevUpdated *time.Time
	if !kevAt.IsZero() {
		kevUpdated = &kevAt
	}
	ans := map[string]any{"kev_updated_at": kevUpdated, "truncated": truncated, "vulnerabilities": out}
	if truncated {
		last := list[len(list)-1]
		ans["next_cursor"] = vulnCursor(store.VulnCursor{Changed: last.LastChanged, DeviceID: last.DeviceID, VulnID: last.ID, Product: last.Product})
	}
	return http.StatusOK, ans, nil
}

// vulnCursorJSON is the place of a finding in the order of the answer.
type vulnCursorJSON struct {
	Changed  string `json:"t"`
	DeviceID int64  `json:"d"`
	VulnID   string `json:"v"`
	Product  string `json:"p"`
}

// vulnCursor is the opaque place of a finding for the next page.
func vulnCursor(c store.VulnCursor) string {
	raw, _ := json.Marshal(vulnCursorJSON{Changed: c.Changed.UTC().Format(time.RFC3339Nano), DeviceID: c.DeviceID, VulnID: c.VulnID, Product: c.Product})
	return base64.RawURLEncoding.EncodeToString(raw)
}

func parseVulnCursor(s string) (*store.VulnCursor, bool) {
	if len(s) > 2048 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, false
	}
	var j vulnCursorJSON
	if json.Unmarshal(raw, &j) != nil || j.DeviceID <= 0 || !utf8.ValidString(j.VulnID+j.Product) || strings.ContainsRune(j.VulnID+j.Product, 0) {
		return nil, false
	}
	at, err := time.Parse(time.RFC3339Nano, j.Changed)
	if err != nil {
		return nil, false
	}
	return &store.VulnCursor{Changed: at, DeviceID: j.DeviceID, VulnID: j.VulnID, Product: j.Product}, true
}

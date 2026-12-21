package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// CISA's catalog of known exploited vulnerabilities (KEV): the CVEs that
// attackers are known to use, with the date by which US federal agencies
// must fix them. The vulnerability scan fetches it once a day (only while
// the scan is on, like NVD and OSV; nothing about the devices is sent) and
// marks the findings it lists. A server that cannot reach it keeps the last
// list it got; one that never got it marks nothing (kev_updated_at null in
// the API, "KEV list not fetched" on the page).

const (
	defaultKEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	// kevSource is the key of the cached list in vuln_sources.
	kevSource = "kev"
	// kevMaxSize is the largest list accepted (the real one has about
	// 1.5 MB); a bigger answer is refused, not cut.
	kevMaxSize = 16 << 20
	// kevMaxEntries is the most entries a list may have.
	kevMaxEntries = 200000
)

var kevClient = &http.Client{Timeout: 2 * time.Minute}

// kevCVE is a CVE ID as KEV and NVD write it; cveIn finds one inside an
// OSV ID (DEBIAN-CVE-2024-1234, UBUNTU-CVE-…).
var (
	kevCVE = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)
	cveIn  = regexp.MustCompile(`CVE-[0-9]{4}-[0-9]{4,7}`)
)

// kevCache is the list as cached: CVE ID → the due date (YYYY-MM-DD, or empty
// when the list gives none that is valid).
type kevCache struct {
	Due map[string]string `json:"due"`
}

func (s *Server) kevURL() string {
	if s.KEVURL != "" {
		return s.KEVURL
	}
	return defaultKEV
}

// kevList returns the KEV list, from the cache or (once a day) from CISA,
// and when it was fetched (zero: never). When CISA cannot be reached or
// answers something that is no valid list, the older list is used and the
// error says why.
func (s *Server) kevList(ctx context.Context) (map[string]string, time.Time, error) {
	var cached kevCache
	at, err := s.store.VulnSource(ctx, kevSource, &cached)
	if err != nil {
		return nil, time.Time{}, err
	}
	if !at.IsZero() && s.now().Sub(at) < vulnCacheFresh {
		return cached.Due, at, nil
	}
	fresh, err := s.fetchKEV(ctx)
	if err != nil {
		return cached.Due, at, err
	}
	if err := s.store.SaveVulnSource(ctx, kevSource, kevCache{Due: fresh}); err != nil {
		return fresh, at, err
	}
	return fresh, s.now(), nil
}

// fetchKEV downloads and checks the KEV list.
func (s *Server) fetchKEV(ctx context.Context) (map[string]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.kevURL(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "RMMZit/"+s.Version)
	req.Header.Set("Accept", "application/json")
	resp, err := kevClient.Do(req) // #nosec G704 -- the CISA address (or a test server)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CISA answered %s", resp.Status)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, kevMaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > kevMaxSize {
		return nil, fmt.Errorf("the list is larger than %d MiB", kevMaxSize>>20)
	}
	return parseKEV(raw)
}

// parseKEV reads the KEV JSON: an object with a non-empty "vulnerabilities"
// array of {"cveID", "dueDate"}. Entries with an ID that is no CVE ID are
// skipped; a list without a single valid entry is refused.
func parseKEV(raw []byte) (map[string]string, error) {
	var doc struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
			Due string `json:"dueDate"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not a valid list: %w", err)
	}
	if len(doc.Vulnerabilities) > kevMaxEntries {
		return nil, fmt.Errorf("the list has more than %d entries", kevMaxEntries)
	}
	out := map[string]string{}
	for _, v := range doc.Vulnerabilities {
		if !kevCVE.MatchString(v.CVE) {
			continue
		}
		due := ""
		if _, err := time.Parse(time.DateOnly, v.Due); err == nil {
			due = v.Due
		}
		out[v.CVE] = due
	}
	if len(out) == 0 {
		return nil, errors.New("not a valid list: no vulnerabilities in it")
	}
	return out, nil
}

// cveOf is the CVE ID of a finding: its own ID (NVD) or the CVE inside an
// OSV ID; empty when it names none.
func cveOf(id string) string {
	if kevCVE.MatchString(id) {
		return id
	}
	return cveIn.FindString(id)
}

// markKEV marks the findings the KEV list names.
func markKEV(list []store.DeviceVuln, kev map[string]string) {
	for i := range list {
		due, ok := kev[cveOf(list[i].ID)]
		list[i].KEV, list[i].KEVDue = ok, due
	}
}

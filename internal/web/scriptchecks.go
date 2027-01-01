package web

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Script checks of policies (issue #41): a script of the library runs on
// the devices every few minutes and its exit code is a state: 0 OK, 1
// warning, 2 critical, anything else (also the time limit) unknown. The
// state opens, keeps and closes one alert per script and device. Only the
// last result is kept: these runs are not in the script history and not
// among the tasks of the device, so a long task does not hold them up.

// ScriptRule is one script check of a policy.
type ScriptRule struct {
	ScriptID int64 `json:"script_id"`
	Minutes  int   `json:"minutes"`
	After    int   `json:"after,omitempty"` // results in a row that are not OK before the alert (0 = 1)
}

// AlertScriptCheck is the alert of a script check.
const AlertScriptCheck = "scriptcheck"

const maxScriptRules = 20

// scriptCheckEvery are the intervals the policy page offers, in minutes.
var scriptCheckEvery = []int{5, 10, 15, 30, 60, 120, 240, 720, 1440}

func init() { alertTitles[AlertScriptCheck] = "Script check" }

func validScriptRules(list []ScriptRule) error {
	if len(list) > maxScriptRules {
		return fmt.Errorf("at most %d script checks", maxScriptRules)
	}
	seen := map[int64]bool{}
	for _, c := range list {
		switch {
		case c.ScriptID <= 0 || !slices.Contains(scriptCheckEvery, c.Minutes):
			return errors.New("each script check needs a script and an interval from the list")
		case c.After < 0 || c.After > 20:
			return errors.New("a script check alerts after 1–20 results in a row")
		case seen[c.ScriptID]:
			return errors.New("each script is checked once per policy")
		}
		seen[c.ScriptID] = true
	}
	return nil
}

// scriptChecks keeps which checks run now, so a slow one never runs twice.
type scriptChecks struct {
	mu      sync.Mutex
	running map[[2]int64]bool
	devices map[int64]int // how many run on a device
}

// maxDeviceChecks is how many checks run at once on one device: a computer
// whose scripts hang must not take the slots of all the others.
const maxDeviceChecks = 2

func (c *scriptChecks) start(k [2]int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[k] || c.devices[k[0]] >= maxDeviceChecks {
		return false
	}
	if c.running == nil {
		c.running, c.devices = map[[2]int64]bool{}, map[int64]int{}
	}
	c.running[k] = true
	c.devices[k[0]]++
	return true
}

func (c *scriptChecks) end(k [2]int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.running, k)
	if c.devices[k[0]]--; c.devices[k[0]] <= 0 {
		delete(c.devices, k[0])
	}
}

// maxScriptChecks is how many script checks run at once on all devices.
const maxScriptChecks = 64

var scriptCheckSlots = make(chan struct{}, maxScriptChecks)

// firstCheckNow spreads the first runs over five minutes, so a new policy
// does not start its script on every device in the same second.
func firstCheckNow(deviceID, scriptID int64, now time.Time) bool {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strconv.FormatInt(deviceID, 10) + ":" + strconv.FormatInt(scriptID, 10)))
	return int64(h.Sum32()%5) == now.Unix()/60%5
}

// scriptFits reports whether a script's shell exists on the device.
func scriptFits(shell, os string) bool {
	return (shell == "powershell" || shell == "cmd") == isWindowsOS(os)
}

// RunScriptChecks starts the script checks that are due (monitor loop,
// every minute).
func (s *Server) RunScriptChecks(ctx context.Context) {
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return
	}
	last := map[[2]int64]store.ScriptCheck{}
	list, err := s.store.ScriptChecks(ctx, 0)
	if err != nil {
		s.log.Warn("script checks: cannot read the results", "err", err)
		return
	}
	for _, c := range list {
		last[[2]int64{c.DeviceID, c.ScriptID}] = c
	}
	scripts := map[int64]*store.LibScript{}
	var keepD, keepS []int64
	type dueCheck struct {
		device int64
		x      *store.LibScript
		every  time.Duration
		last   time.Time // zero: never
	}
	var due []dueCheck
	now := s.now()
	for id, sc := range pr.scopes {
		m, _ := pr.monitors(id)
		if m == nil {
			continue
		}
		for _, r := range m.Scripts {
			x, ok := scripts[r.ScriptID]
			if !ok {
				if x, err = s.store.LibScript(ctx, r.ScriptID); err != nil && !errors.Is(err, store.ErrNotFound) {
					return // the database; nothing is forgotten because of it
				} else if err != nil {
					x = nil // deleted from the library
				}
				scripts[r.ScriptID] = x
			}
			if x == nil || !scriptFits(x.Shell, sc.OS) {
				continue
			}
			k := [2]int64{id, r.ScriptID}
			keepD, keepS = append(keepD, id), append(keepS, r.ScriptID)
			c, ran := last[k]
			every := time.Duration(r.Minutes) * time.Minute
			// Half a minute of slack: the loop itself runs once a minute.
			if (ran && now.Sub(c.RunAt) < every-30*time.Second && !c.RunAt.After(now)) || !s.Connected(id) {
				continue
			}
			if !ran && !s.checksAtOnce && !firstCheckNow(id, r.ScriptID, now) {
				continue
			}
			due = append(due, dueCheck{id, x, every, c.RunAt})
		}
	}
	// Who waits longest comes first: checks that hang until their limit must
	// not take the places of a device every time.
	slices.SortStableFunc(due, func(a, b dueCheck) int { return a.last.Compare(b.last) })
	for _, c := range due {
		if s.checks.start([2]int64{c.device, c.x.ID}) {
			go s.scriptCheck(c.device, *c.x, c.every) // #nosec G118 -- outlives the monitor tick on purpose; own timeouts
		}
	}
	if err := s.store.KeepScriptChecks(ctx, keepD, keepS); err != nil {
		s.log.Warn("script checks: cannot clear old results", "err", err)
	}
}

// scriptCheck runs one check and stores its state.
func (s *Server) scriptCheck(deviceID int64, x store.LibScript, every time.Duration) {
	k := [2]int64{deviceID, x.ID}
	defer s.checks.end(k)
	scriptCheckSlots <- struct{}{}
	defer func() { <-scriptCheckSlots }()
	ctx := context.Background()
	if !s.Connected(deviceID) {
		return
	}
	if err := s.store.StartScriptCheck(ctx, deviceID, x.ID, x.Name); err != nil {
		s.log.Warn("script checks: cannot store", "device", deviceID, "err", err)
		return
	}
	// A check ends before its next one is due.
	limit := min(x.Timeout, int(every/time.Second)-30)
	var res proto.ScriptResult
	err := s.call(ctx, deviceID, "system", proto.KindScriptRun, proto.ScriptRun{Shell: x.Shell, Script: x.Body, Timeout: limit}, &res,
		time.Duration(limit)*time.Second+actionTimeout)
	if errors.Is(err, ErrOffline) || errors.Is(err, errInterrupted) {
		// Says nothing about the computer's state: ask again when it is back.
		if err := s.store.RetryScriptCheck(ctx, deviceID, x.ID); err != nil {
			s.log.Warn("script checks: cannot store", "device", deviceID, "err", err)
		}
		return
	}
	c := store.ScriptCheck{DeviceID: deviceID, ScriptID: x.ID, Name: x.Name}
	c.State, c.ExitCode, c.Detail = checkState(res, err, limit)
	if err := s.store.FinishScriptCheck(ctx, c); err != nil {
		s.log.Warn("script checks: cannot store", "device", deviceID, "err", err)
	}
}

// checkState is the state a run of a check means, with its exit code and a
// line about it.
func checkState(res proto.ScriptResult, err error, limit int) (string, *int, string) {
	switch {
	case err != nil:
		return store.CheckUnknown, nil, oneLine(err.Error(), 300)
	case res.TimedOut:
		return store.CheckUnknown, nil, fmt.Sprintf("no result within %d seconds", limit)
	}
	code := res.ExitCode
	out := oneLine(res.Output, 300)
	switch code {
	case 0:
		return store.CheckOK, &code, out
	case 1:
		return store.CheckWarning, &code, out
	case 2:
		return store.CheckCritical, &code, out
	}
	return store.CheckUnknown, &code, out
}

// scriptCheckConditions are the alerts of the stored states under the
// devices' current rules. ok is false when they cannot be read.
func (s *Server) scriptCheckConditions(ctx context.Context, pr *policyResolver) ([]store.Condition, bool) {
	list, err := s.store.ScriptChecks(ctx, 0)
	if err != nil {
		s.log.Warn("alerts: cannot read the script checks", "err", err)
		return nil, false
	}
	var conds []store.Condition
	for _, c := range list {
		m, _ := pr.monitors(c.DeviceID)
		if m == nil {
			continue
		}
		for _, r := range m.Scripts {
			if r.ScriptID == c.ScriptID && c.State != "" && c.State != store.CheckOK && c.Bad >= max(r.After, 1) {
				conds = append(conds, store.Condition{DeviceID: c.DeviceID, Kind: AlertScriptCheck, Key: c.Name,
					Severity: checkSeverity(c.State), Message: checkMessage(c), Escalates: true})
			}
		}
	}
	return conds, true
}

// checkSeverity: a check that cannot tell the state is a warning.
func checkSeverity(state string) string {
	if state == store.CheckCritical {
		return "critical"
	}
	return "warning"
}

func checkMessage(c store.ScriptCheck) string {
	msg := c.Name + ": " + c.State
	if c.State == store.CheckUnknown && c.ExitCode != nil {
		msg += fmt.Sprintf(" (exit code %d)", *c.ExitCode)
	}
	if c.Detail != "" {
		msg += ". " + c.Detail
	}
	return msg
}

// deviceScriptChecks are the script checks of a device for its page.
func (s *Server) deviceScriptChecks(ctx context.Context, m *MonitorPolicy, d *store.Device) []monitorRow {
	if len(m.Scripts) == 0 {
		return nil
	}
	results, _ := s.store.ScriptChecks(ctx, d.ID)
	var rows []monitorRow
	for _, r := range m.Scripts {
		x, err := s.store.LibScript(ctx, r.ScriptID)
		if err != nil || !scriptFits(x.Shell, d.OS) {
			continue
		}
		row := monitorRow{Kind: AlertScriptCheck, Name: x.Name}
		for i := range results {
			if c := &results[i]; c.ScriptID == r.ScriptID {
				row.Checked, row.State, row.Error, row.OK = c.CheckedAt, c.State, c.Detail, c.State == store.CheckOK
			}
		}
		rows = append(rows, row)
	}
	return rows
}

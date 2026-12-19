package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// A definition update found by the last scan is replaced by the one Windows
// Update offers now; other updates keep their IDs.
func TestCurrentDefinitions(t *testing.T) {
	const (
		oldDef = "11111111-1111-1111-1111-111111111111"
		newDef = "22222222-2222-2222-2222-222222222222"
		sec    = "33333333-3333-3333-3333-333333333333"
	)
	def := []string{"Definition Updates"}
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.patch = &patchState{report: proto.PatchReport{Updates: []proto.PatchUpdate{
		{ID: oldDef, KB: "KB2267602", Categories: def},
		{ID: sec, KB: "KB5099999", Categories: []string{"Security Updates"}},
	}}}
	scans := 0
	old := PatchScan
	defer func() { PatchScan = old }()
	PatchScan = func(context.Context) (*PatchScanResult, error) {
		scans++
		return &PatchScanResult{Updates: []proto.PatchUpdate{
			{ID: newDef, KB: "KB2267602", Categories: def},
			{ID: sec, KB: "KB5099999", Categories: []string{"Security Updates"}},
		}}, nil
	}
	if got := a.currentDefinitions(context.Background(), []string{oldDef, sec}); !slices.Equal(got, []string{newDef, sec}) {
		t.Fatalf("ids = %v", got)
	}
	// Without definition updates there is no extra scan.
	if got := a.currentDefinitions(context.Background(), []string{sec}); !slices.Equal(got, []string{sec}) || scans != 1 {
		t.Fatalf("ids = %v, scans = %d", got, scans)
	}
}

// A partial failure keeps the results but never restarts: the package
// manager ended with an error (for example a held lock), and an old
// /var/run/reboot-required must not restart the machine with dpkg half done.
func TestInstallJobPartialFailure(t *testing.T) {
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dir: t.TempDir(), runCtx: context.Background()}
	a.initPatches()
	oldScan, oldInstall, oldRestart := PatchScan, PatchInstall, restartAfterUpdates
	defer func() { PatchScan, PatchInstall, restartAfterUpdates = oldScan, oldInstall, oldRestart }()
	PatchScan = func(context.Context) (*PatchScanResult, error) { return &PatchScanResult{}, nil }
	PatchInstall = func(_ context.Context, ids []string) (*PatchInstallResult, error) {
		return &PatchInstallResult{Result: 4, RebootRequired: true, Results: []proto.PatchResult{{ID: ids[0], Title: ids[0], Result: 4}}},
			errors.New("the package manager ended with code 100")
	}
	restarts := 0
	restartAfterUpdates = func(time.Duration, string) error { restarts++; return nil }
	a.installJob(context.Background(), proto.PatchInstall{IDs: []string{"kernel"}, Reboot: true, By: "admin"})
	run := a.patch.report.Install
	if run == nil || run.Error == "" || run.Result != 4 || !run.RebootRequired || len(run.Results) != 1 || run.Rebooting || restarts != 0 {
		t.Fatalf("run = %+v, restarts = %d", run, restarts)
	}
	// A plain failure without a result changes nothing else.
	PatchInstall = func(context.Context, []string) (*PatchInstallResult, error) {
		return nil, errors.New("bad package name")
	}
	a.installJob(context.Background(), proto.PatchInstall{IDs: []string{"kernel"}, Reboot: true})
	if run := a.patch.report.Install; run.Error == "" || run.RebootRequired || run.Rebooting || run.Results != nil || restarts != 0 {
		t.Fatalf("run = %+v, restarts = %d", run, restarts)
	}
	// A clean installation that needs a restart restarts.
	PatchInstall = func(_ context.Context, ids []string) (*PatchInstallResult, error) {
		return &PatchInstallResult{Result: 2, RebootRequired: true, Results: []proto.PatchResult{{ID: ids[0], Title: ids[0], Result: 2}}}, nil
	}
	a.installJob(context.Background(), proto.PatchInstall{IDs: []string{"kernel"}, Reboot: true})
	if run := a.patch.report.Install; !run.Rebooting || restarts != 1 {
		t.Fatalf("run = %+v, restarts = %d", run, restarts)
	}
}

// An installation stopped from the console (the package manager was killed:
// exit code -1, no error from runOut) keeps its results and does not restart.
func TestInstallJobStoppedNoRestart(t *testing.T) {
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dir: t.TempDir(), runCtx: context.Background()}
	a.initPatches()
	oldScan, oldInstall, oldRestart := PatchScan, PatchInstall, restartAfterUpdates
	defer func() { PatchScan, PatchInstall, restartAfterUpdates = oldScan, oldInstall, oldRestart }()
	PatchScan = func(context.Context) (*PatchScanResult, error) { return &PatchScanResult{}, nil }
	ctx, stop := context.WithCancel(context.Background())
	PatchInstall = func(_ context.Context, ids []string) (*PatchInstallResult, error) {
		stop() // the stop button while the package manager runs
		// even a result that looks clean must not restart after a stop
		return &PatchInstallResult{Result: 2, RebootRequired: true, Results: []proto.PatchResult{{ID: ids[0], Title: ids[0], Result: 2}}}, nil
	}
	restarts := 0
	restartAfterUpdates = func(time.Duration, string) error { restarts++; return nil }
	a.installJob(ctx, proto.PatchInstall{IDs: []string{"openssl"}, Reboot: true})
	if run := a.patch.report.Install; run.Rebooting || restarts != 0 || len(run.Results) != 1 {
		t.Fatalf("run = %+v, restarts = %d", run, restarts)
	}
}

func TestRestartAfterInstall(t *testing.T) {
	ok := func(r ...int) *PatchInstallResult {
		res := &PatchInstallResult{Result: 2, RebootRequired: true}
		for _, x := range r {
			res.Results = append(res.Results, proto.PatchResult{ID: "p", Result: x})
		}
		return res
	}
	for i, c := range []struct {
		ended bool
		err   error
		res   *PatchInstallResult
		want  bool
	}{
		{false, nil, ok(2), true},
		{false, nil, ok(4, 3), true},                       // something installed
		{false, nil, ok(4, 4), false},                      // nothing installed
		{false, nil, ok(5), false},                         // aborted
		{false, nil, &PatchInstallResult{Result: 2}, true}, // Windows: nothing left to install
		{false, nil, &PatchInstallResult{Result: 4}, false},
		{true, nil, ok(2), false},                     // stopped or over the time limit
		{false, errors.New("code 100"), ok(2), false}, // exit code not 0
		{false, nil, nil, false},
	} {
		if got := restartAfterInstall(c.ended, c.err, c.res); got != c.want {
			t.Errorf("case %d: got %v", i, got)
		}
	}
}

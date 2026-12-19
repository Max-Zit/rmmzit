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

// A partial failure keeps the results and the restart: the package manager
// ended with an error, but what it installed still needs the restart.
func TestInstallJobPartialFailure(t *testing.T) {
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Dir: t.TempDir(), runCtx: context.Background()}
	a.initPatches()
	oldScan, oldInstall, oldRestart := PatchScan, PatchInstall, restartAfterUpdates
	defer func() { PatchScan, PatchInstall, restartAfterUpdates = oldScan, oldInstall, oldRestart }()
	PatchScan = func(context.Context) (*PatchScanResult, error) { return &PatchScanResult{}, nil }
	PatchInstall = func(_ context.Context, ids []string) (*PatchInstallResult, error) {
		return &PatchInstallResult{Result: 4, RebootRequired: true, Results: []proto.PatchResult{{ID: ids[0], Title: ids[0], Result: 4}}},
			errors.New("the package manager ended with code 1")
	}
	restarts := 0
	restartAfterUpdates = func(time.Duration, string) error { restarts++; return nil }
	a.installJob(context.Background(), proto.PatchInstall{IDs: []string{"kernel"}, Reboot: true, By: "admin"})
	run := a.patch.report.Install
	if run == nil || run.Error == "" || run.Result != 4 || !run.RebootRequired || len(run.Results) != 1 || !run.Rebooting || restarts != 1 {
		t.Fatalf("run = %+v, restarts = %d", run, restarts)
	}
	// A plain failure without a result changes nothing else.
	PatchInstall = func(context.Context, []string) (*PatchInstallResult, error) {
		return nil, errors.New("bad package name")
	}
	a.installJob(context.Background(), proto.PatchInstall{IDs: []string{"kernel"}, Reboot: true})
	if run := a.patch.report.Install; run.Error == "" || run.RebootRequired || run.Rebooting || run.Results != nil || restarts != 1 {
		t.Fatalf("run = %+v, restarts = %d", run, restarts)
	}
}

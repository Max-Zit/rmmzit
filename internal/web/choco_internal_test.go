package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// A Chocolatey task queued before the administrator switched Chocolatey
// off fails when it runs instead of reaching the device.
func TestChocoTaskWhileOff(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	args, _ := json.Marshal(chocoTask{Choco: proto.Choco{Action: proto.ChocoInstall, ID: "foo.bar"}})
	task := &store.DeviceTask{Kind: "choco", Args: args, CreatedBy: "policy Office"}
	d := &store.Device{ID: 1, Hostname: "pc"} // no channel: a call would say "offline"
	if _, err := taskChoco(srv, ctx, d, task); err == nil || err.Error() != "Chocolatey is off." {
		t.Fatalf("while off: %v", err)
	}
	if err := st.SetSetting(ctx, settingSoftware, SoftwareSettings{Chocolatey: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := taskChoco(srv, ctx, d, task); err == nil || err.Error() == "Chocolatey is off." {
		t.Fatalf("while on: %v", err)
	}
}

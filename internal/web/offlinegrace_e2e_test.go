package web_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// Right after the server starts, no offline alert opens while the agents
// reconnect; the devices still count as offline, and offline alerts of
// devices that are back resolve (L2).
func TestNoOfflineAlertsRightAfterStart(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	away := e.device(t, "PC-AWAY", "Microsoft Windows 11 Pro") // offline since before the stop
	long := e.device(t, "PC-LONG", "Microsoft Windows 11 Pro") // offline for days, alerts open
	back := e.device(t, "PC-BACK", "Microsoft Windows 11 Pro") // reconnected at once
	set := func(d *store.Device, connected bool, seen time.Time) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=$2, last_seen_at=$3 WHERE id=$1`, d.ID, connected, seen); err != nil {
			t.Fatal(err)
		}
	}
	set(away, false, e.clock().Add(-40*time.Minute))
	set(long, false, e.clock().Add(-72*time.Hour))
	set(back, true, e.clock())
	if _, _, err := e.st.SyncAlerts(ctx, []store.Condition{
		{DeviceID: long.ID, Kind: "offline", Severity: "critical", Message: "last seen"},
		{DeviceID: long.ID, Kind: "cpu", Severity: "warning", Message: "busy"},
		{DeviceID: back.ID, Kind: "offline", Severity: "critical", Message: "last seen"},
	}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	open := func() string {
		list, err := e.st.Alerts(ctx, &store.User{Role: store.RoleAdmin}, store.AlertFilter{Open: true})
		if err != nil {
			t.Fatal(err)
		}
		var k []string
		for _, a := range list {
			k = append(k, a.Hostname+":"+a.Kind)
		}
		sort.Strings(k)
		return strings.Join(k, ",")
	}
	e.srv.MarkStartedForTest()
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "PC-LONG:cpu,PC-LONG:offline" {
		t.Fatalf("open alerts at the start: %q", got)
	}
	e.advance(2*time.Minute + 59*time.Second)
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "PC-LONG:cpu,PC-LONG:offline" {
		t.Fatalf("open alerts just before the grace ends: %q", got)
	}
	set(back, true, e.clock())
	e.advance(time.Second)
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "PC-AWAY:offline,PC-LONG:cpu,PC-LONG:offline" {
		t.Fatalf("open alerts after the grace: %q", got)
	}
}

// Channels get every event of a large notification, 50 per post (L2).
func TestChannelSendsAllEventsInBatches(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	var mu sync.Mutex
	var posts []int
	var keys []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body struct {
			Events []struct {
				Key string `json:"key"`
			} `json:"events"`
		}
		_ = json.Unmarshal(b, &body)
		mu.Lock()
		defer mu.Unlock()
		posts = append(posts, len(body.Events))
		for _, ev := range body.Events {
			keys = append(keys, ev.Key)
		}
	}))
	defer hook.Close()
	admin.post("/settings/channels", "action", "add", "name", "Ops hook", "kind", "webhook", "url", hook.URL+"/hook")
	var opened []store.Alert
	for i := range 120 {
		opened = append(opened, store.Alert{ID: int64(i + 1), DeviceID: 1, Kind: "service", Key: "svc" + itoa(int64(i)), Severity: "critical",
			Message: "stopped", OpenedAt: e.clock()})
	}
	e.srv.NotifyChannelsForTest(ctx, opened)
	waitFor(t, "all posts", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(posts) >= 3
	})
	time.Sleep(200 * time.Millisecond) // no fourth post
	mu.Lock()
	defer mu.Unlock()
	if len(posts) != 3 || posts[0] != 50 || posts[1] != 50 || posts[2] != 20 {
		t.Fatalf("posts: %v", posts)
	}
	seen := map[string]bool{}
	for _, k := range keys {
		seen[k] = true
	}
	if len(seen) != 120 || keys[0] != "svc0" || keys[119] != "svc119" {
		t.Fatalf("events: %d distinct, first %s, last %s", len(seen), keys[0], keys[len(keys)-1])
	}
}

// Notifications of consecutive alert rounds to one channel go out one after
// the other, in order, never two posts at once.
func TestChannelPostsInOrder(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	var mu sync.Mutex
	var keys []string
	busy, overlap := 0, false
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		busy++
		if busy > 1 {
			overlap = true
		}
		mu.Unlock()
		b, _ := io.ReadAll(r.Body)
		var body struct {
			Events []struct {
				Key string `json:"key"`
			} `json:"events"`
		}
		_ = json.Unmarshal(b, &body)
		time.Sleep(20 * time.Millisecond) // a slow channel
		mu.Lock()
		defer mu.Unlock()
		busy--
		for _, ev := range body.Events {
			keys = append(keys, ev.Key)
		}
	}))
	defer hook.Close()
	admin.post("/settings/channels", "action", "add", "name", "Ops hook", "kind", "webhook", "url", hook.URL+"/hook")
	const rounds = 8
	for i := range rounds {
		e.srv.NotifyChannelsForTest(ctx, []store.Alert{{ID: int64(i + 1), DeviceID: 1, Kind: "service", Key: "r" + itoa(int64(i)),
			Severity: "critical", Message: "stopped", OpenedAt: e.clock()}})
	}
	waitFor(t, "all posts", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(keys) >= rounds
	})
	mu.Lock()
	defer mu.Unlock()
	if overlap {
		t.Fatal("two posts to one channel at once")
	}
	for i, k := range keys {
		if k != "r"+itoa(int64(i)) {
			t.Fatalf("posts out of order: %v", keys)
		}
	}
}

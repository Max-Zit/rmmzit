package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// seen_from in GET /api/v1/devices and /devices/{id}: the address the agent
// connects from; first_at moves only when the address changes.
func TestAPIDeviceSeenFrom(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "seen-host", "Microsoft Windows 11 Pro")
	ro := storeToken(t, e, "admin", "reader", "readonly")
	type seen struct {
		Address string     `json:"address"`
		FirstAt *time.Time `json:"first_at"`
		LastAt  *time.Time `json:"last_at"`
	}
	get := func() *seen {
		t.Helper()
		var one struct {
			Device struct {
				SeenFrom *seen `json:"seen_from"`
			} `json:"device"`
		}
		w := apiCallH(e, ro, "GET", "/api/v1/devices/"+itoa(d.ID), "")
		if err := json.Unmarshal(w.Body.Bytes(), &one); err != nil || w.Code != http.StatusOK {
			t.Fatalf("device: %d %s", w.Code, w.Body.String())
		}
		var list []struct {
			ID       int64 `json:"id"`
			SeenFrom *seen `json:"seen_from"`
		}
		w = apiCallH(e, ro, "GET", "/api/v1/devices", "")
		if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 1 {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		a, _ := json.Marshal(one.Device.SeenFrom)
		b, _ := json.Marshal(list[0].SeenFrom)
		if string(a) != string(b) {
			t.Fatalf("device %s, list %s", a, b)
		}
		return one.Device.SeenFrom
	}
	hello := func(ip string) time.Time {
		t.Helper()
		e.advance(time.Hour)
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{Hostname: "seen-host"}, ip); err != nil {
			t.Fatal(err)
		}
		return e.clock()
	}
	check := func(what, ip string, first, last time.Time) {
		t.Helper()
		s := get()
		if s == nil || s.Address != ip || s.FirstAt == nil || !s.FirstAt.Equal(first) || s.LastAt == nil || !s.LastAt.Equal(last) {
			b, _ := json.Marshal(s)
			t.Fatalf("%s: %s, want %s %v %v", what, b, ip, first, last)
		}
	}
	a := hello("192.168.1.50")
	check("first connection", "192.168.1.50", a, a)
	b := hello("192.168.1.50")
	check("same address again", "192.168.1.50", a, b)
	e.advance(time.Minute)
	if err := e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{}); err != nil {
		t.Fatal(err)
	}
	check("heartbeat", "192.168.1.50", a, e.clock())
	c := hello("203.0.113.7")
	check("another address", "203.0.113.7", c, c)
	// A device from before 0.27: the start is not known until it connects.
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET remote_ip_since=NULL WHERE id=$1`, d.ID); err != nil {
		t.Fatal(err)
	}
	if s := get(); s == nil || s.Address != "203.0.113.7" || s.FirstAt != nil {
		t.Fatalf("unknown start: %+v", s)
	}
	f := hello("203.0.113.7")
	check("recorded at the next connection", "203.0.113.7", f, f)
	// No address known: no field.
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET remote_ip='' WHERE id=$1`, d.ID); err != nil {
		t.Fatal(err)
	}
	if s := get(); s != nil {
		t.Fatalf("seen_from without an address: %+v", s)
	}
}

// GET /api/v1/software with a read-only token: the list, without the
// installer's arguments and description; installing stays for technicians.
func TestAPISoftwareReadOnly(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	d := e.device(t, "sw-ro", "Microsoft Windows 11 Pro")
	p := &store.SoftwarePackage{Name: "Tool", Version: "1.0", FileName: "tool.msi", Kind: "msi", SHA256: strings.Repeat("ab", 32), Size: 10,
		SuccessCodes: []int{0}, UpdatedBy: "admin", Args: "LICENSE=SECRET-KEY-1", Description: "SECRET-NOTE-2"}
	if err := e.st.SaveSoftwarePackage(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	ro := storeToken(t, e, "admin", "reader", "readonly")
	w := apiCallH(e, ro, "GET", "/api/v1/software", "")
	var list []map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != http.StatusOK || len(list) != 1 {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	keys := []string{}
	for k := range list[0] {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	if strings.Join(keys, " ") != "file id kind name sha256 size version" || strings.Contains(w.Body.String(), "SECRET") {
		t.Fatalf("fields %v: %s", keys, w.Body.String())
	}
	path := "/api/v1/software/" + itoa(int64(list[0]["id"].(float64))) + "/install"
	if w := apiCallH(e, ro, "POST", path, `{"devices":[`+itoa(d.ID)+`]}`); w.Code != http.StatusForbidden {
		t.Fatalf("install with a read-only token: %d %s", w.Code, w.Body.String())
	}
	if w := apiCallH(e, "", "GET", "/api/v1/software", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}
}

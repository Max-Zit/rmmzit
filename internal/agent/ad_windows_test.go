//go:build windows

package agent

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestADScriptLength(t *testing.T) {
	// Windows takes a command line of 32767 characters.
	if n := len(adCommand); n > 32000 {
		t.Fatalf("the Active Directory script is too long for a command line: %d", n)
	}
	if dc := domainController(); dc == nil {
		t.Fatal("Windows did not say what kind of computer this is")
	}
}

// TestADLive works on a real domain controller: RZ_AD_OU names an empty OU
// made for it, RZ_AD_GROUP an ordinary group, RZ_AD_NESTED a group that is a
// member of an administrative one. Skipped elsewhere.
func TestADLive(t *testing.T) {
	ou, group, nested := os.Getenv("RZ_AD_OU"), os.Getenv("RZ_AD_GROUP"), os.Getenv("RZ_AD_NESTED")
	if ou == "" {
		t.Skip("no test OU")
	}
	run := func(q proto.ADRequest) (*proto.ADResult, error) {
		raw, _ := json.Marshal(q)
		v, err := handlers[proto.KindAD](context.Background(), raw)
		if err != nil {
			return nil, err
		}
		return v.(*proto.ADResult), nil
	}
	must := func(q proto.ADRequest) *proto.ADResult {
		t.Helper()
		r, err := run(q)
		if err != nil {
			t.Fatalf("%s: %v", q.Action, err)
		}
		return r
	}
	ous := must(proto.ADRequest{Action: "ous"})
	if !slices.ContainsFunc(ous.OUs, func(o proto.ADOU) bool { return o.DN == ou }) || strings.Contains(strings.Join(func() (l []string) {
		for _, o := range ous.OUs {
			l = append(l, o.DN)
		}
		return
	}(), "|"), "Domain Controllers") {
		t.Fatalf("units: %+v", ous.OUs)
	}
	dns := ou[strings.Index(ou, "DC="):]
	dns = strings.ReplaceAll(strings.ReplaceAll(dns, "DC=", ""), ",", ".")
	// The check before: nothing is made, and what would be refused is refused.
	check := proto.ADRequest{Action: "check_create", SAM: "rz.test1", UPN: "rz.test1@" + dns, Surname: "x", OU: ou, Groups: []string{group}}
	if r := must(check); r.User != nil || r.Password != "" || len(r.Groups) != 0 || r.Domain == "" {
		t.Fatalf("check: %+v", r)
	}
	c := must(proto.ADRequest{Action: "create", SAM: "rz.test1", UPN: "rz.test1@" + dns, GivenName: "Ana, Marija", Surname: `Anić (Test)`, Mail: "rz.test1@example.com", OU: ou, Groups: []string{group}})
	u := c.User
	if u == nil || u.SAM != "rz.test1" || !u.Enabled || u.Privileged || u.OU != ou || !slices.Contains(u.Groups, group) || len(c.Password) != 20 || len(c.Failed) != 0 {
		t.Fatalf("created: %+v failed %v why %q", u, c.Failed, u.Why)
	}
	if u.DisplayName != "Ana, Marija Anić (Test)" {
		t.Errorf("name %q", u.DisplayName)
	}
	check.SAM, check.UPN, check.Groups, check.GUID = "rz.test3", "rz.test3@"+dns, nil, u.GUID
	if r := must(check); !slices.Equal(r.Groups, []proto.ADGroup{{Name: group}}) {
		t.Fatalf("groups to copy: %+v", r.Groups)
	}
	for what, q := range map[string]proto.ADRequest{
		"check, same name":   {Action: "check_create", SAM: "rz.test1", UPN: "other@" + dns, Surname: "x", OU: ou},
		"check, nested":      {Action: "check_create", SAM: "rz.test2", UPN: "rz.test2@" + dns, Surname: "x", OU: ou, Groups: []string{nested}},
		"check, unit of DCs": {Action: "check_create", SAM: "rz.test2", UPN: "rz.test2@" + dns, Surname: "x", OU: "OU=Domain Controllers," + ou[strings.Index(ou, "DC="):]},
		"same user name":     {Action: "create", SAM: "rz.test1", UPN: "other@" + dns, Surname: "x", OU: ou},
		"admin group":        {Action: "create", SAM: "rz.test2", UPN: "rz.test2@" + dns, Surname: "x2", OU: ou, Groups: []string{"Domain Admins"}},
		"nested admin":       {Action: "create", SAM: "rz.test2", UPN: "rz.test2@" + dns, Surname: "x2", OU: ou, Groups: []string{nested}},
		"unknown group":      {Action: "create", SAM: "rz.test2", UPN: "rz.test2@" + dns, Surname: "x2", OU: ou, Groups: []string{"no such group"}},
		"other spelling":     {Action: "move_ou", GUID: u.GUID, OU: `OU=\44omain Controllers,` + ou[strings.Index(ou, "DC="):]},
		"unit of the DCs":    {Action: "move_ou", GUID: u.GUID, OU: "OU=Domain Controllers," + ou[strings.Index(ou, "DC="):]},
		"unknown unit":       {Action: "move_ou", GUID: u.GUID, OU: "OU=nothing," + ou[strings.Index(ou, "DC="):]},
		"unknown account":    {Action: "disable", GUID: "0f8fad5b-d9cb-469f-a165-70867728950e"},
		"foreign base":       {Action: "move_ou", GUID: u.GUID, OU: "OU=x,DC=other,DC=lab"},
		"group, not a DN*":   {Action: "create", SAM: "rz.test2", UPN: "rz.test2@" + dns, Surname: "x2", OU: ou, Groups: []string{"*"}},
	} {
		if r, err := run(q); err == nil {
			t.Errorf("%s: accepted %+v", what, r)
		} else {
			t.Logf("%s: %v", what, err)
		}
	}
	for _, q := range []string{"rz.test1", "rz.test1@example.com", "rz.test1@" + dns} {
		if r := must(proto.ADRequest{Action: "find", Query: q, Exact: true}); len(r.Users) != 1 || r.Users[0].GUID != u.GUID {
			t.Errorf("find %s: %+v", q, r.Users)
		}
	}
	if r := must(proto.ADRequest{Action: "find", Query: "Marija"}); len(r.Users) != 1 {
		t.Errorf("find by name: %+v", r.Users)
	}
	if r := must(proto.ADRequest{Action: "find", Query: "*", Exact: true}); len(r.Users) != 0 {
		t.Errorf("a * must be a character: %+v", r.Users)
	}
	// Administrative accounts: nothing changes.
	for _, name := range []string{"Administrator", "krbtgt", "Guest"} {
		r := must(proto.ADRequest{Action: "find", Query: name, Exact: true})
		if len(r.Users) != 1 || !r.Users[0].Privileged {
			t.Errorf("%s is not marked: %+v", name, r.Users)
			continue
		}
		for _, a := range []string{"disable", "enable", "unlock", "reset_password", "remove_groups"} {
			if _, err := run(proto.ADRequest{Action: a, GUID: r.Users[0].GUID}); err == nil || !strings.Contains(err.Error(), "administrative") {
				t.Fatalf("%s of %s: %v", a, name, err)
			}
		}
	}
	r := must(proto.ADRequest{Action: "find", Query: "rz.nested", Exact: true}) // made by the caller, member of nested
	if len(r.Users) != 1 || !r.Users[0].Privileged || r.Users[0].Why != "administrative group" {
		t.Errorf("nested administrator: %+v", r.Users)
	}
	if len(r.Users) == 1 {
		check.GUID = r.Users[0].GUID
		if x, err := run(check); err == nil {
			t.Errorf("groups of an administrator copied: %+v", x)
		}
	}
	if r := must(proto.ADRequest{Action: "find", Query: "rz.sync", Exact: true}); len(r.Users) != 1 || !r.Users[0].Privileged {
		t.Errorf("account that may read all password hashes: %+v", r.Users)
	}
	if r := must(proto.ADRequest{Action: "find", Query: "rz.service", Exact: true}); len(r.Users) != 1 || r.Users[0].Why != "service account" {
		t.Errorf("service account: %+v", r.Users)
	}
	// Changes.
	if r := must(proto.ADRequest{Action: "disable", GUID: u.GUID}); r.User.Enabled || r.Already {
		t.Error("disable")
	}
	if r := must(proto.ADRequest{Action: "disable", GUID: u.GUID}); !r.Already {
		t.Error("disable twice")
	}
	if r := must(proto.ADRequest{Action: "enable", GUID: u.GUID}); !r.User.Enabled {
		t.Error("enable")
	}
	if r := must(proto.ADRequest{Action: "unlock", GUID: u.GUID}); !r.Already {
		t.Error("unlock of an account that is not locked")
	}
	if r := must(proto.ADRequest{Action: "reset_password", GUID: u.GUID}); len(r.Password) != 20 || r.Password == c.Password {
		t.Error("reset")
	}
	if r := must(proto.ADRequest{Action: "remove_groups", GUID: u.GUID}); !slices.Equal(r.Removed, []string{group}) || len(r.User.Groups) != 0 {
		t.Errorf("groups: %+v", r)
	}
	users := "CN=Users," + ou[strings.Index(ou, "DC="):]
	if r := must(proto.ADRequest{Action: "move_ou", GUID: u.GUID, OU: users}); r.User.OU != users {
		t.Errorf("move: %+v", r.User)
	}
	if r := must(proto.ADRequest{Action: "move_ou", GUID: u.GUID, OU: ou}); r.User.OU != ou {
		t.Errorf("move back: %+v", r.User)
	}
}

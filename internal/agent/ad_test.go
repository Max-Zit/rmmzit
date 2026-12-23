package agent

import (
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestADFilterAndPassword(t *testing.T) {
	f := adFilter(proto.ADRequest{Action: proto.ADFind, Query: `a*)(objectClass=*\`, Exact: true})
	if strings.Contains(f, "a*") || !strings.Contains(f, `(mail=a\2a\29\28objectClass=\2a\5c)`) {
		t.Fatal(f)
	}
	seen := map[string]bool{}
	for range 200 {
		p, err := adPassword()
		if err != nil || len(p) != 20 || seen[p] || !strings.ContainsAny(p, "!#%+-=?@") || !strings.ContainsAny(p, "23456789") {
			t.Fatal(p, err)
		}
		seen[p] = true
	}
}

func TestADRequestValid(t *testing.T) {
	const guid = "0f8fad5b-d9cb-469f-a165-70867728950e"
	good := []proto.ADRequest{
		{Action: "find", Query: "ana@example.com", Exact: true}, {Action: "ous"}, {Action: "disable", GUID: guid},
		{Action: "move_ou", GUID: guid, OU: "OU=Prodaja i nabavka,DC=bz,DC=lab"},
		{Action: "create", SAM: "ana.anic", UPN: "ana.anic@bz.lab", GivenName: "Ana", Surname: "Anić", OU: "OU=X,DC=bz,DC=lab", Groups: []string{"Sales"}},
	}
	for _, q := range good {
		if err := q.Valid(); err != nil {
			t.Errorf("%+v: %v", q, err)
		}
	}
	bad := []proto.ADRequest{
		{}, {Action: "delete", GUID: guid}, {Action: "find"}, {Action: "find", Query: "a"}, {Action: "find", Query: "a\x00b", Exact: true}, {Action: "disable"}, {Action: "disable", GUID: "Administrator"},
		{Action: "move_ou", GUID: guid, OU: "x"}, {Action: "create", SAM: "a b", UPN: "a@b.c", Surname: "x", OU: "OU=X,DC=bz"},
		{Action: "create", SAM: "ab", UPN: "a@b.c", OU: "OU=X,DC=bz"}, {Action: "create", SAM: "ab", UPN: "a)(b", Surname: "x", OU: "OU=X,DC=bz"},
	}
	for _, q := range bad {
		if q.Valid() == nil {
			t.Errorf("accepted: %+v", q)
		}
	}
}

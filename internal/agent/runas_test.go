package agent

import (
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestPickSession(t *testing.T) {
	ana := userSession{ID: 2, Domain: "CORP", Name: "ana", Active: true}
	bob := userSession{ID: 3, Domain: "PC1", Name: "Bob"}
	ana2 := userSession{ID: 5, Domain: "CORP", Name: "Ana", Active: true}
	otherAna := userSession{ID: 6, Domain: "PC1", Name: "ana", Active: true}

	if _, err := pickSession(nil, ""); err == nil || !strings.Contains(err.Error(), "nobody is signed in") {
		t.Fatalf("nobody: %v", err)
	}
	if _, err := pickSession(nil, "ana"); err == nil {
		t.Fatal("nobody, named: accepted")
	}
	if s, err := pickSession([]userSession{ana}, ""); err != nil || s.ID != 2 || s.Account() != `CORP\ana` {
		t.Fatalf("one: %+v %v", s, err)
	}
	// Two sessions and no name: refused, naming both.
	_, err := pickSession([]userSession{ana, bob}, "")
	if err == nil || !strings.Contains(err.Error(), `CORP\ana in session 2, active`) || !strings.Contains(err.Error(), `PC1\Bob in session 3, disconnected`) {
		t.Fatalf("two: %v", err)
	}
	// Named: by name or DOMAIN\name, any case.
	for _, want := range []string{"bob", `pc1\BOB`, "Bob"} {
		if s, err := pickSession([]userSession{ana, bob}, want); err != nil || s.ID != 3 {
			t.Fatalf("%s: %+v %v", want, s, err)
		}
	}
	if s, err := pickSession([]userSession{ana, bob}, `CORP\ana`); err != nil || s.ID != 2 {
		t.Fatalf("domain name: %+v %v", s, err)
	}
	// Wrong domain, unknown name: refused.
	for _, want := range []string{`OTHER\ana`, "carol", `\ana`, `CORP\`} {
		if _, err := pickSession([]userSession{ana, bob}, want); err == nil {
			t.Fatalf("%q accepted", want)
		}
	}
	// The same user twice, or a bare name of two accounts: refused.
	if _, err := pickSession([]userSession{ana, ana2}, "ana"); err == nil || !strings.Contains(err.Error(), "matches 2 sessions") {
		t.Fatalf("same user twice: %v", err)
	}
	if _, err := pickSession([]userSession{ana, otherAna}, "ana"); err == nil {
		t.Fatal("two accounts named ana: accepted")
	}
	if s, err := pickSession([]userSession{ana, otherAna}, `PC1\ana`); err != nil || s.ID != 6 {
		t.Fatalf("disambiguated: %+v %v", s, err)
	}
}

func TestCheckUserToken(t *testing.T) {
	const medium = 0x2000
	ok := []tokenFacts{
		{ElevationType: elevationLimited, Integrity: medium},           // an administrator with UAC: the filtered token
		{ElevationType: elevationDefault, Integrity: medium},           // a standard user
		{ElevationType: elevationDefault, Integrity: 0x1000 /* low */}, // low integrity is fine
	}
	for _, f := range ok {
		if err := checkUserToken(f); err != nil {
			t.Errorf("%+v refused: %v", f, err)
		}
	}
	bad := map[string]tokenFacts{
		"service":            {Service: true, ElevationType: elevationDefault, Integrity: medium},
		"elevated half":      {ElevationType: elevationFull, Elevated: true, Integrity: integrityHigh},
		"UAC off":            {ElevationType: elevationDefault, Elevated: true, Integrity: integrityHigh},
		"unknown type":       {ElevationType: 7, Integrity: medium},
		"zero type":          {Integrity: medium},
		"high integrity":     {ElevationType: elevationDefault, Integrity: integrityHigh},
		"system integrity":   {ElevationType: elevationLimited, Integrity: 0x4000},
		"elevated + limited": {ElevationType: elevationLimited, Elevated: true, Integrity: medium},
	}
	for name, f := range bad {
		if err := checkUserToken(f); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := checkUserToken(bad["UAC off"]); err == nil || !strings.Contains(err.Error(), "UAC is off") {
		t.Errorf("UAC off message: %v", err)
	}
}

func TestCheckRunAs(t *testing.T) {
	cases := []struct {
		a      proto.ScriptRun
		asUser bool
		ok     bool
	}{
		{proto.ScriptRun{}, false, true},
		{proto.ScriptRun{RunAs: "user"}, true, true},
		{proto.ScriptRun{RunAs: "user", User: `CORP\ana`}, true, true},
		{proto.ScriptRun{User: "ana"}, false, false},                 // a name alone never means "as the user"
		{proto.ScriptRun{RunAs: "system"}, false, false},             // the API's word; never sent to agents
		{proto.ScriptRun{RunAs: "User"}, false, false},               // exact value only
		{proto.ScriptRun{RunAs: "user", User: "a\nb"}, false, false}, // no line breaks
		{proto.ScriptRun{RunAs: "user", User: strings.Repeat("x", 257)}, false, false},
	}
	for _, c := range cases {
		asUser, err := checkRunAs(c.a)
		if (err == nil) != c.ok || (c.ok && asUser != c.asUser) {
			t.Errorf("%+v: %v %v", c.a, asUser, err)
		}
	}
}

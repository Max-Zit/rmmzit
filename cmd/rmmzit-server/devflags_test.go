package main

import "testing"

// --dev-no-2fa on a real database no longer stops the server: it is
// ignored (U2); the lab cases keep working.
func TestPlanDevNo2FA(t *testing.T) {
	for _, c := range []struct {
		name                string
		flag, banner, devDB bool
		allow               string
		want                devNo2FAPlan
		fails               bool
	}{
		{name: "no flags", want: devNo2FAPlan{}},
		{name: "real database", flag: true, want: devNo2FAPlan{Ignored: true}},
		{name: "real database, allow not 1", flag: true, allow: "yes", want: devNo2FAPlan{Ignored: true}},
		{name: "real database with banner off", flag: true, banner: true, want: devNo2FAPlan{Ignored: true}},
		{name: "embedded database", flag: true, devDB: true, want: devNo2FAPlan{On: true}},
		{name: "lab server", flag: true, allow: "1", want: devNo2FAPlan{On: true}},
		{name: "lab server without banner", flag: true, banner: true, allow: "1", want: devNo2FAPlan{On: true, NoBanner: true}},
		{name: "banner flag alone", banner: true, devDB: true, fails: true},
	} {
		got, err := planDevNo2FA(c.flag, c.banner, c.devDB, c.allow)
		if (err != nil) != c.fails || got != c.want {
			t.Errorf("%s: %+v %v, want %+v (fails %v)", c.name, got, err, c.want, c.fails)
		}
	}
}

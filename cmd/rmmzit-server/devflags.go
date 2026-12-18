package main

import "errors"

// devNo2FAPlan is what --dev-no-2fa and --dev-no-banner do at a start.
type devNo2FAPlan struct {
	On       bool // sign-in with the password only (red warning, audited)
	Ignored  bool // given on a real database: does nothing, administrators see a note
	NoBanner bool // leave out the red warning
}

// planDevNo2FA: --dev-no-2fa works on the embedded development database or
// with RMMZIT_ALLOW_DEV_NO_2FA=1 (lab servers). On a real database it is
// ignored instead of stopping the server, so an update never fails and
// rolls back because of the flag; two-factor sign-in then follows
// Settings → Security. --dev-no-banner only goes with --dev-no-2fa and
// works only when that is honoured.
func planDevNo2FA(devNo2FA, devNoBanner, devDB bool, allow string) (devNo2FAPlan, error) {
	var p devNo2FAPlan
	switch {
	case devNo2FA && (devDB || allow == "1"):
		p.On = true
	case devNo2FA:
		p.Ignored = true
	}
	if devNoBanner {
		if !devNo2FA {
			return p, errors.New("--dev-no-banner only goes with --dev-no-2fa")
		}
		p.NoBanner = p.On
	}
	return p, nil
}

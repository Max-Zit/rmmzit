//go:build linux

package agent

import (
	"errors"
	"testing"
)

// An nft error without output must not end in an empty ": ".
func TestNftError(t *testing.T) {
	base := errors.New("nftables (the nft program) is not installed")
	if got := nftError(base, "", 500).Error(); got != "nft: nftables (the nft program) is not installed" {
		t.Errorf("without output: %q", got)
	}
	if !errors.Is(nftError(base, "", 500), base) {
		t.Error("the cause is lost")
	}
	if got := nftError(errors.New("exit status 1"), "Error: syntax error", 500).Error(); got != "nft: exit status 1: Error: syntax error" {
		t.Errorf("with output: %q", got)
	}
}

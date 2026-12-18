//go:build linux

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Network isolation on Linux: one nftables table of the agent (see
// nftRuleset), loaded atomically with "nft -f -". It does not survive a
// restart of the computer; the agent sets it again at its start.

// nftPath finds nft (the service's PATH may lack the sbin folders).
func nftPath() (string, error) {
	if p, err := exec.LookPath("nft"); err == nil {
		return p, nil
	}
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft"} {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p, nil
		}
	}
	return "", errors.New("nftables (the nft program) is not installed; install it (for example: apt install nftables) to isolate this computer")
}

// runNft runs nft with the script on stdin, or with args.
func runNft(script string, args ...string) (string, error) {
	nft, err := nftPath()
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, nft, args...) // #nosec G204 -- fixed program and arguments
	if script != "" {
		cmd.Stdin = strings.NewReader(script)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return strings.TrimSpace(out.String()), err
}

func applyIsolation(p NetPolicy) error {
	if out, err := runNft(nftRuleset(p), "-f", "-"); err != nil {
		return fmt.Errorf("nft: %v: %s", err, clipText(out, 500))
	}
	return nil
}

func removeIsolation() error {
	if _, err := nftPath(); err != nil {
		return nil // without nft there is no table of ours
	}
	if out, err := runNft(nftRelease, "-f", "-"); err != nil {
		return fmt.Errorf("nft: %v: %s", err, clipText(out, 500))
	}
	return nil
}

func isolationActive() (bool, error) {
	if _, err := nftPath(); err != nil {
		return false, nil
	}
	out, err := runNft("", "list", "table", "inet", "rmmzit_isolate")
	if err == nil {
		return true, nil
	}
	if strings.Contains(out, "No such file or directory") || strings.Contains(out, "does not exist") {
		return false, nil
	}
	return false, fmt.Errorf("nft: %v: %s", err, clipText(out, 300))
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// dnsServers reads the resolvers of /etc/resolv.conf. With the
// systemd-resolved stub (127.0.0.53, always allowed as loopback) its
// upstream servers come from /run/systemd/resolve/resolv.conf.
func dnsServers() []netip.Addr {
	var out []netip.Addr
	for _, f := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
		if b, err := os.ReadFile(f); err == nil { // #nosec G304 -- fixed system files
			out = append(out, parseResolvConf(string(b))...)
		}
	}
	return out
}

// showUserMessage writes the message to the terminals of the signed-in
// users (wall; desktop sessions do not show it).
func showUserMessage(msg string) {
	wall, err := exec.LookPath("wall")
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, wall) // #nosec G204 -- fixed program; the text goes on stdin
	cmd.Stdin = strings.NewReader("RMMZit: " + msg + "\n")
	_ = cmd.Run()
}

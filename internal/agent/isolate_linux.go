//go:build linux

package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Network isolation on Linux: one nftables table of the agent (see
// nftRuleset), loaded atomically with "nft -f -". It does not survive a
// restart of the computer: a small systemd unit sets it again before the
// network comes up (isolationAtBoot), and the agent at its own start.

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
		return nftError(err, out, 500)
	}
	return nil
}

func removeIsolation() error {
	if _, err := nftPath(); err != nil {
		return nil // without nft there is no table of ours
	}
	if out, err := runNft(nftRelease, "-f", "-"); err != nil {
		return nftError(err, out, 500)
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
	return false, nftError(err, out, 300)
}

func clipText(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// readFiles reads the files of the patterns (missing ones are skipped).
func readFiles(patterns ...string) []string {
	var out []string
	for _, p := range patterns {
		files, _ := filepath.Glob(p)
		for _, f := range files {
			if b, err := os.ReadFile(f); err == nil { // #nosec G304 -- fixed system paths
				out = append(out, string(b))
			}
		}
	}
	return out
}

// dnsServers reads the resolvers of /etc/resolv.conf and, as the agent's
// lookups may go to a local stub or forwarder (127.0.0.53 of
// systemd-resolved, 127.0.1.1 of NetworkManager's dnsmasq, a local dnsmasq
// or unbound; loopback is always allowed), the upstream servers that
// forwarder uses: the resolv.conf files systemd-resolved, NetworkManager,
// dnsmasq and resolvconf keep, and the server lines of dnsmasq and unbound.
func dnsServers() []netip.Addr {
	var out []netip.Addr
	for _, t := range readFiles("/etc/resolv.conf", "/run/systemd/resolve/resolv.conf", "/run/NetworkManager/no-stub-resolv.conf",
		"/run/NetworkManager/resolv.conf", "/run/dnsmasq/resolv.conf", "/run/resolvconf/interface/*", "/etc/resolvconf/run/interface/*") {
		out = append(out, parseResolvConf(t)...)
	}
	for _, t := range readFiles("/etc/dnsmasq.conf", "/etc/dnsmasq.d/*", "/etc/NetworkManager/dnsmasq.d/*") {
		servers, files := parseDnsmasq(t)
		out = append(out, servers...)
		for _, rt := range readFiles(files...) {
			out = append(out, parseResolvConf(rt)...)
		}
	}
	for _, t := range readFiles("/etc/unbound/unbound.conf", "/etc/unbound/unbound.conf.d/*.conf") {
		out = append(out, parseUnboundForward(t)...)
	}
	return out
}

// timeServers resolves the time servers of systemd-timesyncd (its
// configuration and the ones networkd learned by DHCP), chrony and ntpd.
// Without any configured, timesyncd uses its built-in servers, which the
// shipped timesyncd.conf names in a comment.
func timeServers(ctx context.Context) []netip.Addr {
	var names, defaults []string
	for _, t := range readFiles("/etc/systemd/timesyncd.conf", "/etc/systemd/timesyncd.conf.d/*.conf", "/run/systemd/timesyncd.conf.d/*.conf",
		"/usr/lib/systemd/timesyncd.conf.d/*.conf", "/run/systemd/netif/links/*") {
		s, d := parseTimesyncd(t)
		names, defaults = append(names, s...), append(defaults, d...)
	}
	for _, t := range readFiles("/etc/chrony/chrony.conf", "/etc/chrony.conf", "/etc/chrony/conf.d/*.conf", "/etc/chrony/sources.d/*.sources",
		"/etc/ntp.conf", "/etc/ntpsec/ntp.conf") {
		names = append(names, parseNTPConf(t)...)
	}
	if len(names) == 0 {
		names = defaults
	}
	return resolveNames(ctx, names, maxNTPAddrs)
}

// dhcpServers: the Linux rules allow DHCP by its privileged client ports.
func dhcpServers() []netip.Addr { return nil }

// connInterface finds the interface with the local address and tells a
// VPN or tunnel interface (see isTunnelLink).
func connInterface(local netip.Addr) (string, bool, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return "", false, err
	}
	for _, ifc := range ifs {
		addrs, _ := ifc.Addrs()
		for _, x := range addrs {
			n, ok := x.(*net.IPNet)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(n.IP); !ok || cleanAddr(ip) != local {
				continue
			}
			sys := filepath.Join("/sys/class/net", filepath.Base(ifc.Name))
			typ := -1
			if b, err := os.ReadFile(filepath.Join(sys, "type")); err == nil { // #nosec G304 -- sysfs of a kernel interface name
				typ, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			}
			_, terr := os.Stat(filepath.Join(sys, "tun_flags"))
			return ifc.Name, isTunnelLink(ifc.Name, typ, terr == nil), nil
		}
	}
	return "", false, nil
}

// IsAdmin: the local isolation commands need root.
func IsAdmin() bool { return os.Geteuid() == 0 }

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

// nftError is an error of nft with its output (when it printed any).
func nftError(err error, out string, max int) error {
	if out == "" {
		return fmt.Errorf("nft: %w", err)
	}
	return fmt.Errorf("nft: %v: %s", err, clipText(out, max))
}

// The unit that sets the recorded isolation early in the start of the
// computer. It exists only while the computer is isolated. nftables.service
// empties all rules when it starts, so this one comes after it.
const (
	agentProgram      = "/usr/local/bin/rmmzit-agent"
	isolationUnitName = "rmmzit-agent-isolation.service"
	isolationUnitPath = "/etc/systemd/system/" + isolationUnitName
	isolationUnit     = `[Unit]
Description=RMMZit network isolation
Documentation=https://rmmzit.com
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + agentProgram + ` isolation restore

[Install]
WantedBy=sysinit.target
`
)

// isolationAtBoot installs or removes that unit (only for the installed
// agent on a computer with systemd).
func isolationAtBoot(on bool) error {
	if exe, err := os.Executable(); err != nil || exe != agentProgram {
		return nil
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return nil
	}
	old, err := os.ReadFile(isolationUnitPath)
	if !on {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		derr := runSystemctl("disable", isolationUnitName)
		if err := os.Remove(isolationUnitPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return errors.Join(derr, runSystemctl("daemon-reload"))
	}
	if err != nil || string(old) != isolationUnit {
		if err := os.WriteFile(isolationUnitPath, []byte(isolationUnit), 0o644); err != nil { // #nosec G306 -- a systemd unit is world-readable
			return err
		}
		if err := runSystemctl("daemon-reload"); err != nil {
			return err
		}
	}
	return runSystemctl("enable", isolationUnitName)
}

func runSystemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput(); err != nil { // #nosec G204 -- fixed arguments
		return fmt.Errorf("systemctl %s: %w: %s", args[0], err, clipText(strings.TrimSpace(string(out)), 300))
	}
	return nil
}

// syncDir puts a rename in the folder on the disk.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil { // #nosec G304 -- the data directory
		_ = d.Sync()
		_ = d.Close()
	}
}

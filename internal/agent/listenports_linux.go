//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/max-zit/rmmzit/internal/proto"
)

// listeningPorts lists the listening TCP and bound UDP ports (IPv4 and
// IPv6) from /proc/net; the program comes from the socket links in
// /proc/PID/fd where they can be read (else it stays empty).
func listeningPorts() ([]proto.ListenPort, error) {
	var all []sockEntry
	read := 0
	for _, f := range []struct{ file, proto string }{{"tcp", "tcp"}, {"tcp6", "tcp"}, {"udp", "udp"}, {"udp6", "udp"}} {
		b, err := os.ReadFile(filepath.Join("/proc/net", f.file)) // #nosec G304 -- fixed /proc files
		if err != nil {
			continue // no IPv6, for example
		}
		read++
		all = append(all, parseProcNet(b, f.proto)...)
	}
	if read == 0 {
		return nil, errors.New("cannot read /proc/net")
	}
	want := map[uint64]bool{}
	for _, e := range all {
		if e.Inode != 0 {
			want[e.Inode] = true
		}
	}
	names := socketOwners(want)
	out := make([]proto.ListenPort, 0, len(all))
	for _, e := range all {
		out = append(out, proto.ListenPort{Proto: e.Proto, Port: e.Port, Address: addrText(e.Addr), Process: names[e.Inode]})
	}
	return listenList(out), nil
}

// socketOwners maps the wanted socket inodes to the name of a process
// that holds them, as far as /proc can be read.
func socketOwners(want map[uint64]bool) map[uint64]string {
	out := map[uint64]string{}
	if len(want) == 0 {
		return out
	}
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, p := range procs {
		if _, err := strconv.ParseUint(p.Name(), 10, 32); err != nil {
			continue
		}
		dir := filepath.Join("/proc", p.Name())
		fds, err := os.ReadDir(filepath.Join(dir, "fd"))
		if err != nil {
			continue
		}
		name, named := "", false
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(dir, "fd", fd.Name()))
			if err != nil {
				continue
			}
			inode, ok := socketInode(link)
			if !ok || !want[inode] {
				continue
			}
			if !named {
				b, _ := os.ReadFile(filepath.Join(dir, "comm")) // #nosec G304 -- /proc entries
				name, named = strings.TrimSpace(string(b)), true
			}
			if name != "" {
				out[inode] = name
				delete(want, inode)
			}
		}
		if len(want) == 0 {
			break
		}
	}
	return out
}

// stoppedAutoInventory lists the failed systemd services (at most
// proto.MaxInventoryStopped); nil without systemd.
func stoppedAutoInventory(ctx context.Context) []string {
	if !have("systemctl") {
		return nil
	}
	list := failedUnits(ctx)
	if list == nil {
		return nil
	}
	return stoppedList(list)
}

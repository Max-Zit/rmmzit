//go:build windows

package agent

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/max-zit/rmmzit/internal/proto"
)

var (
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

// Table classes of GetExtendedTcpTable and GetExtendedUdpTable.
const (
	tcpTableOwnerPIDListener = 3 // TCP_TABLE_OWNER_PID_LISTENER
	udpTableOwnerPID         = 1 // UDP_TABLE_OWNER_PID
)

// ipTable reads one table of the IP helper; the buffer grows while the
// table does.
func ipTable(proc *windows.LazyProc, af, class uint32) ([]byte, error) {
	size := uint32(16 << 10)
	for range 5 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(af), uintptr(class), 0) // #nosec G103 -- Win32 buffer
		switch windows.Errno(r) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10 // sockets may be added between the calls
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, errors.New("the table keeps growing")
}

// processNames maps process IDs to program names.
func processNames() map[uint32]string {
	out := map[uint32]string{0: "System Idle Process", 4: "System"}
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return out
	}
	defer windows.CloseHandle(snap)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		out[e.ProcessID] = windows.UTF16ToString(e.ExeFile[:])
	}
	return out
}

// listeningPorts lists the listening TCP and bound UDP ports (IPv4 and
// IPv6) with the program that owns each.
func listeningPorts() ([]proto.ListenPort, error) {
	type table struct {
		proc  *windows.LazyProc
		af    uint32
		class uint32
		proto string
		v6    bool
	}
	var all []sockEntry
	var firstErr error
	for _, t := range []table{
		{procGetExtendedTcpTable, windows.AF_INET, tcpTableOwnerPIDListener, "tcp", false},
		{procGetExtendedTcpTable, windows.AF_INET6, tcpTableOwnerPIDListener, "tcp", true},
		{procGetExtendedUdpTable, windows.AF_INET, udpTableOwnerPID, "udp", false},
		{procGetExtendedUdpTable, windows.AF_INET6, udpTableOwnerPID, "udp", true},
	} {
		buf, err := ipTable(t.proc, t.af, t.class)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		all = append(all, parseWinTable(buf, t.proto, t.v6)...)
	}
	if len(all) == 0 && firstErr != nil {
		return nil, firstErr
	}
	names := processNames()
	out := make([]proto.ListenPort, 0, len(all))
	for _, e := range all {
		out = append(out, proto.ListenPort{Proto: e.Proto, Port: e.Port, Address: addrText(e.Addr), Process: names[e.PID]})
	}
	return listenList(out), nil
}

// triggerStarted reports whether a service is started by a trigger (a
// device, a network event…): Windows starts and stops it as needed, so
// stopped is its normal state.
func triggerStarted(s *mgr.Service) bool {
	var need uint32
	err := windows.QueryServiceConfig2(s.Handle, windows.SERVICE_CONFIG_TRIGGER_INFO, nil, 0, &need)
	if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || need < 4 {
		return false
	}
	buf := make([]byte, need)
	if err := windows.QueryServiceConfig2(s.Handle, windows.SERVICE_CONFIG_TRIGGER_INFO, &buf[0], need, &need); err != nil {
		return false
	}
	return *(*uint32)(unsafe.Pointer(&buf[0])) > 0 // #nosec G103 -- SERVICE_TRIGGER_INFO.cTriggers
}

// stoppedAutoInventory lists the services of start type Automatic that are
// not trigger-started and not running (at most proto.MaxInventoryStopped).
func stoppedAutoInventory() []string {
	h, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT|windows.SC_MANAGER_ENUMERATE_SERVICE)
	if err != nil {
		return nil
	}
	m := &mgr.Mgr{Handle: h}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return nil
	}
	out := []string{}
	for _, n := range names {
		n16, _ := windows.UTF16PtrFromString(n)
		sh, err := windows.OpenService(h, n16, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_QUERY_STATUS)
		if err != nil {
			continue
		}
		s := &mgr.Service{Name: n, Handle: sh}
		cfg, err1 := s.Config()
		st, err2 := s.Query()
		if err1 == nil && err2 == nil && cfg.StartType == mgr.StartAutomatic && st.State != windows.SERVICE_RUNNING &&
			cfg.ServiceType&(windows.SERVICE_KERNEL_DRIVER|windows.SERVICE_FILE_SYSTEM_DRIVER) == 0 && !triggerStarted(s) {
			out = append(out, n)
		}
		_ = s.Close()
	}
	return stoppedList(out)
}

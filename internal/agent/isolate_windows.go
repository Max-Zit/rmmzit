//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Network isolation on Windows: persistent filters of the Windows Filtering
// Platform (they survive a restart and are in force as soon as the Base
// Filtering Engine runs, before anyone signs in). The agent owns a provider
// and a sublayer with fixed keys; its filters have fixed keys too, so
// release removes exactly them. Everything is changed in one WFP
// transaction: on any error it is aborted and nothing changes.

var (
	modFwpuclnt                   = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0           = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0          = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmTransactionBegin0     = modFwpuclnt.NewProc("FwpmTransactionBegin0")
	procFwpmTransactionCommit0    = modFwpuclnt.NewProc("FwpmTransactionCommit0")
	procFwpmTransactionAbort0     = modFwpuclnt.NewProc("FwpmTransactionAbort0")
	procFwpmProviderAdd0          = modFwpuclnt.NewProc("FwpmProviderAdd0")
	procFwpmProviderGetByKey0     = modFwpuclnt.NewProc("FwpmProviderGetByKey0")
	procFwpmProviderDeleteByKey0  = modFwpuclnt.NewProc("FwpmProviderDeleteByKey0")
	procFwpmSubLayerAdd0          = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmSubLayerGetByKey0     = modFwpuclnt.NewProc("FwpmSubLayerGetByKey0")
	procFwpmSubLayerDeleteByKey0  = modFwpuclnt.NewProc("FwpmSubLayerDeleteByKey0")
	procFwpmFilterAdd0            = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmFilterGetByKey0       = modFwpuclnt.NewProc("FwpmFilterGetByKey0")
	procFwpmFilterDeleteByKey0    = modFwpuclnt.NewProc("FwpmFilterDeleteByKey0")
	procFwpmLayerGetByKey0        = modFwpuclnt.NewProc("FwpmLayerGetByKey0")
	procFwpmGetAppIdFromFileName0 = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0           = modFwpuclnt.NewProc("FwpmFreeMemory0")

	modWtsapi32         = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSSendMessageW = modWtsapi32.NewProc("WTSSendMessageW")
)

// The agent's provider and sublayer (fixed keys; the filter keys are
// wfpFilterKey).
var (
	wfpProviderKey = mustGUID("b390053b-3b79-4803-a489-0496bd0910a6")
	wfpSublayerKey = mustGUID("65840de6-9e74-4ca0-8584-56734335b9a2")
)

// The C structures of fwpmtypes.h and fwptypes.h (64-bit layout; the agent
// is built for 64-bit Windows only, see wfpLayoutOK).
type fwpmDisplayData0 struct {
	Name        *uint16
	Description *uint16
}

type fwpByteBlob struct {
	Size uint32
	Data *byte
}

type fwpmProvider0 struct {
	ProviderKey  wfpGUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderData fwpByteBlob
	ServiceName  *uint16
}

type fwpmSublayer0 struct {
	SubLayerKey  wfpGUID
	DisplayData  fwpmDisplayData0
	Flags        uint32
	ProviderKey  *wfpGUID
	ProviderData fwpByteBlob
	Weight       uint16
}

// fwpValue0 is FWP_VALUE0 and FWP_CONDITION_VALUE0: a type and a union of
// numbers and pointers. Pointers in Value must be kept alive by the caller.
type fwpValue0 struct {
	Type  uint32
	Value uintptr
}

type fwpmFilterCondition0 struct {
	FieldKey  wfpGUID
	MatchType uint32
	Value     fwpValue0
}

type fwpmAction0 struct {
	Type       uint32
	FilterType wfpGUID // union with calloutKey
}

type fwpmFilter0 struct {
	FilterKey           wfpGUID
	DisplayData         fwpmDisplayData0
	Flags               uint32
	ProviderKey         *wfpGUID
	ProviderData        fwpByteBlob
	LayerKey            wfpGUID
	SubLayerKey         wfpGUID
	Weight              fwpValue0
	NumFilterConditions uint32
	FilterCondition     *fwpmFilterCondition0
	Action              fwpmAction0
	ProviderContextKey  [2]uint64 // union with rawContext (8-byte aligned)
	Reserved            *wfpGUID
	FilterID            uint64
	EffectiveWeight     fwpValue0
}

// Constants of fwptypes.h and fwpmtypes.h.
const (
	fwpUint8           = 1
	fwpUint16          = 2
	fwpUint32          = 3
	fwpByteArray16Type = 11
	fwpByteBlobType    = 12

	fwpMatchEqual       = 0
	fwpMatchFlagsAllSet = 6

	fwpActionBlock  = 0x1 | 0x1000 // FWP_ACTION_FLAG_TERMINATING
	fwpActionPermit = 0x2 | 0x1000

	fwpmProviderFlagPersistent = 0x1
	fwpmSublayerFlagPersistent = 0x1
	fwpmFilterFlagPersistent   = 0x1

	rpcCAuthnDefault = 0xFFFFFFFF

	fwpEFilterNotFound   = 0x80320003
	fwpEProviderNotFound = 0x80320005
	fwpESublayerNotFound = 0x80320007
)

// wfpLayoutOK: the structures above have the 64-bit layout.
func wfpLayoutOK() bool {
	return unsafe.Sizeof(fwpmFilter0{}) == 200 && unsafe.Sizeof(fwpmFilterCondition0{}) == 40 &&
		unsafe.Sizeof(fwpmSublayer0{}) == 72 && unsafe.Sizeof(fwpmProvider0{}) == 64
}

type wfpError struct {
	op   string
	code uint32
}

func (e *wfpError) Error() string {
	return fmt.Sprintf("Windows Filtering Platform: %s failed: %v", e.op, windows.Errno(e.code))
}

func wfpCall(op string, p *windows.LazyProc, args ...uintptr) error {
	r, _, _ := p.Call(args...)
	if code := uint32(r); code != 0 { // #nosec G115 -- the functions return a DWORD
		return &wfpError{op: op, code: code}
	}
	return nil
}

func isWFPCode(err error, code uint32) bool {
	var we *wfpError
	return errors.As(err, &we) && we.code == code
}

type wfpEngine struct{ h windows.Handle }

func wfpOpen() (*wfpEngine, error) {
	if !wfpLayoutOK() {
		return nil, errors.New("network isolation needs the 64-bit agent")
	}
	if err := modFwpuclnt.Load(); err != nil {
		return nil, err
	}
	e := &wfpEngine{}
	// No session: a normal (not dynamic) session, so persistent objects stay.
	if err := wfpCall("opening the engine", procFwpmEngineOpen0, 0, rpcCAuthnDefault, 0, 0, uintptr(unsafe.Pointer(&e.h))); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
		return nil, err
	}
	return e, nil
}

func (e *wfpEngine) close() { _, _, _ = procFwpmEngineClose0.Call(uintptr(e.h)) }

// exists asks a GetByKey function whether the object is there.
func (e *wfpEngine) exists(op string, p *windows.LazyProc, key *wfpGUID, notFound uint32) (bool, error) {
	var out uintptr
	err := wfpCall(op, p, uintptr(e.h), uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&out))) // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
	if isWFPCode(err, notFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	_, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&out))) // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
	return true, nil
}

// ours lists what of the agent's objects exist now.
type wfpOwned struct {
	filters            []wfpGUID
	sublayer, provider bool
}

func (e *wfpEngine) owned() (*wfpOwned, error) {
	o := &wfpOwned{}
	for i := 0; i < wfpMaxFilters; i++ {
		k := wfpFilterKey(i)
		ok, err := e.exists("reading a filter", procFwpmFilterGetByKey0, &k, fwpEFilterNotFound)
		if err != nil {
			return nil, err
		}
		if ok {
			o.filters = append(o.filters, k)
		}
	}
	var err error
	if o.sublayer, err = e.exists("reading the sublayer", procFwpmSubLayerGetByKey0, &wfpSublayerKey, fwpESublayerNotFound); err != nil {
		return nil, err
	}
	if o.provider, err = e.exists("reading the provider", procFwpmProviderGetByKey0, &wfpProviderKey, fwpEProviderNotFound); err != nil {
		return nil, err
	}
	return o, nil
}

// transaction runs fn in a WFP transaction: committed when fn succeeds,
// aborted (nothing changed) otherwise.
func (e *wfpEngine) transaction(fn func() error) error {
	if err := wfpCall("starting a transaction", procFwpmTransactionBegin0, uintptr(e.h), 0); err != nil {
		return err
	}
	if err := fn(); err != nil {
		_, _, _ = procFwpmTransactionAbort0.Call(uintptr(e.h))
		return err
	}
	if err := wfpCall("committing the transaction", procFwpmTransactionCommit0, uintptr(e.h)); err != nil {
		_, _, _ = procFwpmTransactionAbort0.Call(uintptr(e.h))
		return err
	}
	return nil
}

func (e *wfpEngine) deleteOwned(o *wfpOwned) error {
	for i := range o.filters {
		if err := wfpCall("deleting a filter", procFwpmFilterDeleteByKey0, uintptr(e.h), uintptr(unsafe.Pointer(&o.filters[i]))); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
			return err
		}
	}
	return nil
}

// agentAppID is the ALE application ID of this program (freed with free).
func agentAppID() (blob uintptr, free func(), err error) {
	exe, err := os.Executable()
	if err != nil {
		return 0, nil, err
	}
	p, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return 0, nil, err
	}
	if err := wfpCall("reading the program's ID", procFwpmGetAppIdFromFileName0, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&blob))); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
		return 0, nil, err
	}
	return blob, func() { _, _, _ = procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&blob))) }, nil // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
}

func wfpText(s string) *uint16 {
	p, _ := windows.UTF16PtrFromString(s)
	return p
}

// v4Host is an IPv4 address as WFP wants it (a number in host order).
func v4Host(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// wfpConditions turns rule conditions into the C form; keep holds the
// memory the pointers in them refer to.
func wfpConditions(conds []wfpCond, appID uintptr, keep *[]any) []fwpmFilterCondition0 {
	out := make([]fwpmFilterCondition0, len(conds))
	for i, c := range conds {
		x := fwpmFilterCondition0{FieldKey: c.Field, MatchType: fwpMatchEqual}
		switch c.Kind {
		case wfpValAddr:
			if c.Addr.Is4() {
				x.Value = fwpValue0{Type: fwpUint32, Value: uintptr(v4Host(c.Addr))}
			} else {
				b := new([16]byte)
				*b = c.Addr.As16()
				*keep = append(*keep, b)
				x.Value = fwpValue0{Type: fwpByteArray16Type, Value: uintptr(unsafe.Pointer(b))} // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
			}
		case wfpValUint8:
			x.Value = fwpValue0{Type: fwpUint8, Value: uintptr(c.Num)}
		case wfpValUint16:
			x.Value = fwpValue0{Type: fwpUint16, Value: uintptr(c.Num)}
		case wfpValFlags:
			x.MatchType = fwpMatchFlagsAllSet
			x.Value = fwpValue0{Type: fwpUint32, Value: uintptr(c.Num)}
		case wfpValAppID:
			x.Value = fwpValue0{Type: fwpByteBlobType, Value: appID}
		}
		out[i] = x
	}
	return out
}

func applyIsolation(p NetPolicy) error {
	e, err := wfpOpen()
	if err != nil {
		return err
	}
	defer e.close()
	o, err := e.owned()
	if err != nil {
		return err
	}
	// The server channel is allowed for this program only. Should Windows
	// not name its ID, the channel is allowed for every program (the
	// channel must stay up).
	appID, freeAppID, err := agentAppID()
	if err == nil {
		defer freeAppID()
	}
	rules := wfpRules(p, err == nil)
	if len(rules) > wfpMaxFilters {
		return errors.New("too many addresses for the isolation rules")
	}
	return e.transaction(func() error {
		if err := e.deleteOwned(o); err != nil {
			return err
		}
		if !o.provider {
			pr := fwpmProvider0{ProviderKey: wfpProviderKey, Flags: fwpmProviderFlagPersistent,
				DisplayData: fwpmDisplayData0{Name: wfpText("RMMZit agent"), Description: wfpText("Network isolation of the RMMZit agent")}}
			if err := wfpCall("adding the provider", procFwpmProviderAdd0, uintptr(e.h), uintptr(unsafe.Pointer(&pr)), 0); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
				return err
			}
			runtime.KeepAlive(&pr)
		}
		if !o.sublayer {
			sl := fwpmSublayer0{SubLayerKey: wfpSublayerKey, Flags: fwpmSublayerFlagPersistent, ProviderKey: &wfpProviderKey, Weight: 0x7fff,
				DisplayData: fwpmDisplayData0{Name: wfpText("RMMZit network isolation"), Description: wfpText("Blocks all traffic except the RMMZit agent's channel")}}
			if err := wfpCall("adding the sublayer", procFwpmSubLayerAdd0, uintptr(e.h), uintptr(unsafe.Pointer(&sl)), 0); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
				return err
			}
			runtime.KeepAlive(&sl)
		}
		for i, r := range rules {
			var keep []any
			conds := wfpConditions(r.Conds, appID, &keep)
			f := fwpmFilter0{FilterKey: wfpFilterKey(i), Flags: fwpmFilterFlagPersistent, ProviderKey: &wfpProviderKey,
				LayerKey: r.Layer, SubLayerKey: wfpSublayerKey,
				DisplayData: fwpmDisplayData0{Name: wfpText("RMMZit isolation: " + r.Name), Description: wfpText("Network isolation of the RMMZit agent")},
				Weight:      fwpValue0{Type: fwpUint8, Value: wfpBlockWeight},
				Action:      fwpmAction0{Type: fwpActionBlock}}
			if r.Permit {
				f.Weight.Value, f.Action.Type = wfpPermitWeight, fwpActionPermit
			}
			if len(conds) > 0 {
				f.NumFilterConditions, f.FilterCondition = uint32(len(conds)), &conds[0] // #nosec G115 -- a few conditions
			}
			var id uint64
			err := wfpCall("adding the filter "+r.Name, procFwpmFilterAdd0, uintptr(e.h), uintptr(unsafe.Pointer(&f)), 0, uintptr(unsafe.Pointer(&id))) // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
			runtime.KeepAlive(&f)
			runtime.KeepAlive(conds)
			runtime.KeepAlive(keep)
			if err != nil {
				return err
			}
		}
		return nil
	})
}

func removeIsolation() error {
	e, err := wfpOpen()
	if err != nil {
		return err
	}
	defer e.close()
	o, err := e.owned()
	if err != nil {
		return err
	}
	if len(o.filters) == 0 && !o.sublayer && !o.provider {
		return nil
	}
	return e.transaction(func() error {
		if err := e.deleteOwned(o); err != nil {
			return err
		}
		if o.sublayer {
			if err := wfpCall("deleting the sublayer", procFwpmSubLayerDeleteByKey0, uintptr(e.h), uintptr(unsafe.Pointer(&wfpSublayerKey))); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
				return err
			}
		}
		if o.provider {
			if err := wfpCall("deleting the provider", procFwpmProviderDeleteByKey0, uintptr(e.h), uintptr(unsafe.Pointer(&wfpProviderKey))); err != nil { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
				return err
			}
		}
		return nil
	})
}

// isolationActive: the agent's sublayer and its blocking filters exist. They
// are added and deleted in one transaction, but a tool or an administrator
// may delete single filters later; then the isolation is set up again.
func isolationActive() (bool, error) {
	e, err := wfpOpen()
	if err != nil {
		return false, err
	}
	defer e.close()
	ok, err := e.exists("reading the sublayer", procFwpmSubLayerGetByKey0, &wfpSublayerKey, fwpESublayerNotFound)
	if err != nil || !ok {
		return false, err
	}
	// The blocking filters come first (wfpRules).
	for i := range wfpBlocks {
		k := wfpFilterKey(i)
		if ok, err := e.exists("reading a filter", procFwpmFilterGetByKey0, &k, fwpEFilterNotFound); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// forAdapters calls fn for every network adapter (GetAdaptersAddresses
// with the flags); the adapter is valid only during the call.
func forAdapters(flags uint32, fn func(a *windows.IpAdapterAddresses)) error {
	size := uint32(15 << 10)
	for range 3 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])) // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return err
		}
		for a := first; a != nil; a = a.Next {
			fn(a)
		}
		return nil
	}
	return errors.New("the list of network adapters keeps growing")
}

const gaaSkipMost = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_FRIENDLY_NAME

// dnsServers lists the DNS servers configured on the network adapters.
func dnsServers() []netip.Addr {
	var out []netip.Addr
	_ = forAdapters(gaaSkipMost, func(a *windows.IpAdapterAddresses) {
		for d := a.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip, ok := netip.AddrFromSlice(d.Address.IP()); ok {
				out = append(out, ip)
			}
		}
	})
	return out
}

// dhcpServers lists the DHCP servers (v4 and v6) of the network adapters.
func dhcpServers() []netip.Addr {
	var out []netip.Addr
	_ = forAdapters(gaaSkipMost, func(a *windows.IpAdapterAddresses) {
		for _, s := range []windows.SocketAddress{a.Dhcpv4Server, a.Dhcpv6Server} {
			if s.Sockaddr == nil {
				continue
			}
			if ip, ok := netip.AddrFromSlice(s.IP()); ok {
				out = append(out, ip)
			}
		}
	})
	return out
}

// w32timeValue reads a value of the Windows Time service's parameters; a
// group policy wins over the service's own setting.
func w32timeValue(name string) string {
	for _, path := range []string{`SOFTWARE\Policies\Microsoft\W32Time\Parameters`, `SYSTEM\CurrentControlSet\Services\W32Time\Parameters`} {
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue(name)
		_ = k.Close()
		if err == nil && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// timeServers resolves the time servers of the Windows Time service
// (NtpServer). A computer in a domain (Type NT5DS or AllSync) takes the
// time from its domain controllers, which as a rule are its DNS servers:
// those are allowed for NTP too.
func timeServers(ctx context.Context) []netip.Addr {
	var out []netip.Addr
	switch strings.ToUpper(strings.TrimSpace(w32timeValue("Type"))) {
	case "NOSYNC":
		return nil
	case "NT5DS", "ALLSYNC":
		out = append(out, dnsServers()...)
	}
	out = append(out, resolveNames(ctx, parseW32TimeServers(w32timeValue("NtpServer")), maxNTPAddrs)...)
	return mergeAddrs(maxNTPAddrs, out)
}

// connInterface finds the adapter with the local address and tells a VPN
// or tunnel adapter (see isTunnelAdapter).
func connInterface(local netip.Addr) (string, bool, error) {
	var name string
	var tunnel bool
	err := forAdapters(windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST|windows.GAA_FLAG_SKIP_DNS_SERVER, func(a *windows.IpAdapterAddresses) {
		if name != "" {
			return
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if ip, ok := netip.AddrFromSlice(u.Address.IP()); ok && cleanAddr(ip) == local {
				desc, friendly := windows.UTF16PtrToString(a.Description), windows.UTF16PtrToString(a.FriendlyName)
				name, tunnel = friendly, isTunnelAdapter(a.IfType, desc, friendly)
				if name == "" {
					name = desc
				}
				return
			}
		}
	})
	return name, tunnel, err
}

// IsAdmin: the local isolation commands need an administrator (elevated)
// or SYSTEM.
func IsAdmin() bool { return privileged() }

// showUserMessage shows a message box in every active session (without
// waiting for an answer).
func showUserMessage(msg string) {
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil {
		return
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions))) // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
	title, _ := windows.UTF16FromString("RMMZit")
	text, _ := windows.UTF16FromString(msg)
	for _, s := range unsafe.Slice(sessions, count) { // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
		if s.State != windows.WTSActive {
			continue
		}
		var resp uint32
		_, _, _ = procWTSSendMessageW.Call(0, uintptr(s.SessionID),
			uintptr(unsafe.Pointer(&title[0])), uintptr((len(title)-1)*2), // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
			uintptr(unsafe.Pointer(&text[0])), uintptr((len(text)-1)*2), // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
			uintptr(windows.MB_OK|windows.MB_ICONWARNING|windows.MB_SETFOREGROUND|windows.MB_TOPMOST), 0,
			uintptr(unsafe.Pointer(&resp)), 0) // #nosec G103 -- Windows Filtering Platform / IP Helper structures passed to the system
	}
}

// isolationAtBoot: nothing to do here (see FirewallOps.AtBoot).
func isolationAtBoot(bool) error { return nil }

// syncDir: a folder cannot be synced here.
func syncDir(string) {}

//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Installed programs from the uninstall entries in the registry, and their
// silent removal. winget runs an uninstaller as it is registered, without
// a silent switch: an NSIS uninstaller (Winamp) then waits for a click on
// the invisible SYSTEM desktop while winget reports success. So the agent
// picks the silent way itself and reports success only when the entry is
// gone.

func init() {
	register(proto.KindPrograms, func(context.Context, json.RawMessage) (any, error) {
		return listPrograms(), nil
	})
	register(proto.KindUninstall, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a proto.Uninstall
		if err := args(raw, &a); err != nil {
			return nil, err
		}
		if !proto.ValidProgramKey(a.Key) {
			return nil, errors.New("bad program key")
		}
		return uninstallProgram(ctx, a.Key, a.Auto)
	})
}

const uninstallPath = `Software\Microsoft\Windows\CurrentVersion\Uninstall`

// arpView is one place with uninstall entries.
type arpView struct {
	id   string // HKLM64, HKLM32, HKU:<sid>
	root registry.Key
	path string
	wow  uint32
	user string
}

func arpViews() []arpView {
	v := []arpView{
		{id: "HKLM64", root: registry.LOCAL_MACHINE, path: uninstallPath, wow: registry.WOW64_64KEY},
		{id: "HKLM32", root: registry.LOCAL_MACHINE, path: uninstallPath, wow: registry.WOW64_32KEY},
	}
	// The registry of every signed-in user (programs installed per user).
	if k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := k.ReadSubKeyNames(-1)
		_ = k.Close()
		for _, sid := range sids {
			if !strings.HasPrefix(sid, "S-1-5-21-") || strings.HasSuffix(sid, "_Classes") {
				continue
			}
			v = append(v, arpView{id: "HKU:" + sid, root: registry.USERS, path: sid + `\` + uninstallPath, wow: registry.WOW64_64KEY, user: accountName(sid)})
		}
	}
	return v
}

func accountName(sid string) string {
	s, err := windows.StringToSid(sid)
	if err != nil {
		return sid
	}
	acc, dom, _, err := s.LookupAccount("")
	if err != nil {
		return sid
	}
	if dom != "" {
		return dom + `\` + acc
	}
	return acc
}

func regString(k registry.Key, name string) string {
	s, _, err := k.GetStringValue(name)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func regDword(k registry.Key, name string) uint64 {
	n, _, _ := k.GetIntegerValue(name)
	return n
}

// maxPrograms limits the list (per-user entries are written by users).
const maxPrograms = 5000

func listPrograms() *proto.ProgramsResult {
	res := &proto.ProgramsResult{Programs: []proto.Program{}}
	seen := map[string]bool{}
	for _, v := range arpViews() {
		k, err := registry.OpenKey(v.root, v.path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|v.wow)
		if err != nil {
			continue
		}
		names, _ := k.ReadSubKeyNames(-1)
		_ = k.Close()
		for _, name := range names {
			e, err := registry.OpenKey(v.root, v.path+`\`+name, registry.QUERY_VALUE|v.wow)
			if err != nil {
				continue
			}
			p := proto.Program{
				Key: v.id + ":" + name, Name: trim(regString(e, "DisplayName"), 300), Version: trim(regString(e, "DisplayVersion"), 100),
				Publisher: trim(regString(e, "Publisher"), 300), User: v.user,
			}
			hidden := p.Name == "" || regDword(e, "SystemComponent") == 1 || regString(e, "ParentKeyName") != ""
			// Per-user entries are the user's own text: nothing they name is
			// opened or run (see uninstallProgram). The agent does not remove
			// itself either.
			if !hidden && v.root != registry.USERS && !ownProduct(p.Name) {
				m := silentMethod(e, name)
				p.Silent = m != ""
				if p.Silent && m != "msi" {
					p.Unsafe = uninstallerTrusted(registeredUninstaller(e, m)) != nil
				}
			}
			_ = e.Close()
			// The same program can be in both registry views.
			dup := p.Name + "|" + p.Version + "|" + p.User
			if hidden || seen[dup] || !proto.ValidProgramKey(p.Key) {
				continue
			}
			if len(res.Programs) >= maxPrograms {
				break
			}
			seen[dup] = true
			res.Programs = append(res.Programs, p)
		}
	}
	sort.Slice(res.Programs, func(i, j int) bool {
		return strings.ToLower(res.Programs[i].Name) < strings.ToLower(res.Programs[j].Name)
	})
	return res
}

var msiCodeRE = regexp.MustCompile(`^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$`)

// silentMethod names how the program can be removed without questions:
// msi, quiet (its own silent command), inno or nsis; "" when it cannot.
func silentMethod(e registry.Key, name string) string {
	switch {
	case regDword(e, "WindowsInstaller") == 1 && msiCodeRE.MatchString(name):
		return "msi"
	case regString(e, "QuietUninstallString") != "":
		return "quiet"
	}
	exe, _ := splitCommand(regString(e, "UninstallString"))
	if exe == "" {
		return ""
	}
	if _, _, err := e.GetStringValue("Inno Setup: App Path"); err == nil {
		return "inno"
	}
	if isNSIS(exe) {
		return "nsis"
	}
	return ""
}

// splitCommand splits a registered command line into the program and the
// rest; uninstall strings are often unquoted paths with spaces.
func splitCommand(cmd string) (exe, rest string) {
	cmd = strings.TrimSpace(cmd)
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.Index(cmd[1:], `"`); i >= 0 {
			return cmd[1 : i+1], strings.TrimSpace(cmd[i+2:])
		}
		return "", ""
	}
	if i := strings.Index(strings.ToLower(cmd), ".exe"); i >= 0 {
		return cmd[:i+4], strings.TrimSpace(cmd[i+4:])
	}
	return "", ""
}

// ownProduct: the agent under its names. Removed through the console it
// would end the control of the device in the middle of the task; the console
// has its own way to remove a device.
func ownProduct(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	return strings.HasPrefix(n, "rmmzit agent") || strings.HasPrefix(n, "controlzit agent")
}

// registeredUninstaller is the program a silent removal runs.
func registeredUninstaller(e registry.Key, method string) string {
	cmd := regString(e, "UninstallString")
	if method == "quiet" {
		cmd = regString(e, "QuietUninstallString")
	}
	exe, _ := splitCommand(cmd)
	return resolveExe(exe)
}

func resolveExe(exe string) string {
	if exe != "" && !filepath.IsAbs(exe) {
		if p, err := exec.LookPath(exe); err == nil {
			return p
		}
	}
	return exe
}

// uninstallerTrusted reports why others could have changed an uninstaller:
// the program itself or its folder.
func uninstallerTrusted(exe string) error {
	if !localFixed(exe) {
		return fmt.Errorf("%s is not on a drive of this computer", exe)
	}
	if sys := os.Getenv("SystemRoot"); sys != "" && strings.HasPrefix(strings.ToLower(filepath.Clean(exe)), strings.ToLower(filepath.Clean(sys))+`\`) && !strings.EqualFold(filepath.Base(exe), "msiexec.exe") {
		// cmd, PowerShell, rundll32 …: what they start is in the arguments.
		return fmt.Errorf("%s belongs to Windows and does what its arguments say", exe)
	}
	if err := pathTrusted(filepath.Dir(exe)); err != nil {
		return err
	}
	// Nobody else may exchange one of the folders above either.
	for d := filepath.Dir(filepath.Dir(exe)); len(d) > 3; d = filepath.Dir(d) {
		if err := pathTrustedFor(d, nil, exchangeRights); err != nil {
			return err
		}
	}
	return pathTrusted(exe)
}

// exchangeRights let someone put another folder in the place of one inside:
// delete child, delete, permissions, owner. Creating new ones, which users
// may in ProgramData, does not.
const exchangeRights = 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_ALL

// localFixed: a full path on a built-in drive (not a share or a removable
// or mapped drive).
func localFixed(path string) bool {
	if len(path) < 3 || path[1] != ':' || (path[2] != '\\' && path[2] != '/') {
		return false
	}
	root, err := windows.UTF16PtrFromString(path[:2] + `\`)
	return err == nil && windows.GetDriveType(root) == windows.DRIVE_FIXED
}

// isNSIS reports whether the uninstaller was made with NSIS (Nullsoft).
func isNSIS(exe string) bool {
	if !localFixed(exe) {
		return false
	}
	// Not through a link of a user: it could lead to a share or a pipe.
	f, err := openRead(filepath.Clean(exe))
	if err != nil {
		return false
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return false
	}
	b, _ := io.ReadAll(io.LimitReader(f, 4<<20))
	return bytes.Contains(b, []byte("Nullsoft"))
}

func uninstallProgram(ctx context.Context, key string, auto bool) (*proto.UninstallResult, error) {
	var view *arpView
	for _, v := range arpViews() {
		if strings.HasPrefix(key, v.id+":") {
			view = &v
			break
		}
	}
	if view == nil {
		return nil, errors.New("this user is not signed in anymore; refresh the list")
	}
	name := strings.TrimPrefix(key, view.id+":")
	path := view.path + `\` + name
	e, err := registry.OpenKey(view.root, path, registry.QUERY_VALUE|view.wow)
	if err != nil {
		return nil, errors.New("the program is not installed anymore; refresh the list")
	}
	// A per-user entry (HKU) is written by that user, and the agent runs as
	// SYSTEM: its command would run the user's program as SYSTEM, and a
	// product code in it may name a program of the whole computer.
	if view.root == registry.USERS {
		_ = e.Close()
		return nil, errors.New("this program is installed for one user only; remove it in that user's session or with a script run as the user")
	}
	res := &proto.UninstallResult{Name: regString(e, "DisplayName"), Method: silentMethod(e, name)}
	quiet, plain := regString(e, "QuietUninstallString"), regString(e, "UninstallString")
	_ = e.Close()
	if ownProduct(res.Name) {
		return nil, errors.New("this is the RMMZit agent itself; remove the device in the console, then uninstall the agent on the computer")
	}
	var exe, rest string
	switch res.Method {
	case "msi":
		exe, rest = filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe"), "/x "+name+" /qn /norestart"
	case "quiet":
		exe, rest = splitCommand(quiet)
	case "inno":
		exe, rest = splitCommand(plain)
		rest += " /VERYSILENT /SUPPRESSMSGBOXES /NORESTART"
	case "nsis":
		exe, rest = splitCommand(plain)
		rest += " /S"
	default:
		return nil, errors.New("this program has no silent uninstaller; remove it on the computer or with a script")
	}
	if exe == "" {
		return nil, errors.New("this program has no silent uninstaller; remove it on the computer or with a script")
	}
	exe = resolveExe(exe)
	if auto && res.Method != "msi" {
		if err := uninstallerTrusted(exe); err != nil {
			return nil, fmt.Errorf("not removed automatically, other users could have changed the uninstaller: %w", err)
		}
	}
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, exe) // #nosec G204 G702 -- the program's own registered uninstaller
	// The registered command line as it is (quoting rules of the uninstaller).
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW, CmdLine: syscall.EscapeArg(exe) + " " + strings.TrimSpace(rest)}
	killTree(cmd)
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case cctx.Err() != nil:
		return nil, errors.New("the uninstaller did not finish in 20 minutes")
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case err != nil:
		return nil, fmt.Errorf("cannot start the uninstaller: %v", err)
	}
	// NSIS and others hand over to a copy of themselves and return at once:
	// wait until the entry is gone.
	wait := time.Minute
	if res.Method == "nsis" || res.Method == "inno" {
		wait = 10 * time.Minute
	}
	// The console waits 27 minutes for the answer.
	deadline := time.Now().Add(wait)
	if limit := start.Add(25 * time.Minute); deadline.After(limit) {
		deadline = limit
	}
	for {
		k, err := registry.OpenKey(view.root, path, registry.QUERY_VALUE|view.wow)
		if err != nil {
			return res, nil
		}
		_ = k.Close()
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, errors.New("the uninstaller ended, but the program is still installed")
		}
		time.Sleep(2 * time.Second)
	}
}

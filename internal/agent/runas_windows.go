//go:build windows

package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Scripts as the signed-in user on Windows (decisions in runas.go).

// runScriptAsUser runs a's script (already validated) as the user signed
// in on this device. It never runs anything as SYSTEM: every failure is
// an error.
func runScriptAsUser(ctx context.Context, a proto.ScriptRun) (any, error) {
	if !isSystem() {
		return nil, errors.New("only the agent service (SYSTEM) can run scripts as the signed-in user")
	}
	if a.Shell != "powershell" && a.Shell != "cmd" {
		return nil, errors.New("scripts as the signed-in user use powershell or cmd")
	}
	list, err := signedInSessions()
	if err != nil {
		return nil, err
	}
	s, err := pickSession(list, a.User)
	if err != nil {
		return nil, err
	}
	tok, err := sessionUserToken(s)
	if err != nil {
		return nil, err
	}
	defer tok.Close()

	cctx, cancel := context.WithTimeout(ctx, time.Duration(a.Timeout)*time.Second)
	defer cancel()
	var argv []string
	var stdin []byte
	switch a.Shell {
	case "powershell":
		// The script goes in on stdin; nothing is written to disk.
		argv = []string{powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", userPowerShellCommand}
		stdin = []byte(a.Script)
	case "cmd":
		// cmd cannot run a batch from stdin (labels, goto, %0 …): a file
		// only SYSTEM and this user can read.
		usid, err := tokenSID(tok)
		if err != nil {
			return nil, err
		}
		path, cleanup, err := writeUserScript(filepath.Join(helperDir, "userscripts"), usid, cmdBody(a.Script))
		if err != nil {
			return nil, err
		}
		defer cleanup()
		argv = []string{filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", path}
	}
	res, err := runWithToken(cctx, tok, argv, stdin)
	if err != nil {
		return nil, fmt.Errorf("cannot run the script as %s: %w", s.Account(), err)
	}
	res.User = s.Account()
	return res, nil
}

// signedInSessions lists the sessions (not session 0) that have a user
// signed in, active or disconnected.
func signedInSessions() ([]userSession, error) {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &n); err != nil {
		return nil, fmt.Errorf("cannot list the sessions: %w", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info))) // #nosec G103 -- memory the API allocated
	all := unsafe.Slice(info, n)                               // #nosec G103 -- n entries from the API
	var out []userSession
	for _, x := range all {
		if x.SessionID == 0 || (x.State != windows.WTSActive && x.State != windows.WTSDisconnected) {
			continue
		}
		var tok windows.Token
		if windows.WTSQueryUserToken(x.SessionID, &tok) != nil {
			continue // nobody signed in there
		}
		dom, name, err := tokenAccount(tok)
		_ = tok.Close()
		if err != nil {
			continue
		}
		out = append(out, userSession{ID: x.SessionID, Domain: dom, Name: name, Active: x.State == windows.WTSActive})
	}
	return out, nil
}

// sessionUserToken is the primary token of the user of session s, checked:
// still that user, in that session, a limited token. The caller closes it.
func sessionUserToken(s userSession) (windows.Token, error) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(s.ID, &tok); err != nil {
		return 0, fmt.Errorf("cannot get the token of %s: %w", s.Account(), err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = tok.Close()
		}
	}()
	// The session may have changed hands since it was listed.
	dom, name, err := tokenAccount(tok)
	if err != nil {
		return 0, err
	}
	if !strings.EqualFold(dom, s.Domain) || !strings.EqualFold(name, s.Name) {
		return 0, errors.New("the signed-in user changed; the script did not run")
	}
	var sid, l uint32
	if err := windows.GetTokenInformation(tok, windows.TokenSessionId, (*byte)(unsafe.Pointer(&sid)), uint32(unsafe.Sizeof(sid)), &l); err != nil || sid != s.ID { // #nosec G103 -- Win32 out-parameter
		return 0, errors.New("the user's token belongs to another session; the script did not run")
	}
	f, err := readTokenFacts(tok)
	if err != nil {
		return 0, err
	}
	if err := checkUserToken(f); err != nil {
		return 0, err
	}
	ok = true
	return tok, nil
}

// tokenAccount is the domain and name of a token's user.
func tokenAccount(tok windows.Token) (string, string, error) {
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", "", err
	}
	name, dom, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return "", "", err
	}
	return dom, name, nil
}

// tokenSID is a copy of the SID of a token's user.
func tokenSID(tok windows.Token) (*windows.SID, error) {
	tu, err := tok.GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
}

// readTokenFacts reads what checkUserToken decides on.
func readTokenFacts(tok windows.Token) (tokenFacts, error) {
	var f tokenFacts
	tu, err := tok.GetTokenUser()
	if err != nil {
		return f, err
	}
	sid := tu.User.Sid
	f.Service = sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinLocalServiceSid) || sid.IsWellKnown(windows.WinNetworkServiceSid)
	var l uint32
	if err := windows.GetTokenInformation(tok, windows.TokenElevationType, (*byte)(unsafe.Pointer(&f.ElevationType)), uint32(unsafe.Sizeof(f.ElevationType)), &l); err != nil { // #nosec G103 -- Win32 out-parameter
		return f, fmt.Errorf("cannot read the token's elevation: %w", err)
	}
	f.Elevated = tok.IsElevated()
	const labelSize = 64
	buf := make([]byte, labelSize)
	if err := windows.GetTokenInformation(tok, windows.TokenIntegrityLevel, &buf[0], labelSize, &l); err != nil {
		return f, fmt.Errorf("cannot read the token's integrity level: %w", err)
	}
	label := (*windows.Tokenmandatorylabel)(unsafe.Pointer(&buf[0])) // #nosec G103 -- the API filled the structure
	if n := label.Label.Sid.SubAuthorityCount(); n > 0 {
		f.Integrity = label.Label.Sid.SubAuthority(uint32(n) - 1)
	} else {
		return f, errors.New("the token has no integrity level")
	}
	return f, nil
}

// userScriptMaxAge: leftovers of runs older than this are removed.
const userScriptMaxAge = 2 * time.Hour

// writeUserScript writes body to a new file for the user sid: base (a
// folder only the agent can change, made if missing) holds a new folder
// per run that only the agent and sid can open, with the file in it that
// sid may only read. Both are created with their permissions in one step,
// so there is no moment in which someone else could change or swap them.
// cleanup removes them.
func writeUserScript(base string, sid *windows.SID, body string) (string, func(), error) {
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", nil, err
	}
	me := self.User.Sid.String()
	if err := userScriptBase(base, me); err != nil {
		return "", nil, err
	}
	sweepUserScripts(base)
	var rb [16]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return "", nil, err
	}
	dir := filepath.Join(base, "run-"+hex.EncodeToString(rb[:]))
	// Read and list for the user (cmd looks the file up); nothing more.
	acl := "D:P(A;;FA;;;" + me + ")(A;;0x1200a9;;;" + sid.String() + ")"
	if err := createWithSDDL(dir, acl); err != nil {
		return "", nil, fmt.Errorf("cannot create the script folder: %w", err)
	}
	path := filepath.Join(dir, "run.cmd")
	cleanup := func() {
		_ = os.Remove(path) // #nosec G703 -- our own file in our own folder
		_ = os.Remove(dir)  // #nosec G703 -- our own folder
	}
	if err := writeNewFile(path, acl, body); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("cannot write the script file: %w", err)
	}
	return path, cleanup, nil
}

// userScriptBase makes sure base is a real folder that only the agent
// (me) and Administrators can change; an untrusted one is moved aside.
func userScriptBase(base, me string) error {
	for try := 0; try < 2; try++ {
		if _, err := os.Lstat(base); err == nil { // #nosec G703 -- the agent's own folder
			if pathTrusted(base) == nil {
				return nil
			}
			if err := moveAside(base); err != nil {
				return err
			}
		}
		err := createWithSDDL(base, "D:P(A;OICI;FA;;;"+me+")(A;OICI;FA;;;BA)")
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("cannot create %s: %w", base, err)
		}
	}
	return fmt.Errorf("%s cannot be made safe", base)
}

// sweepUserScripts removes run folders left by an agent that stopped
// during a run.
func sweepUserScripts(base string) {
	list, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range list {
		fi, err := e.Info()
		if err != nil || !strings.HasPrefix(e.Name(), "run-") || time.Since(fi.ModTime()) < userScriptMaxAge {
			continue
		}
		_ = os.RemoveAll(filepath.Join(base, e.Name())) // #nosec G703 -- our own folder, only the agent can create in it
	}
}

// createWithSDDL creates a folder with the given descriptor (fails if it
// exists).
func createWithSDDL(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa)) // #nosec G103 G115 -- Win32 structure size
	return windows.CreateDirectory(p, sa)
}

// writeNewFile creates path (never an existing file or link) with the
// given descriptor and writes body.
func writeNewFile(path, sddl, body string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa)) // #nosec G103 G115 -- Win32 structure size
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	_, werr := io.WriteString(f, body)
	if cerr := f.Close(); werr != nil || cerr != nil {
		return errors.Join(werr, cerr)
	}
	return nil
}

// lockedCap is a capWriter that a reading goroutine fills while the
// runner may look at it.
type lockedCap struct {
	mu sync.Mutex
	w  capWriter
}

func (l *lockedCap) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (l *lockedCap) result() ([]byte, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.w.buf.Bytes()...), l.w.truncated
}

// outputGrace is how long the output may still come after the script's
// process ended (programs it started may hold the output open).
const outputGrace = 10 * time.Second

// runWithToken starts argv as the token's user in that user's session,
// without a window, with the user's environment and profile folder, stdin
// fed from stdin, stdout and stderr captured (capped). The process and
// everything it starts run in a job: they are stopped when ctx ends and
// when the script is over. Only the two pipe ends are inherited.
func runWithToken(ctx context.Context, tok windows.Token, argv []string, stdin []byte) (proto.ScriptResult, error) {
	var res proto.ScriptResult
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, tok, false); err != nil {
		return res, fmt.Errorf("cannot make the user's environment: %w", err)
	}
	defer func() { _ = windows.DestroyEnvironmentBlock(env) }()
	dir, err := tok.GetUserProfileDirectory()
	if err != nil || dir == "" {
		dir = os.Getenv("SystemRoot")
	}

	inR, inW, err := os.Pipe()
	if err != nil {
		return res, err
	}
	defer inR.Close()
	defer inW.Close()
	outR, outW, err := os.Pipe()
	if err != nil {
		return res, err
	}
	defer outW.Close()
	child := []windows.Handle{windows.Handle(inR.Fd()), windows.Handle(outW.Fd())}
	for _, h := range child {
		if err := windows.SetHandleInformation(h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
			_ = outR.Close()
			return res, err
		}
	}
	attrs, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		_ = outR.Close()
		return res, err
	}
	defer attrs.Delete()
	if err := attrs.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&child[0]), uintptr(len(child))*unsafe.Sizeof(child[0])); err != nil { // #nosec G103 -- the API takes the list's address
		_ = outR.Close()
		return res, err
	}
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfoEx{ProcThreadAttributeList: attrs.List()}
	si.Cb = uint32(unsafe.Sizeof(si)) // #nosec G103 -- the size the API asks for
	si.Desktop = desk
	si.Flags = windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW
	si.ShowWindow = windows.SW_HIDE
	si.StdInput, si.StdOutput, si.StdErr = child[0], child[1], child[1]
	app, err := windows.UTF16PtrFromString(argv[0])
	if err != nil {
		_ = outR.Close()
		return res, err
	}
	cl, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(argv))
	if err != nil {
		_ = outR.Close()
		return res, err
	}
	dirp, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		_ = outR.Close()
		return res, err
	}
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_NO_WINDOW | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_SUSPENDED)
	if err := windows.CreateProcessAsUser(tok, app, cl, nil, nil, true, flags, env, dirp, &si.StartupInfo, &pi); err != nil {
		_ = outR.Close()
		return res, err
	}
	defer windows.CloseHandle(pi.Process)
	// The child has its ends now; ours go, so EOF comes when it is done.
	_ = inR.Close()
	_ = outW.Close()

	// Everything the script starts runs in the job and ends with it.
	job, err := killJob()
	if err == nil {
		err = windows.AssignProcessToJobObject(job, pi.Process)
	}
	if err != nil {
		_ = windows.TerminateProcess(pi.Process, 1)
		_ = windows.CloseHandle(pi.Thread)
		if job != 0 {
			_ = windows.CloseHandle(job)
		}
		_ = outR.Close()
		return res, fmt.Errorf("cannot put the script in a job: %w", err)
	}
	defer windows.CloseHandle(job) // stops whatever still runs
	if _, err := windows.ResumeThread(pi.Thread); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(pi.Thread)
		_ = outR.Close()
		return res, err
	}
	_ = windows.CloseHandle(pi.Thread)

	start := time.Now()
	go func() {
		if len(stdin) > 0 {
			_, _ = inW.Write(stdin)
		}
		_ = inW.Close()
	}()
	out := &lockedCap{w: capWriter{max: proto.MaxScriptOutput}}
	copied := make(chan struct{})
	go func() {
		_, _ = io.Copy(out, outR)
		_ = outR.Close()
		close(copied)
	}()
	exited := make(chan struct{})
	go func() {
		_, _ = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
		close(exited)
	}()
	select {
	case <-exited:
	case <-ctx.Done():
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.TerminateProcess(pi.Process, 1)
		<-exited
	}
	select {
	case <-copied:
	case <-time.After(outputGrace):
		// Programs the script started still hold the output: stop them.
		_ = windows.TerminateJobObject(job, 1)
		select {
		case <-copied:
		case <-time.After(5 * time.Second):
		}
	}
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil {
		return res, err
	}
	b, cut := out.result()
	res.Output, res.Truncated, res.Duration = decodeOutput(b), cut, time.Since(start).Round(time.Millisecond)
	res.ExitCode = int(int32(code)) // #nosec G115 -- exit codes are 32-bit
	if ctx.Err() == context.DeadlineExceeded {
		res.TimedOut, res.ExitCode = true, -1
	}
	return res, nil
}

// killJob is a job object that stops its processes when it is closed.
func killJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil { // #nosec G103 -- the API takes the struct's address
		_ = windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// userPowerShellCommand is the -Command of powershell.exe for a script as
// the user: it reads the script as UTF-8 from stdin (never from a file or
// the command line), runs it and writes every stream as UTF-8 text, like
// the SYSTEM runner does for its script file. A script that does not parse
// ends with exit code 1 and the parser's message.
const userPowerShellCommand = "$r = New-Object IO.StreamReader([Console]::OpenStandardInput(), (New-Object Text.UTF8Encoding $false)); $s = $r.ReadToEnd(); $r.Dispose(); " +
	"$w = New-Object IO.StreamWriter([Console]::OpenStandardOutput(), (New-Object Text.UTF8Encoding $false)); " +
	"try { $b = [ScriptBlock]::Create($s) } catch { $w.WriteLine(($_.Exception.InnerException, $_.Exception -ne $null)[0].Message); $w.Flush(); exit 1 }; " +
	"try { & $b *>&1 | Out-String -Stream -Width 250 | ForEach-Object { $w.WriteLine($_) } } finally { $w.Flush() }; exit $LASTEXITCODE"

// cmdBody is the batch file of a cmd script (for SYSTEM and for the user).
func cmdBody(script string) string {
	return "@echo off\r\nchcp 65001 >nul\r\n" + strings.ReplaceAll(script, "\n", "\r\n") + "\r\n"
}

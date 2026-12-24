//go:build windows

package rd

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/coder/websocket"
	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Pacing: at most this many frames per second, and at most maxInFlight
// tile batches the browser has not acknowledged yet (adapts to bandwidth).
const (
	frameInterval = 40 * time.Millisecond
	maxInFlight   = 2
)

// Serve streams the screen over ws and replays the input it receives,
// until the connection ends. Unless the console setting switched it off, it
// shows the notice while connected. later is set when the session began at the
// sign-in or lock screen and the user must be asked once their desktop is up.
func Serve(ctx context.Context, ws *websocket.Conn, technician string, notice, clipboard, viewOnly bool, later *Later, log *slog.Logger) error {
	setDPIAware()
	if viewOnly {
		clipboard = false // nothing goes to or from the remote clipboard
	}
	if notice {
		banner := ShowBanner(noticeText(technician, viewOnly))
		defer banner.Close()
		if banner.hwnd == 0 {
			log.Error("the on-screen notice could not be shown", "err", banner.Err)
		} else {
			log.Info("on-screen notice shown", "warnings", banner.Err)
		}
	} else {
		log.Info("on-screen notice switched off in the console settings")
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Clipboard: text copied on the remote computer goes to the browser;
	// the browser sets the remote clipboard before the technician pastes.
	// Copied files are offered to the browser for download, and files the
	// technician pastes are put on the clipboard as copied files.
	// open: nobody has to be asked any more. Until then the clipboard, which
	// belongs to the user behind the lock screen, stays closed too.
	var open atomic.Bool
	open.Store(later == nil)
	reply := func(r proto.RDReply) {
		b, _ := json.Marshal(r)
		wctx, wcancel := context.WithTimeout(ctx, 30*time.Second)
		defer wcancel()
		_ = ws.Write(wctx, websocket.MessageText, b)
	}
	var clip *Clipboard
	if clipboard {
		copied := func(paths []string) {
			if !open.Load() || InStage(paths) {
				return // the files the technician just pasted
			}
			reply(proto.RDReply{T: "copied", Items: FileItems(paths)})
		}
		// Copied files are only visible to the user's own processes.
		watching, err := startFileWatcher(ctx, copied)
		if err != nil {
			log.Warn("copied files cannot be watched", "err", err)
		}
		inProcess := copied
		if watching {
			inProcess = nil
		}
		clip, err = StartClipboard(ctx, func(text string) {
			if !open.Load() {
				return
			}
			wctx, wcancel := context.WithTimeout(ctx, 30*time.Second)
			defer wcancel()
			_ = ws.Write(wctx, websocket.MessageBinary, append([]byte{proto.RDClip}, text...))
		}, inProcess)
		if err != nil {
			log.Warn("clipboard not available", "err", err)
		}
	}
	inputs := make(chan proto.RDInput, 256)
	var credits atomic.Int32
	credits.Store(maxInFlight)
	var quality atomic.Int32
	quality.Store(65)
	readErr := make(chan error, 1)
	go func() {
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				readErr <- err
				return
			}
			if typ != websocket.MessageText {
				continue
			}
			var in proto.RDInput
			if json.Unmarshal(data, &in) != nil {
				continue
			}
			if viewOnly && !proto.ViewOnlyInput(in.T) {
				continue // view only: the server filters these too
			}
			if !open.Load() && (in.T == "clip" || in.T == "stage" || in.T == "files") {
				if in.T != "clip" {
					reply(proto.RDReply{T: "error", For: in.T, Text: "the user of this computer has not allowed the session yet"})
				}
				continue
			}
			switch in.T {
			case "ack":
				if credits.Add(1) > maxInFlight {
					credits.Store(maxInFlight)
				}
			case "q":
				if in.Quality >= 10 && in.Quality <= 95 {
					quality.Store(int32(in.Quality)) // #nosec G115 -- 10..95
				}
			case "clip":
				if clip != nil && len(in.Text) <= proto.MaxClipboard {
					if err := clip.Set(in.Text); err != nil {
						log.Warn("cannot set the remote clipboard", "err", err)
					}
				}
			case "stage":
				if clip == nil {
					reply(proto.RDReply{T: "error", For: "stage", Text: "the clipboard exchange is switched off in the settings"})
					break
				}
				dir, err := StageDir()
				if err != nil {
					reply(proto.RDReply{T: "error", For: "stage", Text: err.Error()})
					break
				}
				reply(proto.RDReply{T: "stage", Path: dir})
			case "files":
				if clip == nil || !InStage(in.Paths) {
					reply(proto.RDReply{T: "error", For: "files", Text: "these files cannot be put on the clipboard"})
					break
				}
				if err := clip.SetFiles(in.Paths); err != nil {
					reply(proto.RDReply{T: "error", For: "files", Text: err.Error()})
					break
				}
				log.Info("files put on the remote clipboard", "count", len(in.Paths))
				reply(proto.RDReply{T: "files"})
			case "full":
				select {
				case inputs <- in:
				default:
				}
			default:
				select {
				case inputs <- in:
				default: // drop input when the desktop thread is busy
				}
			}
		}
	}()

	done := make(chan error, 1)
	go func() { done <- desktopLoop(ctx, ws, inputs, &credits, &quality, later, &open, log) }()
	select {
	case err := <-readErr:
		cancel()
		<-done
		if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
			return nil
		}
		return err
	case err := <-done:
		return err
	}
}

var errNotAllowed = errors.New("the user did not allow the session")

// sessionUser reports whether someone is signed in to the session of this
// helper, and whether their screen is locked. When it cannot tell, it says
// signed in and not locked: then the user is asked.
func sessionUser() (signedIn, locked bool) {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil {
		return true, false
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sid, &tok); err == nil {
		_ = tok.Close()
	} else if errors.Is(err, windows.ERROR_NO_TOKEN) {
		return false, false
	}
	const infoEx = 25 // WTSSessionInfoEx
	var buf *byte
	var n uint32
	r, _, _ := pWTSQuerySession.Call(0, uintptr(sid), infoEx, uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n))) // #nosec G103 -- Win32 out-parameters
	if r == 0 || buf == nil {
		return true, false
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf))) // #nosec G103 -- memory returned by the call
	if n < 20 {
		return true, false
	}
	// WTSINFOEXW: Level, then (8-byte aligned) SessionId, SessionState,
	// SessionFlags: 0 locked, 1 not locked, -1 unknown.
	b := unsafe.Slice(buf, 20) // #nosec G103 -- n bytes returned
	return true, binary.LittleEndian.Uint32(b) == 1 && binary.LittleEndian.Uint32(b[16:]) == 0
}

var pWTSQuerySession = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSQuerySessionInformationW")

// userAway: nobody is signed in, or the screen is locked.
func userAway() bool {
	in, locked := sessionUser()
	return !in || locked
}

// desktopLoop runs on one locked thread: capture and input injection must
// happen on the thread attached to the input desktop.
func desktopLoop(ctx context.Context, ws *websocket.Conn, inputs <-chan proto.RDInput, credits, quality *atomic.Int32, later *Later, open *atomic.Bool, log *slog.Logger) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer keepAwake()() // on this locked thread, for the whole session
	woken := false
	var c Capturer
	defer c.Close()
	c.Monitor = 0 // the primary display; the browser can choose another or all
	sendInfo := false
	var inj Injector
	defer inj.ReleaseAll()
	enc := &Encoder{}
	tick := time.NewTicker(frameInterval)
	defer tick.Stop()
	w, h := 0, 0
	write := func(b []byte, binary bool) error {
		wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		t := websocket.MessageText
		if binary {
			t = websocket.MessageBinary
		}
		return ws.Write(wctx, t, b)
	}
	failures := 0
	method := ""
	var lastDXErr error
	var watch signInWatch
	var polled time.Time
	locked, lost := false, 0
	moved := time.Now()     // when the input desktop changed last
	var answer chan Consent // the user is being asked
	withdraw := func() {}
	defer func() { withdraw() }()
	if later != nil {
		watch.had, locked = sessionUser()
	}
	// closed reports whether the desktop on the screen is one whose user has
	// not allowed the session: nothing is shown and no input goes there.
	closed := func() (bool, error) {
		if open.Load() {
			return false, nil
		}
		if time.Since(polled) > 300*time.Millisecond {
			polled = time.Now()
			var in bool
			in, locked = sessionUser()
			watch.see(in, polled)
		}
		if answer != nil && (locked || !watch.had) {
			withdraw() // nobody can answer now; asked again when they are back
			answer = nil
		}
		if answer != nil {
			select {
			case a := <-answer:
				withdraw()
				answer = nil
				switch a {
				case ConsentYes:
					open.Store(true)
					sendInfo = true
					return false, nil
				case ConsentNobody: // locked again before they answered
				default:
					later.Refused(a)
					return true, errNotAllowed
				}
			default:
				return true, nil
			}
		}
		if changed, err := c.follow(); err != nil { // the desktop is changing
			if lost++; lost > 4500 { // 3 minutes
				return true, errors.New("the screen of this computer cannot be read: " + err.Error())
			}
			return true, nil
		} else if changed {
			sendInfo = true
			moved = time.Now()
		}
		lost = 0
		if c.Desktop() != "Default" {
			// The sign-in or lock screen is free to see. A prompt (UAC) or the
			// Ctrl+Alt+Del screen of a user who is there is not.
			return watch.had && !locked, nil
		}
		// The newest state counts here, not the one of the last poll.
		var in bool
		in, locked = sessionUser()
		watch.see(in, time.Now())
		if locked {
			// Windows shows the picture and the clock of the lock screen on this
			// desktop too. Right after a change it may be the user's own already,
			// with the lock not taken back yet.
			return time.Since(moved) < time.Second, nil
		}
		if watch.own {
			log.Info("the technician signed in; nobody is asked")
			open.Store(true)
			sendInfo = true
			return false, nil
		}
		inj.ReleaseAll()
		later.Wait()
		ch := make(chan Consent, 1)
		answer = ch
		actx, cancel := context.WithCancel(ctx)
		withdraw = cancel
		go func() { ch <- later.Ask(actx) }()
		return true, nil
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case in := <-inputs:
			if stop, err := closed(); err != nil {
				return err
			} else if stop {
				continue
			}
			if !open.Load() {
				switch {
				case in.T == "k" && in.Down:
					watch.key(in.Code, time.Now())
				case in.T == "text":
					watch.key("", time.Now())
				case in.T == "m" && in.Buttons&1 != 0:
					watch.click(time.Now())
				}
			}
			switch in.T {
			case "m":
				vx, vy, vw, vh := c.ToVirtual(in.X, in.Y)
				_ = inj.Mouse(vx, vy, in.Buttons, in.Wheel, vw, vh)
			case "k":
				_ = inj.Key(in.Code, in.Down)
			case "text":
				if len(in.Text) <= 4096 {
					_ = inj.Type(in.Text)
				}
			case "cad":
				if err := CtrlAltDel(); err != nil {
					log.Warn("Ctrl+Alt+Del failed", "err", err)
				}
			case "mon":
				c.Monitor = in.Monitor
				enc.Reset()
				sendInfo = true
			case "full":
				enc.Reset()
			}
		case <-tick.C:
			if stop, err := closed(); err != nil {
				return err
			} else if stop || credits.Load() <= 0 {
				continue
			}
			f, changed, err := c.Capture()
			if err == nil && !open.Load() {
				// The user's desktop may have come up during the capture.
				ch, ferr := c.follow()
				if ch {
					moved = time.Now()
				}
				if ferr != nil || ch || (c.Desktop() == "Default" && !userAway()) {
					sendInfo = true
					continue
				}
			}
			if err != nil {
				failures++
				if failures == 1 || failures%100 == 0 {
					log.Warn("screen capture failed", "err", err)
				}
				if failures%100 == 0 {
					// Start the capture again (a desktop or display change it
					// did not get over by itself), keeping the chosen monitor.
					c.Close()
				}
				if failures > 4500 { // 3 minutes
					return errors.New("screen capture keeps failing: " + err.Error())
				}
				continue
			}
			failures = 0
			if !woken {
				woken = true
				wakeDisplay() // now on the input desktop; the next frames show it awake
			}
			if m := map[bool]string{true: "desktop duplication", false: "GDI"}[c.UsingDXGI()]; m != method {
				method = m
				log.Info("screen capture", "method", m, "desktop", c.Desktop())
			}
			if e := c.DXError(); e != nil && e != lastDXErr {
				lastDXErr = e
				log.Info("desktop duplication not used", "reason", e.Error())
			}
			if changed || sendInfo || f.W != w || f.H != h {
				sendInfo = false
				w, h = f.W, f.H
				enc.Reset()
				info, _ := json.Marshal(proto.RDScreenInfo{Width: f.W, Height: f.H, Desktop: c.Desktop(), Monitors: c.Monitors(), Monitor: c.Shown()})
				if err := write(append([]byte{proto.RDScreen}, info...), true); err != nil {
					return err
				}
			}
			enc.Quality = int(quality.Load())
			tiles, err := enc.Encode(f)
			if err != nil {
				return err
			}
			if len(tiles) == 0 {
				continue
			}
			credits.Add(-1)
			if err := write(proto.EncodeTiles(tiles), true); err != nil {
				return err
			}
		}
	}
}

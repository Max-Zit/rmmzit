// rmmzit-agent is the RMMZit agent: it runs as a service on a
// managed machine and connects outbound to the RMMZit server.
//
//	rmmzit-agent enroll --server https://rmm.example.com:8444 --fingerprint SHA256 --token czet_…
//	rmmzit-agent run          # in the foreground (the service runs this)
//	rmmzit-agent install      # register and start the Windows service (MSI does this itself)
//	rmmzit-agent uninstall
//	rmmzit-agent status | inventory | version
//	rmmzit-agent isolation status | release   # local recovery (administrator/root)
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	rmmzit "github.com/max-zit/rmmzit"
	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/legacy"
	"github.com/max-zit/rmmzit/internal/rd"
)

var version = "dev"

func main() {
	agent.Version = version
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() error {
	fmt.Fprintln(os.Stderr, `usage: rmmzit-agent <command> [options]

commands:
  enroll     join this machine to an RMMZit server
             --code RZ1-… (or --server URL --fingerprint SHA256 --token TOKEN)
             [--name NAME] [--force] [--if-not-enrolled] [--pending-ok] [--dir DIR]
  forget     remove the enrollment (configuration and key)
  run        run the agent in the foreground
  install    install and start the service (Linux: --code RZ1-… [--name NAME] enrolls too)
  uninstall  stop and remove the service
  status     show the enrollment
  inventory  print the inventory of this machine as JSON
  isolation  status | release: show or remove the network isolation of this
             computer (administrator or root; for recovery without the console)
  licenses   print the license and the licenses of the built-in libraries
  version    print the version`)
	return errors.New("no command")
}

func run(args []string) error {
	if isService() {
		return runService()
	}
	if len(args) == 0 {
		return usage()
	}
	cmd, args := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	dir := fs.String("dir", agent.DefaultDir(), "data directory")
	server := fs.String("server", "", "agent endpoint of the server, e.g. https://rmm.example.com:8444")
	fp := fs.String("fingerprint", "", "SHA-256 fingerprint of the server's agent certificate")
	token := fs.String("token", "", "enrollment token of the site")
	force := fs.Bool("force", false, "enroll again even if already enrolled")
	code := fs.String("code", "", "enrollment code from the console (RZ1-…), instead of --server, --fingerprint and --token")
	name := fs.String("name", "", "display name of this device in the console (only when it enrolls; empty = the hostname)")
	ifNot := fs.Bool("if-not-enrolled", false, "do nothing when already enrolled (installer upgrades)")
	pendingOK := fs.Bool("pending-ok", false, "if the server cannot be reached, let the service finish the enrollment later")
	session := fs.String("session", "", "remote desktop session (rdhelper, started by the service)")
	technician := fs.String("technician", "", "name shown in the notice (rdhelper)")
	noNotice := fs.Bool("no-notice", false, "do not show the notice on the screen (rdhelper; console setting)")
	noClipboard := fs.Bool("no-clipboard", false, "no clipboard exchange (rdhelper; console setting)")
	viewOnly := fs.Bool("view-only", false, "the technician only watches the screen (rdhelper)")
	consent := fs.Bool("consent", false, "ask the signed-in user to allow the session first (rdhelper; policy)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	switch cmd {
	case "version":
		fmt.Println(legacy.ProgramName("rmmzit-agent", "controlzit-agent"), version)
		return nil
	case "licenses":
		fmt.Print(rmmzit.Notices())
		return nil
	case "enroll":
		var d agent.EnrollData
		var err error
		if *code != "" {
			d, err = agent.ParseEnrollCode(*code)
		} else {
			d, err = agent.EnrollData{Server: *server, Fingerprint: *fp, Token: *token}, nil
		}
		if err != nil {
			return err
		}
		d.Name = *name
		// A data folder another user created beforehand is moved aside here,
		// so a planted agent.json cannot make the installer skip enrollment.
		if err := agent.EnsureDir(*dir); err != nil {
			return err
		}
		for _, n := range agent.DirNotes() {
			logLine(*dir, "data folder: "+n)
		}
		if c, err := agent.LoadConfig(*dir); err == nil && !*force {
			if *ifNot {
				fmt.Printf("Already enrolled with %s (customer %q, site %q); nothing to do.\n", c.ServerURL, c.Customer, c.Site)
				return nil
			}
			return fmt.Errorf("already enrolled with %s (customer %q, site %q); use --force to enroll again", c.ServerURL, c.Customer, c.Site)
		}
		var restore func()
		if *force {
			// A new enrollment gets a new key; the old one is kept until the
			// new enrollment succeeds, so a wrong code does not break the agent
			// (also when the service finishes it later, see runAgent).
			restore, err = agent.SetAside(*dir)
			if err != nil {
				return err
			}
		}
		c, err := agent.EnrollWith(ctx, *dir, d)
		if restore != nil {
			switch {
			case err == nil:
				agent.DropSetAside(*dir)
			case !*pendingOK || errors.As(err, new(*agent.RefusedError)):
				restore()
			}
		}
		var refused *agent.RefusedError
		if err != nil && *pendingOK && !errors.As(err, &refused) {
			// No network yet (installed at boot, server down): the service finishes it.
			if perr := agent.SavePending(*dir, d); perr != nil {
				if restore != nil {
					restore() // nothing will finish the new enrollment
				}
				return perr
			}
			fmt.Println("The server cannot be reached now; the agent service will finish the enrollment:", err)
			return nil
		}
		if err != nil {
			return err
		}
		fmt.Printf("Enrolled: customer %q, site %q, device #%d.\n", c.Customer, c.Site, c.DeviceID)
		if *force {
			fmt.Println("Restart the agent service if it is running; until then it stays with the old enrollment.")
		}
		return nil
	case "forget":
		rd.SweepStage(0)
		removeStartTask()
		if err := agent.Forget(*dir); err != nil {
			// The uninstaller goes on (it ignores this step's result); the
			// agent's log keeps what was left behind.
			logLine(*dir, "forget: "+err.Error())
			return err
		}
		fmt.Println("Enrollment removed.")
		return nil
	case "status":
		c, err := agent.LoadConfig(*dir)
		if err != nil {
			return err
		}
		fmt.Printf("server:      %s\nfingerprint: %s\ncustomer:    %s\nsite:        %s\ndevice:      #%d\nagent id:    %s\nenrolled:    %s\n",
			c.ServerURL, c.Fingerprint, c.Customer, c.Site, c.DeviceID, c.AgentID, c.EnrolledAt.Local().Format(time.DateTime))
		return nil
	case "isolation":
		return isolationCmd(*dir, fs.Args())
	case "inventory":
		inv := agent.CollectInventory(ctx)
		e := json.NewEncoder(os.Stdout)
		e.SetIndent("", "  ")
		return e.Encode(inv)
	case "run":
		if *dir == agent.DefaultDir() {
			*dir = agent.AdoptLegacyDir() // the service (Linux): move the data of the old name
		}
		if err := agent.EnsureDir(*dir); err != nil && runtime.GOOS == "windows" {
			return err // somebody else's files may be in it
		}
		log := slog.New(slog.NewTextHandler(io.MultiWriter(os.Stderr, agent.OpenLog(*dir)), nil))
		return runAgent(ctx, *dir, log)
	case "rdhelper":
		// Started by the service in the console session; the token comes on stdin.
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		log := slog.New(slog.NewTextHandler(agent.OpenLog(*dir), nil)).With("helper", *session)
		return agent.RunHelper(ctx, *dir, *session, *technician, line, agent.HelperOptions{Notice: !*noNotice, Clipboard: !*noClipboard, ViewOnly: *viewOnly, Consent: *consent}, log)
	case "clipwatch":
		// Started by a remote desktop helper as the signed-in user.
		return rd.WatchFiles(ctx, os.Stdout)
	case "install":
		return installService(*code, *name)
	case "uninstall":
		return uninstallService()
	case startCommand: // the scheduled task (Windows)
		return startServiceCmd(*dir)
	}
	return usage()
}

// isolationCmd is the local recovery of a network isolation: "status"
// shows it, "release" removes exactly the agent's rules and its state file
// (a running service notices it at its next check).
func isolationCmd(dir string, args []string) error {
	if len(args) != 1 || (args[0] != "status" && args[0] != "release" && args[0] != "restore") {
		return errors.New("usage: rmmzit-agent isolation status|release")
	}
	if !agent.IsAdmin() {
		return errors.New("run it as administrator (Windows) or root (Linux)")
	}
	if args[0] == "restore" { // the start of an isolated Linux computer
		if err := agent.RestoreIsolation(dir); err != nil {
			logLine(dir, "isolation at the start of the computer: "+err.Error())
			return err
		}
		return nil
	}
	if args[0] == "status" {
		fmt.Print(agent.IsolationStatus(dir))
		return nil
	}
	msg, err := agent.ReleaseIsolation(dir)
	if err != nil {
		logLine(dir, "isolation release (local command) failed: "+err.Error())
		return err
	}
	logLine(dir, "isolation release (local command): "+msg)
	fmt.Println(msg)
	return nil
}

// logLine adds a line to the agent's log.
func logLine(dir, msg string) {
	slog.New(slog.NewTextHandler(agent.OpenLog(dir), nil)).Warn(msg) // #nosec G706 -- our own messages; the text handler quotes them
}

// pendingLife is how long a new enrollment waits for its server while the
// old one is kept.
const pendingLife = 24 * time.Hour

func runAgent(ctx context.Context, dir string, log *slog.Logger) error {
	for _, n := range agent.DirNotes() {
		log.Warn("data folder: " + n)
	}
	migrateLegacyService(log)
	// Wait for the enrollment: the MSI enrolls before it starts the service,
	// or leaves a pending enrollment when the server could not be reached.
	var cfg *agent.Config
	wait, tries := 15*time.Second, 0
	for {
		c, err := agent.LoadConfig(dir)
		if err == nil {
			cfg = c
			break
		}
		if !errors.Is(err, agent.ErrNotEnrolled) {
			// Perhaps only for now (a security program holds the file open).
			log.Error("cannot read the configuration; trying again", "err", err)
		} else if d, ok := agent.LoadPending(dir); ok {
			c, err := agent.EnrollWith(ctx, dir, d)
			if err == nil {
				log.Info("pending enrollment finished", "customer", c.Customer, "site", c.Site)
				agent.DropSetAside(dir)
				cfg = c
				break
			}
			if errors.As(err, new(*agent.RefusedError)) && agent.RestoreSetAside(dir) {
				log.Warn("the new enrollment was refused; the old one is used again", "server", d.Server, "err", err)
				continue
			}
			// A wrong address, a closed port: the computer must not stay away
			// from both servers.
			if tries++; tries >= 5 && agent.PendingAge(dir) > pendingLife && agent.RestoreSetAside(dir) {
				log.Warn("the new server could not be reached for a day; the old enrollment is used again", "server", d.Server, "err", err)
				continue
			}
			log.Warn("pending enrollment failed; trying again later", "server", d.Server, "err", err)
		} else if wait > 15*time.Second && agent.RestoreSetAside(dir) { // not at once: an "enroll --force" may be running
			log.Warn("a new enrollment was not finished; the old one is used again")
			continue
		} else {
			log.Warn("not enrolled yet; waiting", "dir", dir)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		wait = min(2*wait, 15*time.Minute)
	}
	log.Info("RMMZit agent starting", "version", version, "server", cfg.ServerURL, "customer", cfg.Customer, "site", cfg.Site)
	rd.SweepStage(24 * time.Hour)
	a := &agent.Agent{Dir: dir, Cfg: cfg, Log: log}
	return a.Run(ctx)
}

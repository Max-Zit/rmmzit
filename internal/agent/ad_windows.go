//go:build windows

package agent

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

//go:embed ad.ps1
var adScript string

// adCommand is the script as it goes into the command line: Windows takes at
// most 32767 characters there, so comments and indentation stay behind.
var adCommand = encodeCommand(compactScript(adScript))

// compactScript leaves out comment lines, empty lines and indentation (the
// script has no texts over several lines).
func compactScript(s string) string {
	var b strings.Builder
	for l := range strings.Lines(s) {
		if l = strings.TrimSpace(l); l != "" && l[0] != '#' {
			b.WriteString(l)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// domainController reports whether this computer is a domain controller
// (nil: Windows did not say).
func domainController() *bool {
	v := windows.RtlGetVersion()
	if v == nil {
		return nil
	}
	dc := v.ProductType == 2 // VER_NT_DOMAIN_CONTROLLER
	return &dc
}

// adRun runs the embedded script. What it works on goes through the
// environment as JSON, never into the script text; the password is not in
// the command line, the output or an error.
func adRun(ctx context.Context, q proto.ADRequest) (*proto.ADResult, error) {
	in := struct {
		proto.ADRequest
		Filter   string `json:"filter"`
		MaxUsers int    `json:"max_users"`
		MaxOUs   int    `json:"max_ous"`
	}{q, "", proto.MaxADUsers, proto.MaxADOUs}
	if q.Action == proto.ADFind {
		in.Filter = adFilter(q)
	}
	args, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	env := append(os.Environ(), "RMMZIT_AD="+string(args))
	password := ""
	if q.Action == proto.ADCreate || q.Action == proto.ADReset {
		if password, err = adPassword(); err != nil {
			return nil, err
		}
		env = append(env, "RMMZIT_AD_PW="+password)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", adCommand) // #nosec G204 -- fixed system binary and embedded script
	cmd.SysProcAttr = hiddenProc
	cmd.Env = env
	killTree(cmd)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the directory did not answer within %d minutes", 2)
		}
		return nil, fmt.Errorf("the directory answered: %s", trim(psError(errb.String(), err), 300))
	}
	var res struct {
		proto.ADResult
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(bytes.TrimPrefix(out.Bytes(), []byte("\xef\xbb\xbf"))), &res); err != nil {
		return nil, fmt.Errorf("unexpected answer of the directory: %v: %s", err, trim(out.String(), 400))
	}
	if res.Error != "" {
		msg := adErrors[res.Error]
		if msg == "" {
			msg = "the directory answered: " + trim(res.Error, 300)
		}
		if res.Detail != "" {
			msg += " (" + trim(res.Detail, 200) + ")"
		}
		return nil, errors.New(msg)
	}
	res.Password = password
	return &res.ADResult, nil
}

// adErrors turns the codes of the script into texts.
var adErrors = map[string]string{
	"notfound":   "the account was not found",
	"privileged": "this is an administrative, built-in or service account; RMMZit changes nothing on it",
	"exists":     "an account with this user name or user principal name exists already",
	"samename":   "the organizational unit has an account with this name already",
	"nogroup":    "a group was not found",
	"admingroup": "an administrative group cannot be given to a new user",
	"copyadmin":  "the groups of an administrative, built-in or service account are not given to a new user",
	"ou":         "the organizational unit was not found or cannot be used",
}

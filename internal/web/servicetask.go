package web

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Services as a task (API, kind "service"): list, start, stop or restart a
// service over svc.list and svc.control. Stopping and restarting the
// agent's own services and the protected ones (firewall, event log,
// Defender, audit and journal…) is refused, and while the device is
// isolated only starting and listing are; the server refuses before it
// sends anything, and agents 0.26+ refuse the same on their own. The
// console's Services page uses the same refusals.

func init() {
	taskKinds["service"] = taskService
}

// serviceTask is the argument of a service task.
type serviceTask struct {
	Action string `json:"action"` // list, start, stop, restart
	Name   string `json:"name,omitempty"`
}

// Limits of the service list a task keeps.
const (
	maxTaskServices = 2000
	maxServiceText  = 256
)

// serviceListResult marks the result of a list task: its one argument is
// the list as JSON.
const serviceListResult = "%s"

var (
	errSvcAgent     = uiErr("the RMMZit agent cannot stop itself from the console")
	errSvcProtected = uiErr("this service protects the computer or RMMZit and cannot be stopped from the console")
	errSvcIsolated  = uiErr("while the computer is isolated, services can only be started")
	errSvcIsoFW     = uiErr("while the computer is isolated, firewall services cannot be started: they could remove the isolation")
	errSvcName      = uiErr("A service name has 1–256 ASCII characters: letters, digits, spaces and _ - . @ $ + : # ~ ( ) { }, and a backslash only as a systemd escape such as \\x2d.")
	errSvcAction    = uiErr("service needs action list, start, stop or restart")
)

// serviceRefusal is why the action on the named service of device d is
// refused, or nil.
func serviceRefusal(d *store.Device, name, action string) error {
	switch proto.ServiceRefusal(name, action, d.Isolated) {
	case proto.SvcRefusedAgent:
		return errSvcAgent
	case proto.SvcRefusedProtected:
		return errSvcProtected
	case proto.SvcRefusedIsolated:
		return errSvcIsolated
	case proto.SvcRefusedIsolatedFW:
		return errSvcIsoFW
	}
	return nil
}

// serviceTaskFor checks a service request and returns the task's title,
// its arguments and the task's arguments.
func serviceTaskFor(d *store.Device, action, name string) (string, []string, serviceTask, error) {
	if action == "list" {
		return "List the services", nil, serviceTask{Action: "list"}, nil
	}
	title := map[string]string{"start": "Start service %s", "stop": "Stop service %s", "restart": "Restart service %s"}[action]
	if title == "" {
		return "", nil, serviceTask{}, errSvcAction
	}
	if !proto.ValidServiceName(name) {
		return "", nil, serviceTask{}, errSvcName
	}
	if err := serviceRefusal(d, name, action); err != nil {
		return "", nil, serviceTask{}, err
	}
	return title, []string{name}, serviceTask{Action: action, Name: name}, nil
}

func taskService(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a serviceTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	link := s.deviceURL(d, "/services")
	if a.Action == "list" {
		var list []proto.Service
		if err := s.call(ctx, d.ID, t.CreatedBy, proto.KindSvcList, nil, &list, actionTimeout); err != nil {
			return taskOutcome{}, err
		}
		return outcome(true, link, serviceListResult, serviceListJSON(list)), nil
	}
	// The device may have been isolated since the task was queued.
	if _, _, _, err := serviceTaskFor(d, a.Action, a.Name); err != nil {
		s.taskAudit(ctx, t, d, "service."+a.Action, "%s of service %s on %q refused: %v", a.Action, a.Name, d.Hostname, err)
		return taskOutcome{}, err
	}
	err := s.call(ctx, d.ID, t.CreatedBy, proto.KindSvcCtl, proto.SvcControl{Name: a.Name, Action: a.Action}, nil, actionTimeout+60*time.Second)
	if err != nil {
		s.taskAudit(ctx, t, d, "service."+a.Action, "%s of service %s on %q failed (task #%d): %v", a.Action, a.Name, d.Hostname, t.ID, err)
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "service."+a.Action, "%s of service %s on %q (task #%d)", a.Action, a.Name, d.Hostname, t.ID)
	msg := map[string]string{"start": "Service %s started.", "stop": "Service %s stopped.", "restart": "Service %s restarted."}[a.Action]
	return outcome(true, link, msg, a.Name), nil
}

// serviceListJSON is the list a task keeps: at most maxTaskServices, texts
// clipped.
func serviceListJSON(list []proto.Service) string {
	if len(list) > maxTaskServices {
		list = list[:maxTaskServices]
	}
	out := make([]proto.Service, 0, len(list))
	for _, v := range list {
		v.Name, v.Display, v.State, v.StartType = svcText(v.Name), svcText(v.Display), svcText(v.State), svcText(v.StartType)
		out = append(out, v)
	}
	b, _ := json.Marshal(out)
	return string(b)
}

// svcText is a text of the list, valid UTF-8 and at most maxServiceText bytes.
func svcText(s string) string {
	s, _ = capOutput(strings.ToValidUTF8(s, "?"), maxServiceText)
	return s
}

// taskServices reads the list a service list task keeps (nil for other
// tasks).
func taskServices(t *store.DeviceTask) []proto.Service {
	if t.Kind != "service" || t.Status != "done" || t.Result != serviceListResult || len(t.ResultArgs) != 1 {
		return nil
	}
	list := []proto.Service{}
	if json.Unmarshal([]byte(t.ResultArgs[0]), &list) != nil {
		return nil
	}
	return list
}

// TaskResult is the result of a task as the activity page shows it: a
// service list as its length.
func (p *Page) TaskResult(t store.DeviceTask) string {
	if list := taskServices(&t); list != nil {
		return translate(p.Lang, "%d services listed", len(list))
	}
	return p.TaskText(t.Result, t.ResultArgs)
}

// isServiceList reports a service task with action list.
func isServiceList(t *store.DeviceTask) bool {
	var a serviceTask
	return t.Kind == "service" && json.Unmarshal(t.Args, &a) == nil && a.Action == "list"
}

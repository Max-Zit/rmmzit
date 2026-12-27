package web

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/store"
)

// Chat and webhook channels: alerts also go to Slack, Microsoft Teams or
// any HTTP endpoint (JSON, optionally signed with HMAC-SHA256). The URLs
// and secrets are stored encrypted.

const settingChannels = "channels"

// Channel kinds.
const (
	ChannelSlack   = "slack"
	ChannelTeams   = "teams"
	ChannelWebhook = "webhook"
)

// Channel is one destination of alert notifications.
type Channel struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	URL       string `json:"url"`              // sealed
	Secret    string `json:"secret,omitempty"` // sealed, webhook only
	Critical  bool   `json:"critical"`         // only critical alerts
	OnResolve bool   `json:"on_resolve"`
}

func (s *Server) channels(ctx context.Context) []Channel {
	list, err := s.loadChannels(ctx)
	if err != nil {
		s.log.Error("cannot read the alert channels", "err", err)
	}
	return list
}

// loadChannels is channels for those who store the list again: after an
// error an empty one must not replace what is set up.
func (s *Server) loadChannels(ctx context.Context) ([]Channel, error) {
	var list []Channel
	if err := s.store.GetSetting(ctx, settingChannels, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Server) saveChannels(ctx context.Context, list []Channel) error {
	return s.store.SetSetting(ctx, settingChannels, list)
}

func (s *Server) channelURL(c Channel) (string, error) {
	return s.store.OpenSecret("settings.channel.url."+c.ID, c.URL)
}

// alertEvent is the JSON of a webhook notification.
type alertEvent struct {
	Event    string    `json:"event"` // alert.opened, alert.resolved, test
	Severity string    `json:"severity"`
	Kind     string    `json:"kind"`
	Title    string    `json:"title"`
	Key      string    `json:"key,omitempty"`
	Message  string    `json:"message"`
	Device   string    `json:"device"`
	DeviceID int64     `json:"device_id"`
	Customer string    `json:"customer"`
	Site     string    `json:"site"`
	Opened   time.Time `json:"opened_at"`
	Resolved time.Time `json:"resolved_at,omitzero"`
}

func (e alertEvent) line() string {
	icon := map[string]string{"critical": "🔴", "warning": "🟠"}[e.Severity]
	if e.Event == "alert.resolved" {
		icon = "✅"
	}
	title := e.Title
	if e.Key != "" {
		title += " (" + e.Key + ")"
	}
	state := strings.ToUpper(e.Severity)
	if e.Event == "alert.resolved" {
		state = "RESOLVED"
	}
	return fmt.Sprintf("%s %s: %s on %s (%s / %s): %s", icon, state, title, e.Device, e.Customer, e.Site, e.Message)
}

// payload builds the request body for a channel.
func payload(kind string, events []alertEvent) ([]byte, error) {
	switch kind {
	case ChannelSlack:
		var b strings.Builder
		for _, e := range events {
			b.WriteString(slackText(e.line()) + "\n")
		}
		return json.Marshal(map[string]string{"text": strings.TrimSpace(b.String())})
	case ChannelTeams:
		// A Teams workflow "when a webhook request is received" posts this card.
		var body []map[string]any
		for _, e := range events {
			body = append(body, map[string]any{"type": "TextBlock", "text": teamsText(e.line()), "wrap": true})
		}
		return json.Marshal(map[string]any{"type": "message", "attachments": []map[string]any{{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"content":     map[string]any{"type": "AdaptiveCard", "version": "1.4", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "body": body},
		}}})
	default:
		return json.Marshal(map[string]any{"source": "RMMZit", "events": events})
	}
}

var channelClient = &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// postChannel sends events to one channel.
func (s *Server) postChannel(ctx context.Context, c Channel, events []alertEvent) error {
	u, err := s.channelURL(c)
	if err != nil {
		return errors.New("the channel URL cannot be read; enter it again")
	}
	body, err := payload(c.Kind, events)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
	if err != nil {
		return errors.New("the channel URL cannot be read; enter it again")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "RMMZit/"+s.Version)
	if c.Kind == ChannelWebhook && c.Secret != "" {
		secret, err := s.store.OpenSecret("settings.channel.secret."+c.ID, c.Secret)
		if err == nil {
			m := hmac.New(sha256.New, []byte(secret))
			m.Write(body)
			req.Header.Set("X-RMMZit-Signature", "sha256="+hex.EncodeToString(m.Sum(nil)))
		}
	}
	resp, err := channelClient.Do(req)
	if err != nil {
		// The error of net/http names the whole address, and the address of a
		// Slack or Teams channel is a secret.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("cannot reach the channel at %s: %w", req.URL.Hostname(), err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the channel answered %s", resp.Status)
	}
	return nil
}

// notifyChannels sends opened (and, per channel, resolved) alerts.
func (s *Server) notifyChannels(ctx context.Context, opened, resolved []store.Alert, devs map[int64]store.MonitorState) {
	list := s.channels(ctx)
	if len(list) == 0 || len(opened)+len(resolved) == 0 {
		return
	}
	ev := func(a store.Alert, event string) alertEvent {
		d := devs[a.DeviceID]
		e := alertEvent{Event: event, Severity: a.Severity, Kind: a.Kind, Title: alertTitles[a.Kind], Key: a.Key, Message: a.Message,
			Device: d.Hostname, DeviceID: a.DeviceID, Customer: d.Customer, Site: d.Site, Opened: a.OpenedAt}
		if a.ResolvedAt != nil {
			e.Resolved = *a.ResolvedAt
		}
		return e
	}
	for _, c := range list {
		var events []alertEvent
		for _, a := range opened {
			if !c.Critical || a.Severity == "critical" {
				events = append(events, ev(a, "alert.opened"))
			}
		}
		if c.OnResolve {
			for _, a := range resolved {
				if !c.Critical || a.Severity == "critical" {
					events = append(events, ev(a, "alert.resolved"))
				}
			}
		}
		if len(events) == 0 {
			continue
		}
		s.chanQueue.add(s, c, events)
	}
}

// channelQueues hold the notifications waiting per channel: the posts of
// one channel go out one after the other and in order (consecutive alert
// rounds in parallel would break the rate limits of chat webhooks and
// arrive out of order), without holding up the alert check.
type channelQueues struct {
	mu sync.Mutex
	m  map[string]*channelQueue // by channel ID
}

type channelQueue struct {
	pending []channelPost
}

type channelPost struct {
	c      Channel
	events []alertEvent
}

// channelQueueMax is the most notifications waiting for one channel; more
// are dropped (a channel that hangs must not fill the memory).
const channelQueueMax = 100

// add queues a notification and starts the channel's sender if none runs.
func (q *channelQueues) add(s *Server, c Channel, events []alertEvent) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.m == nil {
		q.m = map[string]*channelQueue{}
	}
	cq := q.m[c.ID]
	if cq == nil {
		cq = &channelQueue{}
		q.m[c.ID] = cq
		go q.run(s, c.ID, cq) // #nosec G118 -- posting must not end with the monitor pass; own timeouts
	}
	if len(cq.pending) >= channelQueueMax {
		s.log.Warn("alert channel: too many notifications waiting, one dropped", "channel", c.Name, "events", len(events))
		return
	}
	cq.pending = append(cq.pending, channelPost{c: c, events: events})
}

// run sends the queued notifications of a channel until none is left.
func (q *channelQueues) run(s *Server, id string, cq *channelQueue) {
	for first := true; ; first = false {
		q.mu.Lock()
		if len(cq.pending) == 0 {
			delete(q.m, id)
			q.mu.Unlock()
			return
		}
		p := cq.pending[0]
		cq.pending = cq.pending[1:]
		q.mu.Unlock()
		if !first {
			time.Sleep(channelBatchPause)
		}
		s.postChannelBatches(p.c, p.events)
	}
}

// channelBatch is the most events in one post (a chat message or card
// stays readable and within the size limits of Slack and Teams).
const channelBatch = 50

// channelBatchPause spaces the posts of one notification (chat webhooks
// limit the rate to about one message a second).
var channelBatchPause = time.Second

// postChannelBatches sends all events to a channel, channelBatch per post,
// one post after the other. At the first failure it stops: the channel is
// down, and one audit entry says how many events were not sent.
func (s *Server) postChannelBatches(c Channel, events []alertEvent) {
	for i := 0; i < len(events); i += channelBatch {
		if i > 0 {
			time.Sleep(channelBatchPause)
		}
		batch := events[i:min(i+channelBatch, len(events))]
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := s.postChannel(cctx, c, batch)
		cancel()
		if err != nil {
			msg := err.Error()
			if len(events) > channelBatch {
				msg = fmt.Sprintf("%s (%d of %d events not sent)", msg, len(events)-i, len(events))
			}
			s.log.Warn("alert channel failed", "channel", c.Name, "err", msg)
			actx, acancel := context.WithTimeout(context.Background(), 10*time.Second)
			_ = s.store.Audit(actx, "-", "server", "alert.channel.failed", "settings", "channel "+c.Name+": "+msg)
			acancel()
			return
		}
	}
}

// ---- console (Settings → Monitoring and alerts)

func checkChannelURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return errors.New("enter the full https:// address of the channel")
	}
	return nil
}

func (s *Server) handleChannels(w http.ResponseWriter, r *http.Request) {
	back := "/settings/monitoring#channels"
	list, err := s.loadChannels(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	idx := -1
	for i, c := range list {
		if c.ID == r.FormValue("id") {
			idx = i
		}
	}
	lang := s.lang(r, userFrom(r))
	switch r.FormValue("action") {
	case "add":
		c := Channel{ID: auth.RandomToken(8), Name: strings.TrimSpace(r.FormValue("name")), Kind: r.FormValue("kind"),
			Critical: r.FormValue("critical") == "1", OnResolve: r.FormValue("on_resolve") == "1"}
		raw := strings.TrimSpace(r.FormValue("url"))
		if c.Name == "" || len(c.Name) > 80 || (c.Kind != ChannelSlack && c.Kind != ChannelTeams && c.Kind != ChannelWebhook) {
			s.redirect(w, r, back, "Enter a name and choose the type.")
			return
		}
		if err := checkChannelURL(raw); err != nil {
			s.redirect(w, r, back, err.Error())
			return
		}
		if len(list) >= 20 {
			s.redirect(w, r, back, "At most 20 channels.")
			return
		}
		c.URL = s.store.SealSecret("settings.channel.url."+c.ID, raw)
		if sec := r.FormValue("secret"); sec != "" && c.Kind == ChannelWebhook {
			c.Secret = s.store.SealSecret("settings.channel.secret."+c.ID, sec)
		}
		list = append(list, c)
		if err := s.saveChannels(r.Context(), list); err != nil {
			s.serverError(w, r, err)
			return
		}
		host := ""
		if u, err := url.Parse(raw); err == nil {
			host = u.Host
		}
		s.audit(r, "channel.add", "settings", "alert channel %q added (%s, %s, critical only: %v, resolved: %v)", c.Name, c.Kind, host, c.Critical, c.OnResolve)
		s.redirect(w, r, back, "Saved.")
	case "delete":
		if idx < 0 {
			s.redirect(w, r, back, "Unknown action.")
			return
		}
		name := list[idx].Name
		list = append(list[:idx], list[idx+1:]...)
		if err := s.saveChannels(r.Context(), list); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "channel.delete", "settings", "alert channel %q removed", name)
		s.redirect(w, r, back, translate(lang, "Channel %s removed.", name))
	case "test":
		if idx < 0 {
			s.redirect(w, r, back, "Unknown action.")
			return
		}
		c := list[idx]
		ev := alertEvent{Event: "test", Severity: "warning", Kind: "test", Title: "Test notification", Message: "RMMZit can post to this channel.",
			Device: "TEST-PC", Customer: "RMMZit", Site: "-", Opened: s.now()}
		err := s.postChannel(r.Context(), c, []alertEvent{ev})
		s.audit(r, "channel.test", "settings", "test notification to %q: %v", c.Name, errOrOK(err))
		if err != nil {
			s.redirect(w, r, back, err.Error())
			return
		}
		s.redirect(w, r, back, translate(lang, "Test sent to %s.", c.Name))
	default:
		s.redirect(w, r, back, "Unknown action.")
	}
}

func errOrOK(err error) string {
	if err != nil {
		return err.Error()
	}
	return "ok"
}

// ChannelRows are the channels for the settings page (no URLs).
func (s *Server) channelRows(ctx context.Context) []map[string]string {
	var out []map[string]string
	for _, c := range s.channels(ctx) {
		out = append(out, map[string]string{"ID": c.ID, "Name": c.Name, "Kind": c.Kind,
			"Critical": strconv.FormatBool(c.Critical), "OnResolve": strconv.FormatBool(c.OnResolve), "Signed": strconv.FormatBool(c.Secret != "")})
	}
	return out
}

// slackText escapes what Slack reads as markup (<!channel>, <url|text>):
// alert messages carry text from devices, like the end of a script's output.
func slackText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// teamsText breaks Markdown links in a Teams card for the same reason.
func teamsText(s string) string {
	return strings.ReplaceAll(s, "](", "] (")
}

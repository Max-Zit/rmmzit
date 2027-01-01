package web

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
)

const settingEmail = "email"

// EmailSettings is the SMTP server for alert emails. The password is
// stored encrypted with the server's secret key.
type EmailSettings struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Security string `json:"security"` // starttls, tls, none
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"` // sealed in the database
	From     string `json:"from"`
}

// Configured reports whether email can be sent.
func (e *EmailSettings) Configured() bool { return e.Host != "" && e.From != "" }

// Validate checks the fields.
func (e *EmailSettings) Validate() error {
	if e.Host == "" {
		return nil // email off
	}
	if strings.ContainsAny(e.Host, " /\\") || len(e.Host) > 255 {
		return errors.New("the SMTP server must be a host name or an IP address")
	}
	if e.Port < 1 || e.Port > 65535 {
		return errors.New("the port must be 1–65535")
	}
	if e.Security != "starttls" && e.Security != "tls" && e.Security != "none" {
		return errors.New("unknown connection security")
	}
	if _, err := mail.ParseAddress(e.From); err != nil {
		return errors.New("the sender must be an email address")
	}
	if e.Username != "" && e.Security == "none" && !isLocalHost(e.Host) {
		return errors.New("a password is sent only over an encrypted connection (STARTTLS or TLS)")
	}
	return nil
}

func isLocalHost(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// Email loads the SMTP settings with the password decrypted.
func (s *Server) Email(ctx context.Context) EmailSettings {
	var e EmailSettings
	if err := s.store.GetSetting(ctx, settingEmail, &e); err != nil {
		return EmailSettings{}
	}
	if e.Password != "" {
		p, err := s.store.OpenSecret("settings.email.password", e.Password)
		if err != nil {
			s.log.Error("cannot decrypt the SMTP password", "err", err)
			p = ""
		}
		e.Password = p
	}
	return e
}

// errSecretAgain: a stored password never goes to a server it was not
// entered for.
var errSecretAgain = uiErr("The server was changed: enter its password or secret again.")

// SaveEmail stores the settings; an empty password keeps the old one.
func (s *Server) SaveEmail(ctx context.Context, e EmailSettings) error {
	if err := e.Validate(); err != nil {
		return err
	}
	var stored EmailSettings
	if err := s.store.GetSetting(ctx, settingEmail, &stored); err != nil {
		return err
	}
	if e.Password == "" && stored.Password != "" {
		old := s.Email(ctx)
		switch {
		case e.Host == old.Host && e.Port == old.Port && e.Security == old.Security:
			e.Password = old.Password
		case e.Host != "" && e.Username != "":
			return errSecretAgain
		}
		// Otherwise (email switched off, or a server without a sign-in) the
		// stored password is dropped.
	}
	if e.Password != "" {
		e.Password = s.store.SealSecret("settings.email.password", e.Password)
	}
	return s.store.SetSetting(ctx, settingEmail, e)
}

// headerSafe removes line breaks from header values.
func headerSafe(s string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(s) }

// sendMail sends a message: plain text, or with an HTML version too. An
// address the server refuses does not keep the message from the others: it
// is returned and logged, and one refused only for now is tried again. An
// error means that nobody got the message.
func (s *Server) sendMail(ctx context.Context, e EmailSettings, to []string, subject, text, html string) (refusedMails, error) {
	at := time.Now()
	refused, err := sendMailParts(ctx, e, to, at, subject, text, html)
	if err != nil {
		return nil, err
	}
	if later := s.noteRefused(e, refused); len(later) > 0 {
		go s.retryRefused(e, later, at, subject, text, html) // #nosec G118 -- outlives the request; own timeout
	}
	return refused, nil
}

// noteRefused logs refused recipients and returns those to try again.
func (s *Server) noteRefused(e EmailSettings, refused refusedMails) (later []string) {
	for _, r := range refused {
		s.log.Warn("email: the SMTP server refused a recipient", "server", e.Host, "recipient", r.Addr, "again_later", r.Temporary, "err", r.Err)
		if r.Temporary {
			later = append(later, r.Addr)
		}
	}
	return later
}

// refusedMails are the recipients of a message the SMTP server did not take.
type refusedMails []refusedMail

// String names them with the answer of the server.
func (l refusedMails) String() string {
	msg := make([]string, len(l))
	for i, x := range l {
		msg[i] = x.Addr + ": " + x.Err.Error()
	}
	return strings.Join(msg, "; ")
}

// accepted are the recipients that got the message.
func (l refusedMails) accepted(to []string) []string {
	var out []string
	for _, a := range to {
		if !slices.ContainsFunc(l, func(r refusedMail) bool { return r.Addr == a }) {
			out = append(out, a)
		}
	}
	return out
}

// refusedMail is a recipient the SMTP server did not take.
type refusedMail struct {
	Addr      string
	Err       error
	Temporary bool // a 4xx answer: it may work later
}

// mailRetryWaits are the pauses before the further tries for recipients
// that were refused only for now (greylisting, a full mailbox).
var mailRetryWaits = []time.Duration{5 * time.Minute, 30 * time.Minute}

// retryRefused sends the message again to the recipients that were refused
// for now, with the time it was first sent. In memory only: a restart of the
// console ends it, and so do other mail settings.
func (s *Server) retryRefused(e EmailSettings, to []string, at time.Time, subject, text, html string) {
	for _, wait := range mailRetryWaits {
		time.Sleep(wait)
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		if s.held(ctx) || s.Email(ctx) != e {
			cancel()
			break
		}
		refused, err := sendMailParts(ctx, e, to, at, subject, text, html)
		cancel()
		if err != nil {
			s.log.Warn("email: another try for refused recipients failed", "server", e.Host, "err", err)
			continue
		}
		if to = s.noteRefused(e, refused); len(to) == 0 {
			return
		}
	}
	s.log.Warn("email: not delivered, given up", "server", e.Host, "recipients", strings.Join(to, ", "), "subject", subject)
}

// sendMailParts sends the message to everybody the server accepts and
// returns the recipients it refused. Nobody accepted is an error.
func sendMailParts(ctx context.Context, e EmailSettings, to []string, at time.Time, subject, body, html string) (refusedMails, error) {
	if !e.Configured() {
		return nil, errors.New("email is not set up")
	}
	if len(to) == 0 {
		return nil, errors.New("no recipients")
	}
	addr := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	d := net.Dialer{Timeout: 20 * time.Second}
	var conn net.Conn
	var err error
	tc := &tls.Config{ServerName: e.Host, MinVersion: tls.VersionTLS12}
	if e.Security == "tls" {
		conn, err = tls.DialWithDialer(&d, "tcp", addr, tc)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("cannot reach the SMTP server: %w", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	}
	c, err := smtp.NewClient(conn, e.Host)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	defer c.Close()
	if e.Security == "starttls" {
		if err := c.StartTLS(tc); err != nil {
			return nil, fmt.Errorf("STARTTLS: %w", err)
		}
	}
	if e.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", e.Username, e.Password, e.Host)); err != nil {
			return nil, fmt.Errorf("SMTP sign-in: %w", err)
		}
	}
	from, _ := mail.ParseAddress(e.From)
	if err := c.Mail(from.Address); err != nil {
		return nil, err
	}
	var refused refusedMails
	for _, r := range to {
		a, err := mail.ParseAddress(r)
		if err != nil {
			refused = append(refused, refusedMail{Addr: r, Err: err})
			continue
		}
		if err := c.Rcpt(a.Address); err != nil {
			// An answer about this address; 421 ends the whole session, and
			// so does anything that is no answer.
			var te *textproto.Error
			if !errors.As(err, &te) || te.Code == 421 {
				return nil, fmt.Errorf("recipient %s: %w", a.Address, err)
			}
			refused = append(refused, refusedMail{Addr: r, Err: err, Temporary: te.Code < 500})
		}
	}
	if len(refused) == len(to) {
		return nil, fmt.Errorf("recipient %s: %w", refused[0].Addr, refused[0].Err)
	}
	w, err := c.Data()
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	b.WriteString("From: " + headerSafe(e.From) + "\r\n")
	b.WriteString("To: " + headerSafe(strings.Join(to, ", ")) + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", headerSafe(subject)) + "\r\n")
	b.WriteString("Date: " + at.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	text := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	if html == "" {
		b.WriteString("Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + text)
	} else {
		boundary := "cz-" + auth.RandomToken(12)
		b.WriteString("Content-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n")
		b.WriteString("--" + boundary + "\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + text + "\r\n")
		b.WriteString("--" + boundary + "\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		enc := base64.StdEncoding.EncodeToString([]byte(html))
		for len(enc) > 76 {
			b.WriteString(enc[:76] + "\r\n")
			enc = enc[76:]
		}
		b.WriteString(enc + "\r\n--" + boundary + "--\r\n")
	}
	if _, err := w.Write([]byte(b.String())); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	// The server accepted the message with the end of DATA: a failed QUIT
	// (a server that drops the connection early) does not unsend it, and
	// an error here would send it again.
	if err := c.Quit(); err != nil {
		slog.Warn("email sent, but the SMTP server did not end the session cleanly", "server", e.Host, "err", err)
	}
	return refused, nil
}

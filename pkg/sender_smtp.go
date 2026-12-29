package shinkai

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"
)

type smtpSender struct {
	set        EmailSettings
	from       *mail.Address
	domain     string
	user, pass string
	roots      *x509.CertPool // tests only; nil = of the system
}

func newSMTPSender(set EmailSettings, getenv func(string) string) (*smtpSender, error) {
	s := &smtpSender{set: set}
	if set.Type != "smtp" {
		return nil, errors.New("type must be smtp")
	}
	if set.TLS != "starttls" && set.TLS != "tls" {
		return nil, errors.New("tls must be starttls or tls: mail is never sent without encryption")
	}
	if set.Host == "" || set.Port < 1 || set.Port > 65535 {
		return nil, errors.New("host or port is missing")
	}
	if set.ConnectTimeout <= 0 || set.SendTimeout <= 0 {
		return nil, errors.New("connect_timeout and send_timeout must be positive")
	}
	from, err := mail.ParseAddress(set.From)
	if err != nil || strings.ContainsAny(set.From, "\r\n") || !plainAddress(from.Address) {
		return nil, errors.New("from is not one mail address")
	}
	s.from, s.domain = from, from.Address[strings.LastIndexByte(from.Address, '@')+1:]
	if (set.UserEnv == "") != (set.PasswordEnv == "") {
		return nil, errors.New("user_env and password_env belong together")
	}
	if set.UserEnv != "" {
		s.user, s.pass = getenv(set.UserEnv), getenv(set.PasswordEnv)
		if s.user == "" {
			return nil, fmt.Errorf("the environment variable %s is empty", set.UserEnv)
		}
		if s.pass == "" {
			return nil, fmt.Errorf("the environment variable %s is empty", set.PasswordEnv)
		}
	}
	return s, nil
}

// plainAddress accepts exactly one address, without a name, a comment, quotes or anything that could end a line.
func plainAddress(s string) bool {
	for _, c := range []byte(s) {
		if c <= ' ' || c > '~' || strings.IndexByte(`<>()[],;:\"`, c) >= 0 {
			return false
		}
	}
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

func (s *smtpSender) Send(ctx context.Context, m Message) error {
	if !plainAddress(m.To) || strings.ContainsAny(m.Subject+m.ID, "\r\n") {
		return Permanent{&sendError{at: "smtp", kind: "invalid"}}
	}
	ctx, cancel := context.WithTimeout(ctx, s.set.SendTimeout.D()) // includes connecting
	defer cancel()
	d := net.Dialer{Timeout: s.set.ConnectTimeout.D()}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(s.set.Host, strconv.Itoa(s.set.Port)))
	if err != nil {
		return netError("smtp connect", err)
	}
	defer raw.Close()
	// one end for every read and write from here, also when ctx is cancelled
	stop := context.AfterFunc(ctx, func() { raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	conf := &tls.Config{ServerName: s.set.Host, MinVersion: tls.VersionTLS12, RootCAs: s.roots}
	conn := raw
	if s.set.TLS == "tls" {
		conn = tls.Client(raw, conf)
	}
	c, err := smtp.NewClient(conn, s.set.Host)
	if err != nil {
		return smtpError("smtp greeting", err)
	}
	if err := c.Hello(s.domain); err != nil {
		return smtpError("smtp hello", err)
	}
	if s.set.TLS != "tls" {
		if ok, _ := c.Extension("STARTTLS"); !ok { // never a login, address or code in clear
			return &sendError{at: "smtp starttls is not offered", kind: "tls"}
		}
		if err := c.StartTLS(conf); err != nil {
			return smtpError("smtp starttls", err)
		}
	}
	// A refused login or sender is a mistake in the setup, so trying again can help: a notice must not be lost by it.
	if s.user != "" {
		if err := c.Auth(smtp.PlainAuth("", s.user, s.pass, s.set.Host)); err != nil {
			return smtpError("smtp login", err)
		}
	}
	if err := c.Mail(s.from.Address); err != nil {
		return smtpError("smtp sender", err)
	}
	if err := c.Rcpt(m.To); err != nil {
		return smtpFinal("smtp receiver", err)
	}
	w, err := c.Data()
	if err != nil {
		return smtpFinal("smtp data", err)
	}
	if err := s.write(w, m); err != nil {
		return smtpError("smtp data", err)
	}
	if err := w.Close(); err != nil {
		return smtpFinal("smtp data", err)
	}
	c.Quit() // the server has the mail; a bad goodbye changes nothing
	return nil
}

// smtpError drops the answer of the server: it often repeats the address.
func smtpError(at string, err error) *sendError {
	var t *textproto.Error
	if errors.As(err, &t) {
		return &sendError{at: at, kind: "refused", status: t.Code}
	}
	return netError(at, err)
}

// smtpFinal: a 5xx to the receiver or the mail itself stays a 5xx.
func smtpFinal(at string, err error) error {
	e := smtpError(at, err)
	if e.status >= 500 {
		return Permanent{e}
	}
	return e
}

func (s *smtpSender) write(w io.Writer, m Message) error {
	mp := multipart.NewWriter(w)
	if _, err := fmt.Fprintf(w, "From: %s\r\nTo: <%s>\r\nSubject: %s\r\nMessage-ID: <%s@%s>\r\nDate: %s\r\n"+
		"Auto-Submitted: auto-generated\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%s\r\n\r\n",
		s.from, m.To, mime.QEncoding.Encode("utf-8", m.Subject), m.ID, s.domain,
		time.Now().UTC().Format(time.RFC1123Z), mp.Boundary()); err != nil {
		return err
	}
	for _, p := range [][2]string{{"text/plain", m.Text}, {"text/html", m.HTML}} {
		part, err := mp.CreatePart(textproto.MIMEHeader{
			"Content-Type": {p[0] + "; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
		if err != nil {
			return err
		}
		q := quotedprintable.NewWriter(part)
		if _, err := io.WriteString(q, p[1]); err != nil {
			return err
		}
		if err := q.Close(); err != nil {
			return err
		}
	}
	return mp.Close()
}

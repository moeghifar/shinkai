package shinkai

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// Senders deliver messages. See SendersFrom.
type Senders struct{ Email, SMS, WhatsApp Sender }

// Sender delivers one message, before ctx ends. Wrap an error in Permanent if trying again is useless.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Message has everything a provider may need. Code is empty in a notice.
type Message struct {
	ID, To, Subject, Text, HTML string
	Locale, Purpose             string
	Code                        Secret
}

type Permanent struct{ Err error }

func (p Permanent) Error() string { return p.Err.Error() }
func (p Permanent) Unwrap() error { return p.Err }

// SendersFrom builds the senders of the config. getenv gives the secrets, usually os.Getenv.
func SendersFrom(d DeliverySettings, getenv func(string) string) (Senders, error) {
	var out Senders
	if d.Email != nil {
		s, err := newSMTPSender(*d.Email, getenv)
		if err != nil {
			return Senders{}, fmt.Errorf("shinkai: delivery.email: %w", err)
		}
		out.Email = s
	}
	for _, a := range []struct {
		name string
		set  *APISettings
		to   *Sender
	}{{"sms", d.SMS, &out.SMS}, {"whatsapp", d.WhatsApp, &out.WhatsApp}} {
		if a.set == nil {
			continue
		}
		s, err := newAPISender(*a.set, getenv)
		if err != nil {
			return Senders{}, fmt.Errorf("shinkai: delivery.%s: %w", a.name, err)
		}
		*a.to = s
	}
	return out, nil
}

// sendError is a failed sending without anything from the message or the answer of the server: both can hold the address.
type sendError struct {
	at     string // smtp login, api, ...
	kind   string // last_error: timeout, refused, connect, tls, invalid
	status int
	cause  error // only from connecting, before anything of the message was sent
}

func (e *sendError) Error() string {
	s := e.at + ": " + e.kind
	if e.status != 0 {
		s += fmt.Sprintf(" (status %d)", e.status)
	}
	if e.cause != nil {
		s += ": " + e.cause.Error()
	}
	return s
}

// netError puts a failure of the network into a sendError.
func netError(at string, err error) *sendError {
	e := &sendError{at: at, kind: "connect"}
	var ne net.Error
	var op *net.OpError
	var cert *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		e.kind = "timeout"
	case errors.As(err, &cert):
		e.kind, e.cause = "tls", cert
	case errors.As(err, &op) && op.Op == "dial":
		e.cause = op
	}
	return e
}

type messenger struct {
	s         *Shinkai
	senders   map[string]Sender // by channel; only those that exist
	templates *templates
	rate      minuteLimit
	wakeup    chan struct{}
}

const (
	pollEvery          = 500 * time.Millisecond
	defaultSendTimeout = 15 * time.Second // for your own Sender without a delivery block
	storeTimeout       = 10 * time.Second // to write the result, also while stopping
)

// newMessenger loads and checks the templates and the delivery settings.
func newMessenger(s *Shinkai, senders Senders) (*messenger, error) {
	q := s.set.Delivery.Queue
	if q.Workers < 1 || q.MaxPerMinute < 1 || q.Lease <= 0 {
		return nil, errors.New("shinkai: delivery.queue: workers, max_per_minute and lease must be positive")
	}
	m := &messenger{s: s, senders: map[string]Sender{}, wakeup: make(chan struct{}, q.Workers)}
	m.rate.max = q.MaxPerMinute
	for ch, x := range map[string]Sender{"email": senders.Email, "sms": senders.SMS, "whatsapp": senders.WhatsApp} {
		if x != nil {
			m.senders[ch] = x
		}
	}
	for _, method := range []string{MethodEmailOTP, MethodPhoneOTP} {
		o := m.otp(method)
		if o == nil || !m.needed(method) {
			continue
		}
		ch := m.channels(method, o)
		if len(ch) == 0 {
			return nil, fmt.Errorf("shinkai: methods.%s has no channel", method)
		}
		for _, c := range ch {
			if m.senders[c] == nil {
				return nil, fmt.Errorf("shinkai: methods.%s needs a sender for %s, see delivery.%s", method, c, c)
			}
		}
	}
	var err error
	if m.templates, err = loadTemplates(s.set); err != nil {
		return nil, err
	}
	if m.senders["email"] == nil {
		for _, on := range s.set.Notices.Send {
			if on {
				s.log.Warn("shinkai: security notices are on, but there is no sender for email. People are not told about changes")
				break
			}
		}
	}
	return m, nil
}

func (m *messenger) otp(method string) *OTPSettings {
	switch method {
	case MethodEmailOTP:
		return m.s.set.Methods.EmailOTP
	case MethodPhoneOTP:
		return m.s.set.Methods.PhoneOTP
	}
	return nil
}

func (m *messenger) channels(method string, o *OTPSettings) []string {
	if method == MethodEmailOTP {
		return []string{"email"}
	}
	return o.Channels
}

// needed says if a login can come to this code method: as a step, or to confirm before something is added.
func (m *messenger) needed(method string) bool {
	set := m.s.set
	adds := set.MFA.Mode == "required"
	for _, o := range set.Login.Options {
		if slices.Contains(o.Steps, method) {
			return true
		}
		adds = adds || o.MFA == "required" || slices.Contains(o.Steps, MethodPIN)
		for _, step := range o.Steps {
			name, isOIDC := strings.CutPrefix(step, "oidc:")
			p := set.Methods.OIDC[name]
			if method == MethodEmailOTP && isOIDC && p != nil && (p.SameEmail == "join" || p.NewPerson == "create") {
				return true
			}
		}
	}
	kind := map[string]string{MethodEmailOTP: "email", MethodPhoneOTP: "phone"}[method]
	return adds && set.MFA.Confirm != "login" &&
		slices.ContainsFunc(set.Identity.Identifiers, func(i Identifier) bool { return i.Type == kind })
}

// locale returns the wish if it is configured, else the default.
func (m *messenger) locale(wish string) string {
	if slices.Contains(m.s.set.I18n.Locales, wish) {
		return wish
	}
	return m.s.set.I18n.Default
}

// wake lets a worker look at the queue now. Call it after the commit of ask or notice. It never blocks.
func (m *messenger) wake() {
	select {
	case m.wakeup <- struct{}{}:
	default:
	}
}

// run sends codes and notices until ctx ends. A message that was started is finished first.
func (m *messenger) run(ctx context.Context) error {
	var wg sync.WaitGroup
	for range m.s.set.Delivery.Queue.Workers {
		wg.Go(func() {
			for ctx.Err() == nil {
				busy, err := m.work(ctx)
				if err != nil && ctx.Err() == nil {
					m.s.log.ErrorContext(ctx, "shinkai: the message queue can't be worked on", "error", err.Error())
				}
				if busy && err == nil {
					continue
				}
				select {
				case <-ctx.Done():
				case <-m.wakeup:
				case <-time.After(pollEvery):
				}
			}
		})
	}
	wg.Wait()
	return nil
}

// work sends at most one message, codes first. busy: there may be more.
func (m *messenger) work(ctx context.Context) (busy bool, err error) {
	defer func() {
		if recover() != nil { // the value could hold a secret
			busy, err = false, errors.New("a worker panicked")
		}
	}()
	if !m.rate.room(true) {
		return false, nil
	}
	lease := m.s.set.Delivery.Queue.Lease.D()
	switch j, err := m.s.store.ClaimCode(ctx, lease, codeKept); {
	case err == nil:
		return true, m.sendCode(ctx, j)
	case !errors.Is(err, ErrNoRow):
		return false, fmt.Errorf("take a code: %w", err)
	}
	if !m.rate.room(false) {
		return false, nil
	}
	switch j, err := m.s.store.ClaimNotice(ctx, lease); {
	case err == nil:
		return true, m.sendNotice(ctx, j)
	case !errors.Is(err, ErrNoRow):
		return false, fmt.Errorf("take a notice: %w", err)
	}
	return false, nil
}

// deliver sends one message. kind "" = sent. err is safe to show.
func (m *messenger) deliver(ctx context.Context, channel string, msg Message) (kind string, permanent bool, err error) {
	d, timeout := m.s.set.Delivery, defaultSendTimeout
	switch {
	case channel == "email" && d.Email != nil:
		timeout = d.Email.SendTimeout.D()
	case channel == "sms" && d.SMS != nil:
		timeout = d.SMS.SendTimeout.D()
	case channel == "whatsapp" && d.WhatsApp != nil:
		timeout = d.WhatsApp.SendTimeout.D()
	}
	// a stop of the service must not cut a message in half
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	defer func() {
		if recover() != nil {
			kind, permanent, err = "panic", false, errors.New("the sender panicked")
		}
	}()
	err = m.senders[channel].Send(ctx, msg)
	if err == nil {
		return "", false, nil
	}
	var p Permanent
	permanent = errors.As(err, &p)
	var se *sendError
	switch {
	case errors.As(err, &se):
		return se.kind, permanent, se
	case errors.Is(err, context.DeadlineExceeded):
		kind = "timeout"
	default:
		kind = "refused"
	}
	return kind, permanent, errors.New("sender: " + kind) // the text of a foreign sender may hold the address
}

// result reports the end of one message.
func (m *messenger) result(ctx context.Context, e Event, kind string, err error) {
	e.Result = "ok"
	if kind != "" {
		e.Result, e.Reason, e.Err = CodeFailed, kind, err
	}
	m.s.emit(ctx, e)
}

func (m *messenger) logRetry(ctx context.Context, what string, in time.Duration, err error) {
	m.s.log.LogAttrs(ctx, slog.LevelWarn, "shinkai: message not sent, trying again",
		slog.String("message", what), slog.Duration("in", in), slog.String("error", err.Error()))
}

// minuteLimit is max_per_minute of this server. Only codes of the lane proven may use the last quarter.
// ponytail: fixed minutes, so up to twice max around the change of a minute
type minuteLimit struct {
	mu           sync.Mutex
	max          int
	start        time.Time
	total, other int // other: everything except proven
}

func (l *minuteLimit) has(proven bool) bool {
	if time.Since(l.start) >= time.Minute {
		l.start, l.total, l.other = time.Now(), 0, 0
	}
	return l.total < l.max && (proven || l.other < max(1, l.max-max(1, l.max/4)))
}

func (l *minuteLimit) room(proven bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.has(proven)
}

// take uses one place. If there is none, it says when the next minute starts.
func (l *minuteLimit) take(proven bool) (ok bool, next time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.has(proven) {
		return false, max(time.Until(l.start.Add(time.Minute)), time.Millisecond)
	}
	l.total++
	if !proven {
		l.other++
	}
	return true, 0
}

// Package shinkai is a slim authentication service that you import: login with password, codes, PIN and MFA,
// on PostgreSQL. Start with New.
package shinkai

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"runtime/debug"
	"time"

	"github.com/moeghifar/libgo/pkg/xerr"
)

// Config starts Shinkai. Shinkai never reads environment variables itself.
type Config struct {
	Store             Store
	MasterKey         []byte    // 32 random bytes, kept away from the database
	PreviousMasterKey []byte    // only while changing the master key
	Settings          *Settings // from ParseSettings; nil = defaults
	Senders           Senders
	OnEvent           func(context.Context, Event) // your audit log
	Logger            *slog.Logger                 // nil = slog.Default()
}

type Shinkai struct {
	Login   *Login
	Session *Sessions
	Account *Accounts

	set     *Settings
	store   Store
	log     *slog.Logger
	onEvent func(context.Context, Event)
	rules   rules
	id      *identity
	keys    *protector
	hash    *hasher
	limit   *limiter
	msg     *messenger
	dummy   string // sealed: unknown accounts cost the same work
}

// New checks everything and loads the keys. The tables must exist, see Migrate.
func New(ctx context.Context, c Config) (*Shinkai, error) {
	if c.Store == nil {
		return nil, errors.New("shinkai: Config.Store is missing")
	}
	s := &Shinkai{set: c.Settings, onEvent: c.OnEvent, log: cmp.Or(c.Logger, slog.Default())}
	if s.set == nil {
		s.set = DefaultSettings()
	}
	warnings, err := s.set.check()
	if err != nil {
		return nil, err
	}
	for _, w := range warnings {
		s.log.WarnContext(ctx, "shinkai: config", "warning", w)
	}
	if s.id, err = newIdentity(s.set.Identity); err != nil {
		return nil, err
	}
	if s.keys, err = loadKeys(ctx, c.Store, c.MasterKey, c.PreviousMasterKey); err != nil {
		return nil, err
	}
	s.store = newReads(c.Store, s.set.Cache)
	m := s.set.Methods
	pw := m.Password
	if pw == nil { // a PIN needs the hasher too
		pw = DefaultSettings().Methods.Password
	}
	s.hash = newHasher(pw.Hash, pw.MaxParallel, pw.MaxWait.D())
	start := time.Now()
	if _, _, err = s.hash.verify(ctx, who{Known: true}, "measure", s.hash.dummy()); err != nil {
		return nil, err
	}
	if d := time.Since(start); d > s.set.Login.MinAnswerTime.D() {
		s.log.WarnContext(ctx, "shinkai: login.min_answer_time is shorter than checking a password", "hash", d.String())
	}
	if s.dummy, _, err = s.keys.seal("shinkai_accounts", "password_hash", "", []byte(s.hash.dummy())); err != nil {
		return nil, err
	}
	s.limit = newLimiter(s.set.RateLimit)
	s.rules = rules{options: s.set.Login.Options, mode: s.set.MFA.Mode, methods: s.set.MFA.Methods, confirm: s.set.MFA.Confirm, set: s.set.has}
	if s.msg, err = newMessenger(s, c.Senders); err != nil {
		return nil, err
	}
	s.Login, s.Session, s.Account = &Login{s}, &Sessions{s}, &Accounts{s}
	return s, nil
}

// has says whether a method has settings.
func (s *Settings) has(method string) bool {
	switch m := s.Methods; method {
	case MethodPassword:
		return m.Password != nil
	case MethodEmailOTP:
		return m.EmailOTP != nil
	case MethodPhoneOTP:
		return m.PhoneOTP != nil
	case MethodPIN:
		return m.PIN != nil
	case MethodAuthenticator:
		return m.Authenticator != nil
	case MethodRecoveryCode:
		return m.RecoveryCodes != nil
	}
	return false
}

func (s *Settings) throttle(method string) Throttle {
	switch m := s.Methods; method {
	case MethodPassword:
		return m.Password.Throttle
	case MethodEmailOTP:
		return m.EmailOTP.Throttle
	case MethodPhoneOTP:
		return m.PhoneOTP.Throttle
	case MethodPIN:
		return m.PIN.Throttle
	case MethodAuthenticator:
		return m.Authenticator.Throttle
	default:
		return m.RecoveryCodes.Throttle
	}
}

// Run sends messages and cleans up every hour, until ctx ends. Start it once per process.
func (s *Shinkai) Run(ctx context.Context) error {
	go func() {
		for {
			s.purge(ctx)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Hour):
			}
		}
	}()
	return s.msg.run(ctx)
}

func (s *Shinkai) purge(ctx context.Context) {
	defer func() {
		if recover() != nil {
			s.log.ErrorContext(ctx, "shinkai: clean-up panicked")
		}
	}()
	if _, err := s.store.Purge(ctx); err != nil && ctx.Err() == nil {
		s.log.ErrorContext(ctx, "shinkai: clean-up failed", "error", err.Error())
	}
}

// callTimeout ends a call that waits for a stuck database. Hashing and sending places have shorter waits.
const callTimeout = 15 * time.Second

// call wraps every public login call: shortest answer time, crashes, one event, and an error that hides the reason.
func call[T any](ctx context.Context, s *Shinkai, action, failure string, fn func(context.Context, *Event) (T, error)) (out T, err error) {
	work, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	ev := &Event{Action: action, Result: "ok"}
	start := time.Now()
	defer func() {
		if r := recover(); r != nil { // the value may hold input: only its type is logged
			s.log.ErrorContext(ctx, "shinkai: login call panicked", "type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
			err = fail(failure, errors.New("panic"))
		}
		if err != nil {
			var zero T
			out, err = zero, s.public(err, failure, ev)
		}
		s.emit(ctx, *ev)
		if d := s.set.Login.MinAnswerTime.D() - time.Since(start); d > 0 {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-t.C:
			case <-ctx.Done():
			}
		}
	}()
	return fn(work, ev)
}

// public copies what the client may see. The cause goes to the event only.
func (s *Shinkai) public(err error, failure string, ev *Event) error {
	var e *xerr.Error
	if !errors.As(err, &e) {
		e = fail(failure, err)
	}
	ev.Result, ev.Err = e.Code, e.Err
	pub := *e
	pub.Err = nil
	if s.set.Show.Response && ev.Reason != "" {
		pub.Meta = maps.Clone(pub.Meta)
		if pub.Meta == nil {
			pub.Meta = map[string]any{}
		}
		pub.Meta["reason"] = ev.Reason
	}
	return &pub
}

package shinkai

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/moeghifar/libgo/pkg/xerr"
)

func (s *Shinkai) newSession(ctx context.Context, ev *Event, tx Store, a *Account, r *LoginRow, dev []byte, done []string, agent string) (*SignedIn, error) {
	set := s.set.Session
	places := set.MaxDevices[r.DeviceType]
	if err := tx.TrimSessions(ctx, a.ID, r.DeviceType, places); err != nil {
		return nil, err
	}
	access, accessHash := newToken()
	refresh, refreshHash := newToken()
	n := NewSession{AccountID: a.ID, DeviceType: r.DeviceType, Places: places, ID: uuid.Must(uuid.NewV7()), SessionVersion: a.SessionVersion,
		DeviceKey: r.DeviceKey, AccessHash: accessHash, RefreshHash: refreshHash, AccessTTL: set.AccessTTL.D(), MaxAge: set.MaxAge.D(),
		AAL: aal(done), Methods: done, EmailProved: slices.Contains(done, MethodEmailOTP), UserAgent: cleanAgent(agent), IPHash: s.ipHash(ev.IP)}
	row, err := tx.PutSession(ctx, n)
	if err != nil {
		return nil, err
	}
	out := s.signedIn(row, access, refresh)

	graceUsed := false
	if o, _ := s.rules.option(r.FirstMethod); s.rules.mfa(o) == "required" && len(a.Factors) == 0 {
		until, left := s.set.MFA.Migration.grace(a.CreatedAt, time.Now(), a.GraceLogins)
		if graceUsed = left > 0; graceUsed {
			out.MFASetup = &MFASetup{Until: until, LoginsLeft: left - 1}
		}
	}
	if !a.KnownDevice && a.FirstLoginAt != nil {
		if err := s.msg.notice(ctx, tx, ev, a, "new_device", r.DeviceType); err != nil {
			return nil, err
		}
	}
	if err := tx.NoteLogin(ctx, a.ID, graceUsed); err != nil {
		return nil, err
	}
	if err := tx.TouchDevice(ctx, a.ID, dev); err != nil {
		return nil, err
	}
	return out, s.clear(ctx, tx, a, dev, done, false)
}

func refreshNonce(t Secret) string {
	h := sha256.Sum256([]byte("shinkai/v1/refresh-nonce\n" + string(t)))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Sessions checks who is signed in, gives new tokens and ends sessions.
type Sessions struct{ s *Shinkai }

// Check returns who is signed in. Any error means: not signed in.
func (x *Sessions) Check(ctx context.Context, token string) (info *SessionInfo, err error) {
	s := x.s
	failed := func(cause error) error {
		s.emit(ctx, Event{Action: "session", Result: CodeSessionFailed, Err: cause})
		return fail(CodeSessionFailed, nil)
	}
	defer func() {
		if recover() != nil {
			info, err = nil, failed(errors.New("panic"))
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	h := tokenHash(token)
	if h == nil {
		return nil, fail(CodeSessionInvalid, nil)
	}
	set := s.set.Session
	r, err := s.store.SessionByAccess(ctx, h, set.MaxDevices["web"], set.MaxDevices["mobile"])
	if errors.Is(err, ErrNoRow) {
		return nil, fail(CodeSessionInvalid, nil)
	}
	if err != nil {
		return nil, failed(err)
	}
	return &SessionInfo{SessionID: r.ID, AccountID: r.AccountID, DeviceType: r.DeviceType, Methods: slices.Clone(r.Methods), AAL: s.level(*r),
		ExpiresAt: r.ExpiresAt.UTC(), RefreshUntil: s.refreshUntil(*r)}, nil
}

func (s *Shinkai) level(r SessionRow) int {
	if r.MFAProvedAt == nil || r.Now.Sub(*r.MFAProvedAt) > s.set.Session.AAL2MaxAge.D() {
		return 1
	}
	return r.AAL
}

func (s *Shinkai) refreshUntil(r SessionRow) time.Time {
	end, idle := r.CreatedAt.Add(s.set.Session.MaxAge.D()), r.RefreshedAt.Add(s.set.Session.IdleTimeout.D())
	if idle.Before(end) {
		end = idle
	}
	return end.UTC()
}

func (s *Shinkai) signedIn(r SessionRow, access, refresh Secret) *SignedIn {
	return &SignedIn{SessionID: r.ID, AccountID: r.AccountID, DeviceType: r.DeviceType, Methods: slices.Clone(r.Methods), AAL: s.level(r),
		ExpiresAt: r.ExpiresAt.UTC(), RefreshUntil: s.refreshUntil(r), RefreshNonce: refreshNonce(refresh), AccessToken: access, RefreshToken: refresh}
}

func (s *Shinkai) ipHash(ip string) []byte {
	if ip == "" {
		return nil
	}
	return s.keys.hash("session_ip", []byte(ip))
}

func cleanAgent(v string) string {
	v = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return -1
		}
		return r
	}, v)
	if r := []rune(v); len(r) > 200 {
		v = string(r[:200])
	}
	return v
}

func sessionCall[T any](ctx context.Context, s *Shinkai, action string, fn func(context.Context, *Event) (T, error)) (out T, err error) {
	work, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	ev := &Event{Action: action, Result: "ok"}
	defer func() {
		if r := recover(); r != nil {
			s.log.ErrorContext(ctx, "shinkai: session call panicked", "type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
			err = fail(CodeSessionFailed, errors.New("panic"))
		}
		if err != nil {
			var zero T
			out, err = zero, s.public(err, CodeSessionFailed, ev)
		}
		if !ev.quiet {
			s.emit(ctx, *ev)
		}
	}()
	return fn(work, ev)
}

type refreshBody struct {
	Nonce string `json:"refresh_nonce,omitempty"`
	Token Secret `json:"refresh_token,omitempty"`
}

// Refresh gives a session a new access and a new refresh token. The body is {"refresh_nonce": ...} for web and
// {"refresh_token": ...} for mobile, signed by the device key of the session as the call shinkai/v1/session/refresh.
// cookie is the refresh token from the cookie, for web only. A wrong signature ends the session.
func (x *Sessions) Refresh(ctx context.Context, c SignedCall, cookie string) (*SignedIn, error) {
	return sessionCall(ctx, x.s, "refresh", func(ctx context.Context, ev *Event) (*SignedIn, error) {
		return x.refresh(ctx, ev, c, cookie)
	})
}

func (x *Sessions) refresh(ctx context.Context, ev *Event, c SignedCall, cookie string) (*SignedIn, error) {
	s, set := x.s, x.s.set.Session
	bad := func(cause error) error {
		ev.Reason = "bad_request"
		return fail(CodeSessionBadInput, cause)
	}
	ip, err := clientIP(c.IP)
	if err != nil {
		return nil, bad(errors.New("the IP of the client is missing"))
	}
	ev.IP = ip.String()
	if n := s.limit.refresh(ip); n > 0 {
		ev.Reason = "ip_limit"
		return nil, wait(CodeSessionLimited, n)
	}
	var in refreshBody
	if err := strictJSON(c.Body, &in); err != nil {
		return nil, bad(err)
	}
	token := string(in.Token)
	if c.Web {
		token = cookie
	}
	if c.Web && in.Token != "" || !c.Web && in.Nonce != "" || len(in.Nonce) > 64 {
		return nil, bad(errors.New("fields don't fit the device type"))
	}
	unknown := func(reason string) error {
		ev.Reason, ev.quiet = reason, !s.limit.unknown(ip)
		return fail(CodeSessionInvalid, nil)
	}
	old := tokenHash(token)
	if old == nil {
		return nil, unknown("unknown_token")
	}
	row, err := s.store.SessionByRefresh(ctx, old)
	if errors.Is(err, ErrNoRow) {
		return nil, unknown("unknown_token")
	} else if err != nil {
		return nil, err
	}
	ev.AccountID = row.AccountID
	sum := sha256.Sum256(c.Body)
	if !verifyDevice(row.DeviceKey, c.Signature, "shinkai/v1/session/refresh", base64.RawURLEncoding.EncodeToString(sum[:])) {
		ev.Reason = "wrong_device"
		if _, err := s.store.EndSession(ctx, old); err != nil && !errors.Is(err, ErrNoRow) {
			return nil, err
		}
		return nil, fail(CodeSessionInvalid, nil)
	}
	if c.Web != (row.DeviceType == "web") {
		ev.Reason = "origin"
		return nil, fail(CodeOriginForbidden, nil)
	}
	if nonce := refreshNonce(Secret(token)); c.Web && subtle.ConstantTimeCompare([]byte(nonce), []byte(in.Nonce)) != 1 {
		e := fail(CodeSessionNonceOld, nil)
		e.Meta = map[string]any{"refresh_nonce": nonce}
		return nil, e
	}
	access, accessHash := newToken()
	refresh, refreshHash := newToken()
	r, err := s.store.RefreshSession(ctx, SessionRefresh{ID: row.ID, AccountID: row.AccountID, Old: old, AccessHash: accessHash,
		RefreshHash: refreshHash, AccessTTL: set.AccessTTL.D(), MaxAge: set.MaxAge.D(), Idle: set.IdleTimeout.D(), Retry: set.RetryWindow.D(),
		Web: set.MaxDevices["web"], Mobile: set.MaxDevices["mobile"], UserAgent: cleanAgent(c.UserAgent), IPHash: s.ipHash(ev.IP)})
	if errors.Is(err, ErrNoRow) {
		return nil, unknown("ended")
	} else if err != nil {
		return nil, err
	}
	return s.signedIn(*r, access, refresh), nil
}

// End ends the session that has this access or refresh token: both tokens stop working. No such session is no error.
func (x *Sessions) End(ctx context.Context, token string) error {
	_, err := x.end(ctx, token, "")
	return err
}

func (x *Sessions) end(ctx context.Context, token, ip string) (ended bool, err error) {
	h := tokenHash(token)
	if h == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	id, err := x.s.store.EndSession(ctx, h)
	if errors.Is(err, ErrNoRow) {
		return false, nil
	}
	if err != nil {
		x.s.emit(ctx, Event{Action: "logout", Result: CodeSessionFailed, IP: ip, Err: err})
		return false, fail(CodeSessionFailed, nil)
	}
	x.s.emit(ctx, Event{Action: "logout", Result: "ok", AccountID: id, IP: ip})
	return true, nil
}

// EndAll ends every session and every running login of the account, and forgets its known devices: each device
// counts as new at its next login. Your code must check who may call it.
func (x *Sessions) EndAll(ctx context.Context, account uuid.UUID) error {
	return x.endAll(ctx, account, "")
}

func (x *Sessions) endAll(ctx context.Context, account uuid.UUID, ip string) error {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	ev := Event{Action: "logout", Reason: "all", Result: "ok", AccountID: account, IP: ip}
	err := x.s.store.Tx(ctx, func(tx Store) error {
		if _, err := tx.LockAccount(ctx, account, nil); err != nil {
			return err
		}
		return errors.Join(tx.ForgetDevices(ctx, account), tx.EndSessions(ctx, account))
	})
	switch {
	case errors.Is(err, ErrNoRow):
		err = fail(CodeAccountMissing, nil)
	case err != nil:
		ev.Err, err = err, fail(CodeSessionFailed, nil)
	}
	if err != nil {
		ev.Result = xerr.CodeOf(err)
	}
	x.s.emit(ctx, ev)
	return err
}

// List returns the sessions of an account that work or can still be refreshed, the newest login first.
// current is the id of the session that asks, or uuid.Nil: that one is marked. Your code must check who may call it.
func (x *Sessions) List(ctx context.Context, account, current uuid.UUID) ([]SessionView, error) {
	set := x.s.set.Session
	rows, err := x.s.store.Sessions(ctx, account, set.MaxDevices["web"], set.MaxDevices["mobile"], set.MaxAge.D(), set.IdleTimeout.D())
	if err != nil {
		return nil, fail(CodeSessionFailed, err)
	}
	out := slices.Clone(rows)
	for i := range out {
		out[i].CreatedAt, out[i].RefreshedAt, out[i].Current = out[i].CreatedAt.UTC(), out[i].RefreshedAt.UTC(), out[i].SessionID == current
	}
	return out, nil
}

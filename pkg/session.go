package shinkai

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
)

// newSession is the last part of a login. The account row is locked.
func (s *Shinkai) newSession(ctx context.Context, ev *Event, tx Store, a *Account, r *LoginRow, dev []byte, done []string) (*SignedIn, error) {
	set := s.set.Session
	places := set.MaxDevices[r.DeviceType]
	if err := tx.TrimSessions(ctx, a.ID, r.DeviceType, places); err != nil {
		return nil, err
	}
	access, accessHash := newToken()
	refresh, refreshHash := newToken()
	n := NewSession{AccountID: a.ID, DeviceType: r.DeviceType, Places: places, ID: uuid.Must(uuid.NewV7()), SessionVersion: a.SessionVersion,
		DeviceKey: r.DeviceKey, AccessHash: accessHash, RefreshHash: refreshHash, AccessTTL: set.AccessTTL.D(), MaxAge: set.MaxAge.D(),
		AAL: aal(done), Methods: done, EmailProved: slices.Contains(done, MethodEmailOTP)}
	row, err := tx.PutSession(ctx, n)
	if err != nil {
		return nil, err
	}
	out := &SignedIn{SessionID: n.ID, AccountID: a.ID, DeviceType: r.DeviceType, Methods: done, AAL: n.AAL, ExpiresAt: row.ExpiresAt.UTC(),
		RefreshUntil: row.CreatedAt.Add(n.MaxAge).UTC(), RefreshNonce: refreshNonce(refresh), AccessToken: access, RefreshToken: refresh}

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

// refreshNonce is what the device signs at the next refresh. A page can't read its refresh cookie, so it gets this.
func refreshNonce(t Secret) string {
	h := sha256.Sum256([]byte("shinkai/v1/refresh-nonce\n" + string(t)))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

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
	level := r.AAL
	if r.MFAProvedAt == nil || r.Now.Sub(*r.MFAProvedAt) > set.AAL2MaxAge.D() {
		level = 1
	}
	return &SessionInfo{SessionID: r.ID, AccountID: r.AccountID, DeviceType: r.DeviceType, Methods: slices.Clone(r.Methods), AAL: level,
		ExpiresAt: r.ExpiresAt.UTC(), RefreshUntil: r.CreatedAt.Add(set.MaxAge.D()).UTC()}, nil
}

package shinkai

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
)

// Step proves one more step, or finishes adding a method.
func (l *Login) Step(ctx context.Context, c SignedCall) (*LoginResult, error) {
	return call(ctx, l.s, "step", CodeFailed, func(ctx context.Context, ev *Event) (*LoginResult, error) {
		t, err := l.open(ctx, ev, c, "step")
		if err != nil {
			return nil, err
		}
		act, methods := l.s.needs(t.row, t.acc)
		if !slices.Contains(methods, t.body.Method) || act != actVerify && act != actSetup {
			return nil, invalid("/method", nil)
		}
		if len(t.row.Done) == 0 && (t.acc == nil || !t.acc.KnownDevice) {
			if n := l.s.limit.blocked(t.ip); n > 0 {
				ev.Reason = "ip_limit"
				return nil, wait(CodeRateLimited, n)
			}
		}
		p, err := l.prove(ctx, ev, t, act == actSetup)
		if err != nil {
			if len(t.row.Done) == 0 && IsCode(err, CodeCodeInvalid) {
				l.s.limit.failed(t.ip)
			}
			return nil, err
		}
		p.action = act
		return l.next(ctx, ev, t.row, t.dev, p.try, p, c.UserAgent)
	})
}

type taken struct {
	counter
	n int
}

type proof struct {
	method string
	action string
	try    *taken
	use    func(tx Store, a *Account, r *result) error
}

type result struct{ codes []Secret }

var errUsed = errors.New("used by another request")

func (l *Login) prove(ctx context.Context, ev *Event, t *ticket, setup bool) (*proof, error) {
	switch m := t.body.Method; {
	case m == MethodPIN && setup:
		return l.newPIN(ctx, ev, t)
	case m == MethodPIN:
		return l.pin(ctx, ev, t)
	case m == MethodAuthenticator && setup:
		return l.newAuthenticator(ctx, ev, t)
	case m == MethodAuthenticator:
		return l.authenticator(ctx, ev, t)
	case m == MethodRecoveryCode:
		return l.recovery(ctx, ev, t)
	default:
		return l.code(ctx, ev, t)
	}
}

func (l *Login) code(ctx context.Context, ev *Event, t *ticket) (*proof, error) {
	s, m := l.s, t.body.Method
	if len(t.row.Lookup) == 0 {
		ev.Reason = "no_code"
		return nil, fail(CodeCodeInvalid, nil)
	}
	c := s.counter(m, t.row.Lookup, t.acc, t.dev)
	try, err := s.msg.check(ctx, t.row, m, s.purpose(t.row, m), t.body.Code, c)
	if err != nil {
		if try.OK && IsCode(err, CodeCodeInvalid) {
			s.lock(ctx, c, t.acc, try)
		}
		return nil, err
	}
	if t.acc == nil || len(t.row.Done) == 0 && !current(t.acc, t.row) {
		ev.Reason = "account_changed"
		return nil, fail(CodeCodeInvalid, nil)
	}
	p := &proof{method: m, use: func(tx Store, a *Account, _ *result) error {
		if err := tx.EndCode(ctx, t.row.TicketHash); err != nil {
			return err
		}
		if len(t.row.Done) == 0 && !t.acc.KnownDevice {
			return nil
		}
		set := s.set.Methods.EmailOTP
		if m == MethodPhoneOTP {
			set = s.set.Methods.PhoneOTP
		}
		return tx.ResetPlace(ctx, t.row.Lookup, set.ResendAfter[0].D())
	}}
	if try.OK {
		p.try = &taken{c, try.Tries}
	}
	return p, nil
}

func (l *Login) pin(ctx context.Context, ev *Event, t *ticket) (*proof, error) {
	s := l.s
	c := s.counter(MethodPIN, nil, t.acc, t.dev)
	try, err := s.count(ctx, ev, c, CodePINRateLimited)
	if err != nil {
		return nil, err
	}
	encoded, err := s.keys.open("shinkai_accounts", "pin_hash", t.acc.ID.String(), *t.acc.PINHash)
	if err != nil {
		return nil, err
	}
	ok, _, err := s.hash.verify(ctx, who{t.ip, t.acc.KnownDevice}, t.body.PIN, string(encoded))
	if err != nil {
		if IsCode(err, CodeBusy) {
			return nil, errors.Join(err, s.store.TakeBack(ctx, c.kind, c.hash, try.Tries, &c.rule))
		}
		return nil, err
	}
	if ok {
		return &proof{method: MethodPIN, try: &taken{c, try.Tries}}, nil
	}
	ev.Reason = "wrong_pin"
	return nil, l.wrong(ctx, ev, t, c, try, CodePINInvalid, CodePINLocked)
}

func (l *Login) wrong(ctx context.Context, ev *Event, t *ticket, c counter, try Counted, invalid, locked string) error {
	s, m := l.s, t.body.Method
	s.lock(ctx, c, t.acc, try)
	per := c.rule.TriesPerDelay
	round := per * (len(s.set.throttle(m).Delays) + 1)
	end := endsLogin(m) && (try.Forever || try.Tries%round == 0 || try.Tries%per == 0 && try.Tries > per*len(c.rule.Delays))
	if end || !endsLogin(m) && (try.BlockedFor > 0 || try.Forever) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
		defer cancel()
		if err := s.store.Tx(ctx, func(tx Store) error {
			if end {
				if _, err := tx.DeleteLogin(ctx, t.row.TicketHash); err != nil {
					return err
				}
			}
			return s.msg.notice(ctx, tx, ev, t.acc, "step_blocked", m)
		}); err != nil {
			return err
		}
		s.msg.wake()
	}
	switch {
	case end:
		return fail(locked, nil)
	case len(t.row.Done) == 0:
		return fail(invalid, nil)
	}
	return wait(invalid, seconds(try.BlockedFor))
}

func (l *Login) newPIN(ctx context.Context, ev *Event, t *ticket) (*proof, error) {
	s := l.s
	v, err := s.values(ctx, s.store, t.acc.ID)
	if err != nil {
		return nil, err
	}
	if err := checkNewPIN(s.set.Methods.PIN, t.body.PIN, texts(v)); err != nil {
		return nil, err
	}
	enc, err := s.hash.make(ctx, who{t.ip, t.acc.KnownDevice}, t.body.PIN)
	if err != nil {
		return nil, err
	}
	sealed, key, err := s.keys.seal("shinkai_accounts", "pin_hash", t.acc.ID.String(), []byte(enc))
	if err != nil {
		return nil, err
	}
	return &proof{method: MethodPIN, use: func(tx Store, a *Account, _ *result) error {
		if err := tx.SetPIN(ctx, a.ID, &sealed, key); err != nil {
			return err
		}
		return s.msg.notice(ctx, tx, ev, a, "pin_added", MethodPIN)
	}}, nil
}

func (l *Login) second(ctx context.Context, ev *Event, t *ticket, check func() (bool, error)) (*taken, error) {
	s := l.s
	c := s.counter(t.body.Method, nil, t.acc, t.dev)
	try, err := s.count(ctx, ev, c, CodeMFARateLimited)
	if err != nil {
		return nil, err
	}
	ok, err := check()
	if err != nil {
		return nil, err
	}
	if ok {
		return &taken{c, try.Tries}, nil
	}
	ev.Reason = "wrong_code"
	return nil, l.wrong(ctx, ev, t, c, try, CodeMFAInvalid, CodeMFALocked)
}

func factorOwner(f *Factor) string { return f.AccountID.String() + "/" + f.ID.String() }

func (s *Shinkai) totp(f *Factor, code string) (int64, bool, error) {
	if f.Secret == nil {
		return 0, false, errors.New("authenticator without secret")
	}
	secret, err := s.keys.open("shinkai_factors", "secret", factorOwner(f), *f.Secret)
	if err != nil {
		return 0, false, err
	}
	var p totpParams
	if err := json.Unmarshal(f.Params, &p); err != nil {
		return 0, false, err
	}
	k := s.set.Methods.Authenticator.SkewSteps
	step, ok := checkTOTP(secret, p, k.Back, k.Ahead, code, time.Now(), f.Counter)
	return step, ok, nil
}

func (l *Login) authenticator(ctx context.Context, ev *Event, t *ticket) (*proof, error) {
	var id uuid.UUID
	var step int64
	try, err := l.second(ctx, ev, t, func() (bool, error) {
		all, err := l.s.store.Factors(ctx, t.acc.ID, "totp")
		if err != nil {
			return false, err
		}
		for i := range all {
			n, ok, err := l.s.totp(&all[i], t.body.Code)
			if err != nil {
				return false, err
			}
			if ok {
				id, step = all[i].ID, n
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return &proof{method: MethodAuthenticator, try: try, use: func(tx Store, _ *Account, _ *result) error {
		return used(tx.UseFactorCounter(ctx, id, step))
	}}, nil
}

func used(ok bool, err error) error {
	if err == nil && !ok {
		return fail(CodeMFAInvalid, errUsed)
	}
	return err
}

func (l *Login) newAuthenticator(ctx context.Context, ev *Event, t *ticket) (*proof, error) {
	s := l.s
	if t.row.SetupFactor == nil {
		return nil, invalid("/method", errors.New("call setup first"))
	}
	var step int64
	try, err := l.second(ctx, ev, t, func() (ok bool, err error) {
		f, err := s.store.Factor(ctx, *t.row.SetupFactor)
		if err != nil {
			return false, err
		}
		if f.AccountID != t.acc.ID || f.Status != "pending" {
			return false, fail(CodeExpired, nil)
		}
		step, ok, err = s.totp(f, t.body.Code)
		return ok, err
	})
	if err != nil {
		return nil, err
	}
	return &proof{method: MethodAuthenticator, try: try, use: func(tx Store, a *Account, r *result) error {
		if err := used(tx.ActivateFactor(ctx, *t.row.SetupFactor, step)); err != nil {
			return err
		}
		if set := s.set.Methods.RecoveryCodes; set != nil {
			var hashes [][]byte
			for _, c := range newRecoveryCodes(set.Count) {
				r.codes = append(r.codes, Secret(c))
				hashes = append(hashes, s.recoveryHash(a.ID, c))
			}
			if err := tx.ReplaceRecoveryCodes(ctx, a.ID, hashes); err != nil {
				return err
			}
		}
		return s.msg.notice(ctx, tx, ev, a, "mfa_added", MethodAuthenticator)
	}}, nil
}

func (s *Shinkai) recoveryHash(id uuid.UUID, code string) []byte {
	return s.keys.hash("recovery", id[:], []byte(cleanRecoveryCode(code)))
}

func (l *Login) recovery(ctx context.Context, ev *Event, t *ticket) (*proof, error) {
	s := l.s
	h := s.recoveryHash(t.acc.ID, t.body.Code)
	try, err := l.second(ctx, ev, t, func() (ok bool, err error) {
		if cleanRecoveryCode(t.body.Code) == "" {
			return false, nil
		}
		err = s.store.Tx(ctx, func(tx Store) error {
			if ok, err = tx.UseRecoveryCode(ctx, t.acc.ID, h); err != nil {
				return err
			}
			return errUsed
		})
		if errors.Is(err, errUsed) {
			err = nil
		}
		return ok, err
	})
	if err != nil {
		return nil, err
	}
	return &proof{method: MethodRecoveryCode, try: try, use: func(tx Store, a *Account, _ *result) error {
		if err := used(tx.UseRecoveryCode(ctx, a.ID, h)); err != nil {
			return err
		}
		return s.msg.notice(ctx, tx, ev, a, "recovery_code_used", MethodRecoveryCode)
	}}, nil
}

func (l *Login) next(ctx context.Context, ev *Event, r *LoginRow, dev []byte, try *taken, p *proof, agent string) (*LoginResult, error) {
	s, first := l.s, r.TicketHash == nil
	var out *LoginResult
	err := s.store.Tx(ctx, func(tx Store) error {
		row, err := r, error(nil)
		if !first {
			if row, err = tx.LockLogin(ctx, r.TicketHash); err != nil {
				return expiredRow(err)
			}
			if row.AccountID == nil {
				return fail(CodeExpired, nil)
			}
		}
		a, err := tx.LockAccount(ctx, *row.AccountID, dev)
		if err != nil {
			return expiredRow(err)
		}
		if !current(a, row) {
			ev.Reason = "account_changed"
			if first {
				return fail(CodeInvalid, nil)
			}
			if len(row.Done) == 0 {
				return fail(CodeCodeInvalid, nil)
			}
			return fail(CodeExpired, nil)
		}
		var res result
		done := slices.Clone(row.Done)
		if p != nil {
			if act, methods := s.needs(row, a); act != p.action || !slices.Contains(methods, p.method) {
				return fail(CodeExpired, nil)
			}
			if p.use != nil {
				if err := p.use(tx, a, &res); err != nil {
					return err
				}
				if a, err = tx.AccountByID(ctx, a.ID, dev); err != nil {
					return err
				}
			}
			done = append(done, p.method)
		}
		if try != nil {
			if err := tx.TakeBack(ctx, try.kind, try.hash, try.n, nil); err != nil {
				return err
			}
		}
		now := &LoginRow{FirstMethod: row.FirstMethod, Done: done}
		act, methods := s.needs(now, a)
		switch act {
		case actRefuse:
			ev.Reason = "step_unavailable"
			return fail(CodeStepUnavailable, nil)
		case actDone:
			if !first {
				if ok, err := tx.DeleteLogin(ctx, r.TicketHash); err != nil {
					return err
				} else if !ok {
					return fail(CodeExpired, nil)
				}
			}
			in, err := s.newSession(ctx, ev, tx, a, row, dev, done, agent)
			if err != nil {
				return err
			}
			in.RecoveryCodes = res.codes
			out = &LoginResult{SignedIn: in}
			return nil
		}
		ticket, hash := newToken()
		ttl := s.set.Login.TicketTTL.D()
		left := seconds(ttl)
		if first {
			n := *row
			n.TicketHash = hash
			if err := tx.InsertLogin(ctx, n, ttl); err != nil {
				return err
			}
		} else if d, ok, err := tx.AdvanceLogin(ctx, r.TicketHash, hash, p.method, a.ID, a.LoginVersion, ttl); err != nil {
			return err
		} else if !ok {
			return fail(CodeExpired, nil)
		} else {
			left = max(1, min(left, seconds(d)))
		}
		if len(res.codes) > 0 {
			return errors.New("recovery codes before the end of the login")
		}
		out = &LoginResult{Missing: &Missing{Ticket: ticket, ExpiresIn: left, Next: Next{act, methods}}}
		return nil
	})
	if err != nil {
		ev.after = nil
		if try != nil && IsCode(err, CodeStepUnavailable) {
			err = errors.Join(err, s.store.TakeBack(ctx, try.kind, try.hash, try.n, nil))
		}
		return nil, err
	}
	s.msg.wake()
	if out.Missing != nil {
		ev.Result = "pending"
	}
	return out, nil
}

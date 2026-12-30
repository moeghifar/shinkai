package shinkai

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
)

type codeAsk struct {
	Method    string
	Ticket    []byte
	Lookup    []byte
	Lane      string
	AccountID *uuid.UUID
	Channel   string
	Purpose   string
	Address   string
	Locale    string
}

const codeKept = 24 * time.Hour

func (m *messenger) ask(ctx context.Context, tx Store, a codeAsk) (sent bool, resendAfter int, err error) {
	o := m.otp(a.Method)
	if o == nil || !slices.Contains(m.channels(a.Method, o), a.Channel) || m.senders[a.Channel] == nil {
		return false, 0, fail(CodeMethodOff, errors.New("no way to send this code"))
	}
	p := Place{Lookup: a.Lookup, Lane: a.Lane, AccountID: a.AccountID, TicketHash: a.Ticket, Channel: a.Channel,
		Purpose: a.Purpose, Locale: m.locale(a.Locale), ResendAfter: durations(o.ResendAfter), PerDay: o.PerDay}
	if a.Address != "" {
		sealed, keyID, err := m.s.keys.seal("shinkai_otp", "address", hex.EncodeToString(a.Lookup), []byte(a.Address))
		if err != nil {
			return false, 0, fmt.Errorf("encrypt the address: %w", err)
		}
		p.Address, p.KeyID = &sealed, &keyID
	}
	placed, err := tx.TakePlace(ctx, p)
	if err != nil || !placed.OK {
		return false, placed.ResendAfter, err
	}
	salt := make([]byte, 32)
	rand.Read(salt)
	if err := tx.StartCode(ctx, a.Ticket, a.Lookup, salt, placed.At, a.Channel, p.Locale); err != nil {
		return false, 0, err
	}
	return true, placed.ResendAfter, nil
}

func (m *messenger) check(ctx context.Context, l *LoginRow, method, purpose, code string, c counter) (Counted, error) {
	o := m.otp(method)
	if o == nil {
		return Counted{}, fail(CodeMethodOff, nil)
	}
	row, err := m.s.store.CountCode(ctx, l.TicketHash, o.TTL.D(), o.TriesPerCode)
	if errors.Is(err, ErrNoRow) {
		return Counted{}, fail(CodeCodeInvalid, errors.New("no living code"))
	}
	if err != nil {
		return Counted{}, fail(CodeFailed, err)
	}
	n, err := m.s.store.Count(ctx, c.kind, c.hash, c.rule)
	if err != nil {
		return Counted{}, fail(CodeFailed, err)
	}
	if !n.OK && (n.Forever || row.Tries != 1 || len(l.Done) == 0) {
		return n, blocked(CodeRateLimited, n)
	}
	want := m.s.keys.code(purpose, l.Lookup, row.Salt, row.At, o.Digits)
	if o.Digits < 1 || len(want) != o.Digits || subtle.ConstantTimeCompare([]byte(want), []byte(code)) != 1 {
		if !n.OK {
			if err := m.s.store.CountBlocked(ctx, c.kind, c.hash, c.rule.LockAfter); err != nil {
				return n, fail(CodeFailed, err)
			}
		}
		return n, fail(CodeCodeInvalid, errors.New("wrong code"))
	}
	return n, nil
}

func (m *messenger) sendCode(ctx context.Context, j *OTPJob) error {
	method := MethodPhoneOTP
	if j.Channel == "email" {
		method = MethodEmailOTP
	}
	e := Event{Action: "message", Method: method}
	if j.AccountID != nil {
		e.AccountID = *j.AccountID
	}
	finish := func(status, kind string, nextIn time.Duration) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
		defer cancel()
		if err := m.s.store.FinishCode(ctx, *j, status, kind, nextIn); err != nil {
			return fmt.Errorf("note the result of a code: %w", err)
		}
		return nil
	}
	giveUp := func(kind string, err error) error {
		m.result(ctx, e, kind, err)
		return finish("failed", kind, 0)
	}

	o := m.otp(method)
	if o == nil || m.senders[j.Channel] == nil || len(o.ResendAfter) == 0 {
		return giveUp("no_sender", nil)
	}
	if j.Salt == nil || !j.CodeAt.Equal(j.RequestedAt) {
		return giveUp("gone", nil)
	}
	left := o.ResendAfter[0].D() - (j.NextAt.Sub(j.RequestedAt) - m.s.set.Delivery.Queue.Lease.D())
	if left <= 0 {
		return giveUp("late", nil)
	}
	if ok, next := m.rate.take(j.Lane == "proven"); !ok {
		return finish("waiting", "", next)
	}
	start := time.Now()
	address, err := m.s.keys.open("shinkai_otp", "address", hex.EncodeToString(j.Lookup), j.Address)
	if err != nil {
		return giveUp("unreadable", errors.New("the address can't be decrypted"))
	}
	locale := m.locale(j.Locale)
	code := m.s.keys.code(j.Purpose, j.Lookup, j.Salt, j.CodeAt, o.Digits)
	msg, err := m.templates.code(j.Purpose, locale, j.Channel, codeData{
		Service: m.s.set.ServiceName, Locale: locale, Code: code, Minutes: max(1, int(o.TTL.D().Minutes()))})
	if err != nil || len(code) != o.Digits {
		return giveUp("template", errors.New("the message can't be made"))
	}
	msg.To, msg.Code = string(address), Secret(code)
	msg.ID = messageID(j.TicketHash, j.Lookup, j.RequestedAt, 0)

	kind, permanent, err := m.deliver(ctx, j.Channel, msg)
	if kind == "" {
		m.result(ctx, e, "", nil)
		return finish("sent", "", 0)
	}
	retry := m.s.set.Delivery.Queue.RetryAfter
	if permanent || j.SendTries > len(retry) {
		return giveUp(kind, err)
	}
	next := retry[max(j.SendTries, 1)-1].D()
	if time.Since(start)+next >= left {
		return giveUp(kind, err)
	}
	m.logRetry(ctx, method, next, err)
	return finish("waiting", kind, next)
}

func messageID(a, b []byte, at time.Time, events int) string {
	h := sha256.New()
	fmt.Fprintf(h, "shinkai/v1/message\n%x\n%x\n%d\n%d", a, b, at.UnixMicro(), events)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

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

// codeAsk is a request for a code. Address "" = unknown person: the same rows and answers, nothing is sent.
type codeAsk struct {
	Method    string // email_otp, phone_otp
	Ticket    []byte // hash
	Lookup    []byte
	Lane      string // open, proven
	AccountID *uuid.UUID
	Channel   string
	Purpose   string // login, confirm
	Address   string
	Locale    string
}

// codeKept is how old a waiting code may be to be taken at all. Older than the first resend_after it is not sent,
// only reported as failed.
const codeKept = 24 * time.Hour

// ask takes the sending place and starts the code. tx must hold the lock on the login row.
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

// check counts the try for the code, then for the address (c), then compares.
// Wrong, used or expired: CodeCodeInvalid. Blocked: CodeRateLimited. The caller ends the code after success (EndCode).
// Call it outside of a transaction: the counts must stay, whatever fails later.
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
	// A stranger who used up the tries of the address must not kill the code of somebody who already proved a step:
	// the first try of that code is still checked. Not for a first step, where it would be a free guess per code,
	// and not when the method is locked.
	if !n.OK && (n.Forever || row.Tries != 1 || len(l.Done) == 0) {
		return n, blocked(CodeRateLimited, n)
	}
	want := m.s.keys.code(purpose, l.Lookup, row.Salt, row.At, o.Digits)
	if o.Digits < 1 || len(want) != o.Digits || subtle.ConstantTimeCompare([]byte(want), []byte(code)) != 1 {
		if !n.OK { // the first try during a block: it counts, so these tries end at lock_after too
			if err := m.s.store.CountBlocked(ctx, c.kind, c.hash, c.rule.LockAfter); err != nil {
				return n, fail(CodeFailed, err)
			}
		}
		return n, fail(CodeCodeInvalid, errors.New("wrong code"))
	}
	return n, nil
}

// sendCode sends one claimed code and writes the result.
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
	// The login ended, used its code, or asked for a newer one: the code of this message can't work any more.
	if j.Salt == nil || !j.CodeAt.Equal(j.RequestedAt) {
		return giveUp("gone", nil)
	}
	// Both times are from the clock of the database. After the first resend_after the person can ask again.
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

// messageID is the same for every try of one message, so a provider can drop a repeated one.
func messageID(a, b []byte, at time.Time, events int) string {
	h := sha256.New()
	fmt.Fprintf(h, "shinkai/v1/message\n%x\n%x\n%d\n%d", a, b, at.UnixMicro(), events)
	return hex.EncodeToString(h.Sum(nil)[:16])
}

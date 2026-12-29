package shinkai

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// fixedWord keeps text that a person typed out of our mails, whatever a caller does.
var fixedWord = regexp.MustCompile(`^[A-Za-z0-9_:.-]{1,64}$`)

// notice queues a security notice in the transaction of the change. No verified email or switched off: only an event.
// detail is a fixed word: a method, web, mobile, oidc:google.
func (m *messenger) notice(ctx context.Context, tx Store, ev *Event, a *Account, name, detail string) error {
	skip := func(why string) error {
		ev.after = append(ev.after, Event{Action: "notice", Method: name, Result: "skipped", Reason: why, AccountID: a.ID})
		return nil
	}
	set := m.s.set.Notices
	if !set.Send[name] {
		return skip("switched_off")
	}
	if m.senders["email"] == nil {
		return skip("no_sender")
	}
	field, lookup := "", []byte(nil)
	for _, i := range m.s.set.Identity.Identifiers {
		if h := a.Verified[i.Field]; h != nil && i.Type == "email" {
			field, lookup = i.Field, h
			break
		}
	}
	if field == "" {
		return skip("no_verified_email")
	}
	values, err := tx.Identity(ctx, a.ID)
	if err != nil {
		return fmt.Errorf("read the address for a notice: %w", err)
	}
	plain, err := m.s.keys.open("shinkai_identity", field, a.ID.String(), values[field])
	if err != nil {
		return fmt.Errorf("decrypt the address for a notice: %w", err)
	}
	var address string
	if json.Unmarshal(plain, &address) != nil || address == "" { // the error of json could show a part of the value
		return errors.New("the address for a notice is not a JSON text")
	}
	sealed, keyID, err := m.s.keys.seal("shinkai_notices", "address", hex.EncodeToString(lookup), []byte(address))
	if err != nil {
		return fmt.Errorf("encrypt the address for a notice: %w", err)
	}
	if !fixedWord.MatchString(detail) {
		detail = ""
	}
	return tx.QueueNotice(ctx, NoticeEvent{Lookup: lookup, Name: name, AccountID: a.ID, Address: sealed, KeyID: keyID,
		Locale: m.locale(a.Locale), Detail: detail, RepeatAfter: set.RepeatAfter.D(), PerDay: set.PerDay})
}

// sendNotice sends one claimed notice and writes the result.
func (m *messenger) sendNotice(ctx context.Context, j *NoticeJob) error {
	set := m.s.set.Notices
	e := Event{Action: "notice", Method: j.Name, AccountID: j.AccountID}
	write := func(f func(context.Context) error) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeTimeout)
		defer cancel()
		if err := f(ctx); err != nil {
			return fmt.Errorf("note the result of a notice: %w", err)
		}
		return nil
	}
	retry := func(next time.Duration, failed bool, kind string) error {
		return write(func(ctx context.Context) error { return m.s.store.RetryNotice(ctx, *j, next, failed, kind) })
	}
	giveUp := func(kind string, err error) error {
		m.result(ctx, e, kind, err)
		return retry(0, true, kind)
	}

	if m.senders["email"] == nil {
		return giveUp("no_sender", nil)
	}
	if ok, next := m.rate.take(false); !ok {
		return retry(next, false, "")
	}
	address, err := m.s.keys.open("shinkai_notices", "address", hex.EncodeToString(j.Lookup), j.Address)
	if err != nil {
		return giveUp("unreadable", errors.New("the address can't be decrypted"))
	}
	locale := m.locale(j.Locale)
	msg, err := m.templates.notice(j.Name, locale, noticeData{Service: m.s.set.ServiceName, Locale: locale,
		Detail: j.Detail, Time: noticeTime(j.FirstAt), Events: j.Events, Help: set.Help})
	if err != nil {
		return giveUp("template", errors.New("the message can't be made"))
	}
	msg.To = string(address)
	msg.ID = messageID([]byte(j.Name), j.Lookup, j.FirstAt, j.Events)

	kind, permanent, err := m.deliver(ctx, "email", msg)
	if kind == "" {
		m.result(ctx, e, "", nil)
		return write(func(ctx context.Context) error {
			return m.s.store.SentNotice(ctx, *j, set.RepeatAfter.D(), set.PerDay)
		})
	}
	next := set.RepeatAfter.D()
	if first := m.s.set.Delivery.Queue.RetryAfter; j.SendTries <= len(first) {
		next = first[max(j.SendTries, 1)-1].D()
	}
	age := j.NextAt.Sub(j.FirstAt) - m.s.set.Delivery.Queue.Lease.D() // by the clock of the database
	if permanent || age+next > set.TTL.D() {
		return giveUp(kind, err)
	}
	m.logRetry(ctx, j.Name, next, err)
	return retry(next, false, kind)
}

func noticeTime(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

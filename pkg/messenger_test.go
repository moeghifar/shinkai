package shinkai

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

const (
	msgAddress = "canary.person@example.com"
	msgMinute  = time.Minute
)

// msgStore is a queue in memory. Every method that a test doesn't need panics, because Store is nil.
type msgStore struct {
	Store
	mu       sync.Mutex
	keys     []KeyRow
	closed   bool // the sending place
	places   []Place
	salt     []byte
	at       time.Time
	tries    int
	counts   int
	blocked  bool
	forever  bool
	late     int // wrong tries counted during a block
	countErr error
	identity map[string]string
	queued   []NoticeEvent
	codes    []*OTPJob
	notices  []*NoticeJob
	ends     []msgEnd
	claims   int
}

// msgEnd is one result that a worker wrote.
type msgEnd struct {
	status, kind string
	next         time.Duration
}

func (f *msgStore) Tx(_ context.Context, fn func(Store) error) error { return fn(f) }
func (f *msgStore) LockKeys(context.Context) error                   { return nil }
func (f *msgStore) Keys(context.Context) ([]KeyRow, error)           { return f.keys, nil }
func (f *msgStore) HasAccounts(context.Context) (bool, error)        { return false, nil }
func (f *msgStore) InsertKey(_ context.Context, k KeyRow) error {
	f.keys = append(f.keys, k)
	return nil
}
func (f *msgStore) TakePlace(_ context.Context, p Place) (Placed, error) {
	if f.closed {
		return Placed{ResendAfter: 42}, nil
	}
	f.places = append(f.places, p)
	return Placed{OK: true, At: time.Now().Truncate(time.Microsecond), ResendAfter: 70}, nil
}
func (f *msgStore) StartCode(_ context.Context, _, _, salt []byte, at time.Time, _, _ string) error {
	f.salt, f.at, f.tries = salt, at, 0
	return nil
}
func (f *msgStore) CountCode(_ context.Context, _ []byte, _ time.Duration, tries int) (*CodeRow, error) {
	if f.salt == nil || f.tries >= tries {
		return nil, ErrNoRow
	}
	f.tries++
	return &CodeRow{Salt: f.salt, At: f.at, Tries: f.tries}, nil
}
func (f *msgStore) Count(context.Context, string, []byte, CountRule) (Counted, error) {
	f.counts++
	if f.blocked {
		if f.forever {
			return Counted{Forever: true}, f.countErr
		}
		return Counted{BlockedFor: 1500 * time.Millisecond}, f.countErr
	}
	return Counted{OK: true, Tries: f.counts}, f.countErr
}
func (f *msgStore) CountBlocked(context.Context, string, []byte, int) error {
	f.late++
	return nil
}
func (f *msgStore) Identity(context.Context, uuid.UUID) (map[string]string, error) {
	return f.identity, nil
}
func (f *msgStore) QueueNotice(_ context.Context, n NoticeEvent) error {
	f.queued = append(f.queued, n)
	return nil
}
func (f *msgStore) ClaimCode(context.Context, time.Duration, time.Duration) (*OTPJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	if len(f.codes) == 0 {
		return nil, ErrNoRow
	}
	j := f.codes[0]
	f.codes = f.codes[1:]
	return j, nil
}
func (f *msgStore) ClaimNotice(context.Context, time.Duration) (*NoticeJob, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.notices) == 0 {
		return nil, ErrNoRow
	}
	j := f.notices[0]
	f.notices = f.notices[1:]
	return j, nil
}
func (f *msgStore) end(ctx context.Context, e msgEnd) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ends = append(f.ends, e)
	return nil
}
func (f *msgStore) FinishCode(ctx context.Context, _ OTPJob, status, kind string, next time.Duration) error {
	return f.end(ctx, msgEnd{status, kind, next})
}
func (f *msgStore) SentNotice(ctx context.Context, _ NoticeJob, _ time.Duration, _ int) error {
	return f.end(ctx, msgEnd{status: "sent"})
}
func (f *msgStore) RetryNotice(ctx context.Context, _ NoticeJob, next time.Duration, failed bool, kind string) error {
	if failed {
		return f.end(ctx, msgEnd{"failed", kind, next})
	}
	return f.end(ctx, msgEnd{"waiting", kind, next})
}

type msgSender func(context.Context, Message) error

func (f msgSender) Send(ctx context.Context, m Message) error { return f(ctx, m) }

func msgSettings() *Settings {
	otp := func(channels ...string) *OTPSettings {
		return &OTPSettings{Channels: channels, Digits: 6, TTL: Duration(10 * msgMinute), TriesPerCode: 5,
			ResendAfter: []Duration{Duration(70 * time.Second), Duration(2 * msgMinute)}, PerDay: 30}
	}
	set := &Settings{ServiceName: "Tokoku",
		Identity: IdentitySettings{Identifiers: []Identifier{{Field: "phone", Type: "phone"}, {Field: "email", Type: "email"}}},
		Login:    LoginSettings{Options: []LoginOption{{Steps: []string{MethodEmailOTP}}}},
		Methods:  MethodSettings{EmailOTP: otp(), PhoneOTP: otp("sms", "whatsapp")},
		MFA:      MFASettings{Mode: "optional", Confirm: "auto"},
		Delivery: DeliverySettings{Queue: QueueSettings{Workers: 2, Lease: Duration(2 * msgMinute), MaxPerMinute: 300,
			RetryAfter: []Duration{Duration(5 * time.Second), Duration(15 * time.Second)}}},
		Notices: NoticeSettings{Send: map[string]bool{}, RepeatAfter: Duration(time.Hour), PerDay: 10,
			TTL: Duration(72 * time.Hour), Help: "https://app.example.com/help"},
		I18n: I18nSettings{Default: "en", Locales: []string{"en", "id"}},
	}
	for _, n := range noticeNames {
		set.Notices.Send[n] = true
	}
	return set
}

type msgRig struct {
	*messenger
	st     *msgStore
	mu     sync.Mutex
	events []Event
	log    bytes.Buffer
}

func msgNew(t *testing.T, change func(*Settings), send msgSender) *msgRig {
	t.Helper()
	r := &msgRig{st: &msgStore{}}
	set := msgSettings()
	set.Show.Log = true
	if change != nil {
		change(set)
	}
	master := make([]byte, 32)
	rand.Read(master)
	keys, err := loadKeys(t.Context(), r.st, master, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &Shinkai{set: set, store: r.st, keys: keys, log: slog.New(slog.NewTextHandler(&r.log, nil)),
		onEvent: func(_ context.Context, e Event) { r.mu.Lock(); r.events = append(r.events, e); r.mu.Unlock() }}
	if send == nil {
		send = func(context.Context, Message) error { return nil }
	}
	if r.messenger, err = newMessenger(s, Senders{Email: send, SMS: send, WhatsApp: send}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *msgRig) codeJob(t *testing.T, change func(*OTPJob)) *OTPJob {
	t.Helper()
	lookup := bytes.Repeat([]byte{7}, 32)
	sealed, _, err := r.s.keys.seal("shinkai_otp", "address", hex.EncodeToString(lookup), []byte(msgAddress))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().Truncate(time.Microsecond)
	j := &OTPJob{Lookup: lookup, Lane: "open", TicketHash: []byte("ticket"), Channel: "email", Purpose: "login", Address: sealed,
		Locale: "id", SendTries: 1, RequestedAt: at, NextAt: at.Add(2 * msgMinute), Salt: bytes.Repeat([]byte{9}, 32), CodeAt: at}
	if change != nil {
		change(j)
	}
	return j
}

func (r *msgRig) noticeJob(t *testing.T, change func(*NoticeJob)) *NoticeJob {
	t.Helper()
	lookup := bytes.Repeat([]byte{7}, 32)
	sealed, _, err := r.s.keys.seal("shinkai_notices", "address", hex.EncodeToString(lookup), []byte(msgAddress))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC)
	j := &NoticeJob{Lookup: lookup, Name: "mfa_added", Address: sealed, Locale: "en", Detail: MethodAuthenticator,
		Events: 30, SendTries: 1, FirstAt: at, NextAt: at.Add(2 * msgMinute)}
	if change != nil {
		change(j)
	}
	return j
}

func TestMsgAskAndCheck(t *testing.T) {
	ctx, lookup := t.Context(), bytes.Repeat([]byte{7}, 32)
	r := msgNew(t, nil, nil)
	a := codeAsk{Method: MethodEmailOTP, Ticket: []byte("t"), Lookup: lookup, Lane: "open", Channel: "email", Purpose: "login",
		Address: msgAddress, Locale: "../../etc"}

	for _, address := range []string{msgAddress, ""} { // known and unknown people get the same answer
		a.Address = address
		sent, after, err := r.ask(ctx, r.st, a)
		if !sent || after != 70 || err != nil {
			t.Fatalf("ask: %v %v %v", sent, after, err)
		}
	}
	known, unknown := r.st.places[0], r.st.places[1]
	if known.Address == nil || known.KeyID == nil || strings.Contains(*known.Address, "canary") {
		t.Error("the address must be stored encrypted")
	} else if b, err := r.s.keys.open("shinkai_otp", "address", hex.EncodeToString(lookup), *known.Address); err != nil || string(b) != msgAddress {
		t.Error("the stored address can't be opened")
	}
	if unknown.Address != nil || known.Locale != "en" || len(r.st.salt) != 32 {
		t.Errorf("unknown %v, locale %q, salt %d", unknown.Address, known.Locale, len(r.st.salt))
	}

	old := r.st.salt
	r.st.closed = true
	if sent, after, err := r.ask(ctx, r.st, a); sent || after != 42 || err != nil || !bytes.Equal(old, r.st.salt) {
		t.Errorf("a closed place must change nothing: %v %v %v", sent, after, err)
	}
	r.st.closed = false
	a.Method, a.Channel = MethodPhoneOTP, "email"
	if _, _, err := r.ask(ctx, r.st, a); !IsCode(err, CodeMethodOff) {
		t.Errorf("phone_otp by email: %v", err)
	}

	l, c := &LoginRow{TicketHash: []byte("t"), Lookup: lookup}, counter{kind: MethodEmailOTP}
	good := r.s.keys.code("login", lookup, r.st.salt, r.st.at, 6)
	wrong := "000000"
	if good == wrong {
		wrong = "000001"
	}
	for _, x := range []struct {
		name    string
		tries   int // before
		blocked bool
		purpose string
		code    string
		want    string
	}{
		{"correct", 0, false, "login", good, ""},
		{"wrong", 0, false, "login", wrong, CodeCodeInvalid},
		{"other purpose", 0, false, "confirm", good, CodeCodeInvalid},
		{"empty", 0, false, "login", "", CodeCodeInvalid},
		{"too long", 0, false, "login", good + "0", CodeCodeInvalid},
		{"with a space", 0, false, "login", good[:5] + " ", CodeCodeInvalid},
		{"last try", 4, false, "login", good, ""},
		{"no tries left", 5, false, "login", good, CodeCodeInvalid},
		{"blocked, first step, first try, correct", 0, true, "login", good, CodeRateLimited},
		{"blocked, after a step, first try, correct", 0, true, "login", good, ""},
		{"blocked, after a step, first try, wrong", 0, true, "login", wrong, CodeCodeInvalid},
		{"blocked, after a step, second try, correct", 1, true, "login", good, CodeRateLimited},
		{"locked, after a step, first try, correct", 0, true, "login", good, CodeRateLimited},
	} {
		r.st.tries, r.st.blocked, r.st.counts, r.st.late = x.tries, x.blocked, 0, 0
		r.st.forever = strings.HasPrefix(x.name, "locked")
		l.Done = nil
		if strings.Contains(x.name, "after a step") {
			l.Done = []string{MethodPassword}
		}
		_, err := r.check(ctx, l, MethodEmailOTP, x.purpose, x.code, c)
		if x.want == "" && err != nil || x.want != "" && !IsCode(err, x.want) {
			t.Errorf("%s: %v", x.name, err)
		}
		if want := min(1, 5-x.tries); r.st.counts != want {
			t.Errorf("%s: counted %d times for the address, want %d", x.name, r.st.counts, want)
		}
		if want := strings.HasSuffix(x.name, "after a step, first try, wrong"); (r.st.late == 1) != want {
			t.Errorf("%s: counted %d times during the block", x.name, r.st.late)
		}
	}
	r.st.tries, r.st.blocked, r.st.countErr = 0, false, errors.New("database is down")
	if _, err := r.check(ctx, l, MethodEmailOTP, "login", good, c); !IsCode(err, CodeFailed) {
		t.Errorf("a correct code without a count must fail: %v", err)
	}
	if e := wait(CodeRateLimited, 2); e.Meta["retry_after"] != 2 {
		t.Error("no retry_after")
	}
}

func TestMsgNotice(t *testing.T) {
	ctx, id := t.Context(), uuid.New()
	for _, x := range []struct {
		name     string
		change   func(*Settings)
		verified map[string][]byte
		detail   string
		stored   string
		skipped  string
		fails    bool
	}{
		{name: "queued", verified: map[string][]byte{"phone": {1}, "email": {2}}, detail: "oidc:google"},
		{name: "text from a person", verified: map[string][]byte{"email": {2}}, detail: "Win a prize http://x"},
		{name: "off", change: func(s *Settings) { s.Notices.Send["pin_added"] = false }, verified: map[string][]byte{"email": {2}}, skipped: "switched_off"},
		{name: "only a phone", verified: map[string][]byte{"phone": {1}}, skipped: "no_verified_email"},
		{name: "not a text", verified: map[string][]byte{"email": {2}}, stored: `{"a":1}`, fails: true},
	} {
		r := msgNew(t, x.change, nil)
		if x.stored == "" {
			x.stored = `"` + msgAddress + `"`
		}
		sealed, _, err := r.s.keys.seal("shinkai_identity", "email", id.String(), []byte(x.stored))
		if err != nil {
			t.Fatal(err)
		}
		r.st.identity = map[string]string{"email": sealed}
		ev := &Event{}
		err = r.notice(ctx, r.st, ev, &Account{ID: id, Locale: "id", Verified: x.verified}, "pin_added", x.detail)
		if (err != nil) != x.fails {
			t.Errorf("%s: %v", x.name, err)
			continue
		}
		if x.skipped != "" || x.fails {
			if len(r.st.queued) != 0 || !x.fails && (len(r.events) != 0 || len(ev.after) != 1 || ev.after[0].Reason != x.skipped) {
				t.Errorf("%s: queued %d, events %v", x.name, len(r.st.queued), ev.after)
			}
			continue
		}
		if len(r.st.queued) != 1 {
			t.Fatalf("%s: nothing queued", x.name)
		}
		q := r.st.queued[0]
		b, err := r.s.keys.open("shinkai_notices", "address", "02", q.Address)
		if err != nil || string(b) != msgAddress || q.Locale != "id" || q.PerDay != 10 || q.RepeatAfter != time.Hour {
			t.Errorf("%s: wrong event, %v", x.name, err)
		}
		if strings.Contains(q.Detail, " ") || x.detail == "oidc:google" && q.Detail != x.detail {
			t.Errorf("%s: detail %q", x.name, q.Detail)
		}
	}
}

func TestMsgWork(t *testing.T) {
	const s = time.Second
	temporary, permanent := errors.New("busy"), Permanent{errors.New("no such person")}
	code := func(change func(*OTPJob)) func(*testing.T, *msgRig) {
		return func(t *testing.T, r *msgRig) { r.st.codes = append(r.st.codes, r.codeJob(t, change)) }
	}
	notice := func(change func(*NoticeJob)) func(*testing.T, *msgRig) {
		return func(t *testing.T, r *msgRig) { r.st.notices = append(r.st.notices, r.noticeJob(t, change)) }
	}
	age := func(d time.Duration) func(*OTPJob) {
		return func(j *OTPJob) { j.NextAt = j.RequestedAt.Add(d + 2*msgMinute) }
	}
	for _, x := range []struct {
		name  string
		job   func(*testing.T, *msgRig)
		err   error
		panic bool
		sends int
		want  msgEnd
		event string // Result
	}{
		{name: "sent", job: code(nil), sends: 1, want: msgEnd{status: "sent"}, event: "ok"},
		{name: "first retry", job: code(nil), err: temporary, sends: 1, want: msgEnd{"waiting", "refused", 5 * s}},
		{name: "second retry", job: code(func(j *OTPJob) { j.SendTries = 2 }), err: temporary, sends: 1, want: msgEnd{"waiting", "refused", 15 * s}},
		{name: "last try", job: code(func(j *OTPJob) { j.SendTries = 3 }), err: temporary, sends: 1, want: msgEnd{status: "failed", kind: "refused"}, event: CodeFailed},
		{name: "permanent", job: code(nil), err: permanent, sends: 1, want: msgEnd{status: "failed", kind: "refused"}, event: CodeFailed},
		{name: "panic", job: code(nil), panic: true, sends: 1, want: msgEnd{"waiting", "panic", 5 * s}},
		{name: "timeout", job: code(nil), err: context.DeadlineExceeded, sends: 1, want: msgEnd{"waiting", "timeout", 5 * s}},
		{name: "login gone", job: code(func(j *OTPJob) { j.Salt = nil }), want: msgEnd{status: "failed", kind: "gone"}, event: CodeFailed},
		{name: "code used", job: code(func(j *OTPJob) { j.CodeAt = time.Time{} }), want: msgEnd{status: "failed", kind: "gone"}, event: CodeFailed},
		{name: "newer code", job: code(func(j *OTPJob) { j.CodeAt = j.CodeAt.Add(s) }), want: msgEnd{status: "failed", kind: "gone"}, event: CodeFailed},
		{name: "too late", job: code(age(71 * s)), want: msgEnd{status: "failed", kind: "late"}, event: CodeFailed},
		{name: "retry would be too late", job: code(age(66 * s)), err: temporary, sends: 1, want: msgEnd{status: "failed", kind: "refused"}, event: CodeFailed},
		{name: "address of another row", job: code(func(j *OTPJob) { j.Lookup = bytes.Repeat([]byte{8}, 32) }), want: msgEnd{status: "failed", kind: "unreadable"}, event: CodeFailed},

		{name: "notice sent", job: notice(nil), sends: 1, want: msgEnd{status: "sent"}, event: "ok"},
		{name: "notice first retry", job: notice(nil), err: temporary, sends: 1, want: msgEnd{"waiting", "refused", 5 * s}},
		{name: "notice later retry", job: notice(func(j *NoticeJob) { j.SendTries = 40 }), err: temporary, sends: 1, want: msgEnd{"waiting", "refused", time.Hour}},
		{name: "notice after ttl", job: notice(func(j *NoticeJob) { j.SendTries, j.NextAt = 70, j.FirstAt.Add(72*time.Hour) }), err: temporary, sends: 1,
			want: msgEnd{status: "failed", kind: "refused"}, event: CodeFailed},
		{name: "notice permanent", job: notice(nil), err: permanent, sends: 1, want: msgEnd{status: "failed", kind: "refused"}, event: CodeFailed},
	} {
		sends := 0
		r := msgNew(t, nil, func(context.Context, Message) error {
			if sends++; x.panic {
				panic(msgAddress)
			}
			return x.err
		})
		x.job(t, r)
		if busy, err := r.work(t.Context()); !busy || err != nil {
			t.Errorf("%s: %v %v", x.name, busy, err)
		}
		if sends != x.sends || len(r.st.ends) != 1 || r.st.ends[0] != x.want {
			t.Errorf("%s: %d sends, ended %v, want %v", x.name, sends, r.st.ends, x.want)
		}
		if x.event == "" && len(r.events) != 0 || x.event != "" && (len(r.events) != 1 || r.events[0].Result != x.event) {
			t.Errorf("%s: events %v", x.name, r.events)
		}
	}
}

func TestMsgContent(t *testing.T) {
	var got []Message
	r := msgNew(t, nil, func(_ context.Context, m Message) error { got = append(got, m); return nil })
	r.st.notices = []*NoticeJob{r.noticeJob(t, nil)}
	j := r.codeJob(t, nil)
	sms := *j
	sms.Channel = "sms"
	again := *j
	again.SendTries = 2
	r.st.codes = []*OTPJob{j, &sms, &again}
	for range 4 {
		r.work(t.Context())
	}
	if len(got) != 4 || got[3].Purpose != "mfa_added" {
		t.Fatalf("codes go before notices: %d", len(got))
	}
	code := r.s.keys.code("login", j.Lookup, j.Salt, j.CodeAt, 6)
	mail, text, retry, notice := got[0], got[1], got[2], got[3]
	if mail.To != msgAddress || string(mail.Code) != code || !strings.Contains(mail.Text, code) || !strings.Contains(mail.HTML, code) ||
		mail.Locale != "id" || !strings.Contains(mail.Text, "10 menit") || !strings.Contains(mail.Subject, "Tokoku") {
		t.Errorf("wrong mail: %q", mail.Subject)
	}
	if !strings.Contains(text.Text, code) || text.HTML != "" || strings.Contains(text.Text, "\n") {
		t.Error("wrong sms")
	}
	if mail.ID == "" || mail.ID != retry.ID || mail.ID == notice.ID {
		t.Error("the id must stay the same for a retry only")
	}
	for _, want := range []string{"30 times", "2027-01-15 08:30 UTC", "an authenticator app", "https://app.example.com/help", "Tokoku"} {
		if !strings.Contains(notice.Text, want) || !strings.Contains(notice.HTML, want) {
			t.Errorf("the notice doesn't say %q", want)
		}
	}
	if notice.Code != "" || strings.Contains(notice.Text+notice.HTML+notice.Subject, msgAddress) {
		t.Error("a notice has no code and no address")
	}
}

// Nothing that a worker writes down may hold the address or the code, also when a sender puts them into its error.
func TestMsgCanary(t *testing.T) {
	var code string
	for _, permanent := range []bool{false, true} {
		r := msgNew(t, nil, func(_ context.Context, m Message) error {
			code = string(m.Code)
			err := fmt.Errorf("550 <%s> refused: %s", m.To, m.Text)
			if permanent {
				return Permanent{err}
			}
			return err
		})
		r.st.notices = []*NoticeJob{r.noticeJob(t, nil)}
		r.st.codes = []*OTPJob{r.codeJob(t, nil)}
		r.work(t.Context())
		all := code
		r.work(t.Context())
		out := r.log.String() + fmt.Sprintf("%+v %v", r.events, r.st.ends)
		for _, e := range r.events {
			out += fmt.Sprint(e.Err)
		}
		if len(all) != 6 || !strings.Contains(out, "refused") {
			t.Fatal("the test saw nothing")
		}
		if strings.Contains(out, all) || strings.Contains(out, "canary") {
			t.Errorf("leaked: %s", out)
		}
	}
}

func TestMsgLimit(t *testing.T) {
	sent := map[string]int{}
	r := msgNew(t, func(s *Settings) { s.Delivery.Queue.MaxPerMinute = 8 }, func(_ context.Context, m Message) error {
		sent[m.Purpose]++
		return nil
	})
	add := func(n int, lane string) {
		for range n {
			r.st.codes = append(r.st.codes, r.codeJob(t, func(j *OTPJob) {
				j.Lane, j.Purpose = lane, map[string]string{"open": "login", "proven": "confirm"}[lane]
			}))
		}
	}
	drain := func() {
		for busy := true; busy; {
			busy, _ = r.work(t.Context())
		}
	}
	add(10, "open")
	r.st.notices = []*NoticeJob{r.noticeJob(t, nil)}
	drain()
	if sent["login"] != 6 || sent["mfa_added"] != 0 {
		t.Fatalf("open must stop at three quarters: %v", sent)
	}
	if e := r.st.ends[6]; e.status != "waiting" || e.next <= 0 || e.next > time.Minute {
		t.Errorf("put back wrongly: %v", e)
	}
	add(3, "proven")
	drain()
	if sent["confirm"] != 2 || len(r.st.codes) != 1 {
		t.Errorf("the last quarter is for proven, and not more: %v", sent)
	}
	r.rate.start = time.Now().Add(-time.Minute)
	drain()
	if sent["confirm"] != 3 || sent["mfa_added"] != 1 {
		t.Errorf("a new minute must open again: %v", sent)
	}
}

func TestMsgRun(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	r := msgNew(t, nil, func(ctx context.Context, _ Message) error {
		close(started)
		<-release
		return ctx.Err() // a stop must not cancel a message that was started
	})
	for range 100 { // before run: must not block
		r.wake()
	}
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	done := make(chan error)
	go func() { done <- r.run(ctx) }()
	time.Sleep(50 * time.Millisecond)
	r.st.mu.Lock()
	r.st.codes = []*OTPJob{r.codeJob(t, nil)}
	claims := r.st.claims
	r.st.mu.Unlock()
	if claims > 20 {
		t.Errorf("an idle worker asked %d times in 50 ms", claims)
	}
	begin := time.Now()
	r.wake()
	<-started
	if d := time.Since(begin); d > pollEvery/2 {
		t.Errorf("wake took %s", d)
	}
	stop()
	select {
	case <-done:
		t.Fatal("run ended in the middle of a message")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err != nil || len(r.st.ends) != 1 || r.st.ends[0].status != "sent" {
			t.Errorf("%v %v", err, r.st.ends)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("run doesn't stop")
	}
}

func TestMsgStart(t *testing.T) {
	s := msgSender(func(context.Context, Message) error { return nil })
	pin := []LoginOption{{Steps: []string{MethodPassword, MethodPIN}}}
	password := []LoginOption{{Steps: []string{MethodPassword}}}
	for _, x := range []struct {
		name    string
		change  func(*Settings)
		senders Senders
		want    string // "" = starts
	}{
		{"email in use", func(*Settings) {}, Senders{SMS: s, WhatsApp: s}, "email"},
		{"email in use, set", func(*Settings) {}, Senders{Email: s}, ""},
		{"one channel is missing", func(s *Settings) { s.Login.Options = []LoginOption{{Steps: []string{MethodPhoneOTP}}} }, Senders{Email: s, SMS: s}, "whatsapp"},
		{"not used", func(s *Settings) { s.Login.Options = password }, Senders{}, ""},
		{"PIN to confirm", func(s *Settings) { s.Login.Options = pin; s.Methods.PhoneOTP = nil }, Senders{}, "email"},
		{"PIN to confirm, by phone", func(s *Settings) { s.Login.Options = pin }, Senders{Email: s}, "sms"},
		{"PIN without confirm", func(s *Settings) { s.Login.Options = pin; s.MFA.Confirm = "login" }, Senders{}, ""},
		{"MFA to confirm", func(s *Settings) { s.Login.Options = password; s.MFA.Mode = "required" }, Senders{}, "email"},
		{"OIDC join", func(s *Settings) {
			s.Login.Options = []LoginOption{{Steps: []string{"oidc:google"}}}
			s.Methods.OIDC = map[string]*OIDCSettings{"google": {SameEmail: "join"}}
		}, Senders{}, "email"},
		{"line break in service_name", func(s *Settings) { s.ServiceName = "Shop\r\nBcc: x@example.com" }, Senders{Email: s}, "one line"},
		{"no workers", func(s *Settings) { s.Delivery.Queue.Workers = 0 }, Senders{Email: s}, "workers"},
	} {
		set, log := msgSettings(), &bytes.Buffer{}
		x.change(set)
		_, err := newMessenger(&Shinkai{set: set, log: slog.New(slog.NewTextHandler(log, nil))}, x.senders)
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v", x.name, err)
		}
		if warned := strings.Contains(log.String(), "WARN"); err == nil && warned != (x.senders.Email == nil) {
			t.Errorf("%s: warned %v", x.name, warned)
		}
	}
}

func TestMsgTemplates(t *testing.T) {
	for _, x := range []struct {
		name, file, text string
		locales          []string
		want             string // "" = starts
	}{
		{name: "built in"},
		{name: "own text", file: "login/en.txt", text: "{{.Code}} for {{.Service}}"},
		{name: "own layout", file: "layout.html", text: `{{define "top"}}<b>{{end}}{{define "end"}}</b>{{end}}`},
		{name: "no code", file: "login/en.txt", text: "Hello", want: "no code"},
		{name: "no code in html", file: "confirm/id.html", text: "Hello", want: "no code"},
		{name: "no code in sms", file: "verify/id.sms.txt", text: "Hello", want: "no code"},
		{name: "code in a notice", file: "mfa_added/en.txt", text: "{{.Code}}", want: "Code"},
		{name: "code in a notice, for one detail only", file: "new_device/en.html", text: `{{if eq .Detail "web"}}{{.Code}}{{end}}`, want: "Code"},
		{name: "wrong field", file: "login/en.html", text: "{{.Code}} {{.Email}}", want: "Email"},
		{name: "not a template", file: "login/en.txt", text: "{{.Code", want: "login/en.txt"},
		{name: "two lines", file: "login/en.subject.txt", text: "a\nBcc: x@example.com", want: "one line"},
		{name: "empty subject", file: "pin_added/id.subject.txt", text: " ", want: "one line"},
		{name: "language without files", locales: []string{"en", "fr"}, want: "login/fr"},
		{name: "default is not listed", locales: []string{"id"}, want: "i18n.default"},
	} {
		set, dir := msgSettings(), t.TempDir()
		if x.locales != nil {
			set.I18n.Locales = x.locales
		}
		if x.file != "" {
			p := filepath.Join(dir, x.file)
			if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(x.text), 0o600)); err != nil {
				t.Fatal(err)
			}
			set.Delivery.TemplatesDir = dir
		}
		tpl, err := loadTemplates(set)
		if x.want == "" && err != nil || x.want != "" && (err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: %v", x.name, err)
		}
		if x.name == "own text" && err == nil {
			if m, _ := tpl.code("login", "en", "email", codeData{Service: "A<b>", Code: "123456"}); m.Text != "123456 for A<b>" || !strings.Contains(m.HTML, "A&lt;b&gt;") {
				t.Errorf("%q", m.Text)
			}
		}
	}
	set := msgSettings()
	set.Delivery.TemplatesDir = filepath.Join(t.TempDir(), "missing")
	if _, err := loadTemplates(set); err == nil {
		t.Error("a missing templates_dir must stop the start")
	}

	// the rules for every message, for all built-in texts
	tpl, err := loadTemplates(msgSettings())
	if err != nil {
		t.Fatal(err)
	}
	never := map[string]string{"en": "Never give", "id": "Jangan berikan"}
	for l, warning := range never {
		for _, p := range codePurposes {
			d := codeData{Service: "Tokoku", Locale: l, Code: "918273", Minutes: 7}
			mail, _ := tpl.code(p, l, "email", d)
			sms, _ := tpl.code(p, l, "sms", d)
			for i, s := range []string{mail.Text, mail.HTML, sms.Text} {
				if !strings.Contains(s, "Tokoku") || !strings.Contains(s, "7 m") || !strings.Contains(s, warning) || strings.Contains(s, "href") {
					t.Errorf("%s/%s text %d breaks a rule: %s", p, l, i, s)
				}
			}
		}
		for _, n := range noticeNames {
			m, _ := tpl.notice(n, l, noticeData{Service: "Tokoku", Locale: l, Time: "TIME", Events: 1, Help: "mailto:help@example.com"})
			if strings.Count(m.HTML, "href") != 1 || !strings.Contains(m.HTML, `href="mailto:help@example.com"`) || strings.Contains(m.HTML, "<img") {
				t.Errorf("%s/%s: help must be the only link", n, l)
			}
			for _, s := range []string{m.Text, m.HTML} {
				if !strings.Contains(s, "Tokoku") || !strings.Contains(s, "TIME") {
					t.Errorf("%s/%s breaks a rule: %s", n, l, s)
				}
			}
		}
	}
}

package shinkai_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/libgo/pkg/xerr"
	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

const goodPassword = "kopi hitam tanpa gula"

type box struct {
	mu   sync.Mutex
	mail []shinkai.Message
}

func (b *box) Send(_ context.Context, m shinkai.Message) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.mail = append(b.mail, m)
	return nil
}

// wait returns the newest message with this purpose to the address.
func (b *box) wait(t *testing.T, to, purpose string, after int) shinkai.Message {
	t.Helper()
	for range 100 {
		b.mu.Lock()
		for i := len(b.mail) - 1; i >= after; i-- {
			if m := b.mail[i]; m.To == to && m.Purpose == purpose {
				b.mu.Unlock()
				return m
			}
		}
		b.mu.Unlock()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no message ", purpose)
	return shinkai.Message{}
}

func (b *box) count() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.mail) }

func newDevice() *device.Device {
	d, err := device.New()
	if err != nil {
		panic(err)
	}
	return d
}

type rig struct {
	t    *testing.T
	sk   *shinkai.Shinkai
	db   *pgxpool.Pool
	mail *box
	mu   sync.Mutex
	evs  []shinkai.Event
	ip   string
	on   func(shinkai.Event)
}

// newRig starts Shinkai on a fresh database.
func newRig(t *testing.T, settings string) *rig {
	t.Helper()
	dsn := os.Getenv("SHINKAI_TEST_DSN")
	if dsn == "" {
		t.Skip("SHINKAI_TEST_DSN is not set")
	}
	ctx, stop := context.WithCancel(context.Background())
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := "login_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	conf, _ := pgxpool.ParseConfig(dsn)
	conf.ConnConfig.Database = name
	conf.MaxConns = 20
	db, err := pgxpool.NewWithConfig(ctx, conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop()
		db.Close()
		_, _ = admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		admin.Close()
	})
	if err := shinkai.Migrate(ctx, db); err != nil {
		t.Fatal(err)
	}
	set, err := shinkai.ParseSettings([]byte(settings))
	if err != nil {
		t.Fatal(err)
	}
	set.Login.MinAnswerTime = shinkai.Duration(100 * time.Millisecond)
	set.RateLimit = shinkai.RateLimitSettings{LoginPerIP: shinkai.Rate{Max: 100000, Per: time.Minute}, LoginFailuresPerIP: shinkai.Rate{Max: 100000, Per: time.Minute},
		LoginPerIPAndIdentifier: shinkai.Rate{Max: 100000, Per: time.Minute}, RefreshPerIP: shinkai.Rate{Max: 1000, Per: time.Minute}, CodesPerIP: shinkai.Rate{Max: 100000, Per: time.Minute}}
	r := &rig{t: t, db: db, mail: &box{}, ip: "192.0.2.10"}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	r.sk, err = shinkai.New(ctx, shinkai.Config{Store: shinkai.PGX(db), MasterKey: key, Settings: set,
		Senders: shinkai.Senders{Email: r.mail, SMS: r.mail, WhatsApp: r.mail}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		OnEvent: func(_ context.Context, e shinkai.Event) {
			r.mu.Lock()
			r.evs = append(r.evs, e)
			on := r.on
			r.mu.Unlock()
			if on != nil {
				on(e)
			}
		}})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.sk.Run(ctx) }()
	return r
}

func (r *rig) account(email string, opts ...shinkai.AccountOption) uuid.UUID {
	r.t.Helper()
	id, err := r.sk.Account.Create(context.Background(), map[string]any{"email": email},
		append([]shinkai.AccountOption{shinkai.WithVerified("email"), shinkai.WithPassword(goodPassword)}, opts...)...)
	if err != nil {
		r.t.Fatal(err)
	}
	return id
}

func (r *rig) start(d *device.Device, method, id, password string) (*shinkai.LoginResult, error) {
	return r.sk.Login.Start(context.Background(), r.first(d, shinkai.LoginInput{Method: method, Identifier: id, Password: shinkai.Secret(password),
		Device: shinkai.Device(d.FirstStep("mobile", time.Now()))}))
}

// first signs the body of a first step.
func (r *rig) first(d *device.Device, in shinkai.LoginInput) shinkai.SignedCall {
	b, _ := json.Marshal(in)
	return shinkai.SignedCall{IP: r.ip, Body: b, Signature: d.SignCall("shinkai/v1/login", b)}
}

func (r *rig) call(d *device.Device, name string, body map[string]string) shinkai.SignedCall {
	b, _ := json.Marshal(body)
	return shinkai.SignedCall{IP: r.ip, Body: b, Signature: d.SignCall("shinkai/v1/login/"+name, b)}
}

func (r *rig) step(d *device.Device, ticket shinkai.Secret, method, value string) (*shinkai.LoginResult, error) {
	field := "code"
	if method == "pin" {
		field = "pin"
	}
	return r.sk.Login.Step(context.Background(), r.call(d, "step", map[string]string{"ticket": string(ticket), "method": method, field: value}))
}

func (r *rig) sessions() (n int) {
	if err := r.db.QueryRow(context.Background(), "SELECT count(*) FROM shinkai_sessions WHERE access_hash IS NOT NULL").Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

// missing fails unless the answer asks for exactly this.
func (r *rig) missing(res *shinkai.LoginResult, err error, action string, methods ...string) shinkai.Secret {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err, r.lastReason())
	}
	if res.SignedIn != nil || res.Missing.Next.Action != action || !slices.Equal(res.Missing.Next.Methods, methods) {
		r.t.Fatalf("want %s %v, got %+v", action, methods, res.Missing)
	}
	return res.Missing.Ticket
}

func (r *rig) signedIn(res *shinkai.LoginResult, err error, aal int, methods ...string) *shinkai.SignedIn {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err, r.lastReason())
	}
	if res.SignedIn == nil || res.SignedIn.AAL != aal || !slices.Equal(res.SignedIn.Methods, methods) {
		r.t.Fatalf("want a session, got %+v %+v", res.SignedIn, res.Missing)
	}
	return res.SignedIn
}

func (r *rig) lastReason() any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.evs[len(r.evs)-1]
}

func want(t *testing.T, err error, code string) *xerr.Error {
	t.Helper()
	if !shinkai.IsCode(err, code) {
		t.Fatalf("want %s, got %v", code, err)
	}
	return xerr.Flatten(err)[0]
}

func totp(secret string, at time.Time) string {
	k, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	m := hmac.New(sha1.New, k)
	_ = binary.Write(m, binary.BigEndian, at.Unix()/30)
	h := m.Sum(nil)
	o := h[len(h)-1] & 15
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(h[o:])&0x7fffffff)%1000000)
}

const mail = `"delivery":{"email":{"from":"T <no-reply@example.com>","type":"smtp","host":"smtp.example.com","port":587}}`

func TestPasswordLogin(t *testing.T) {
	r := newRig(t, `{}`)
	id := r.account("budi@example.com")
	d := newDevice()
	s := r.signedIn2(r.start(d, "identifier_password", " Budi@Example.com ", goodPassword))
	if s.AccountID != id || s.AAL != 1 {
		t.Fatal(s)
	}
	info, err := r.sk.Session.Check(context.Background(), string(s.AccessToken))
	if err != nil || info.AccountID != id || info.SessionID != s.SessionID {
		t.Fatal(info, err)
	}
	_, err = r.sk.Session.Check(context.Background(), string(s.RefreshToken))
	want(t, err, shinkai.CodeSessionInvalid)

	// Unknown address, wrong password, no verified address, suspended: the same answer.
	if _, err := r.sk.Account.Create(context.Background(), map[string]any{"email": "baru@example.com"}, shinkai.WithPassword(goodPassword)); err != nil {
		t.Fatal(err)
	}
	r.account("stop@example.com")
	if _, err := r.db.Exec(context.Background(), `UPDATE shinkai_accounts SET status='suspended' WHERE id=(SELECT id FROM shinkai_accounts ORDER BY created_at DESC LIMIT 1)`); err != nil {
		t.Fatal(err)
	}
	answers := map[string]bool{}
	for _, x := range [][2]string{{"budi@example.com", "salah salah salah"}, {"tidakada@example.com", goodPassword}, {"baru@example.com", goodPassword}, {"stop@example.com", goodPassword}, {"bukan alamat", "x"}} {
		_, err := r.start(newDevice(), "identifier_password", x[0], x[1])
		answers[fmt.Sprintf("%+v", want(t, err, shinkai.CodeInvalid))[1:]] = true
		if n := len(answers); n != 1 {
			t.Fatal("answers differ", answers)
		}
	}
	if r.sessions() != 1 {
		t.Fatal("sessions")
	}
}

func (r *rig) signedIn2(res *shinkai.LoginResult, err error) *shinkai.SignedIn {
	r.t.Helper()
	if err != nil {
		r.t.Fatal(err, r.lastReason())
	}
	return r.signedIn(res, err, res.SignedIn.AAL, res.SignedIn.Methods...)
}

func TestDeviceSignature(t *testing.T) {
	r := newRig(t, `{}`)
	r.account("budi@example.com")
	d := newDevice()
	body := func(at time.Time) shinkai.LoginInput {
		return shinkai.LoginInput{Method: "identifier_password", Identifier: "budi@example.com", Password: goodPassword,
			Device: shinkai.Device(d.FirstStep("mobile", at))}
	}
	ok := r.first(d, body(time.Now()))
	// every part of the body is signed: one changed byte anywhere is refused
	changed := func(old, new string) func(*shinkai.SignedCall) {
		return func(c *shinkai.SignedCall) {
			if c.Body = bytes.Replace(c.Body, []byte(old), []byte(new), 1); bytes.Equal(c.Body, ok.Body) {
				t.Fatal("nothing changed: ", old)
			}
		}
	}
	other := newDevice()
	for name, change := range map[string]func(*shinkai.SignedCall){
		"other address":   changed("budi@", "ani@"),
		"other password":  changed(goodPassword, goodPassword+"x"),
		"added locale":    changed(`{"method"`, `{"locale":"id","method"`),
		"other key":       changed(d.PublicKey(), other.PublicKey()),
		"other time":      changed(`"signed_at":"2`, `"signed_at":"3`),
		"none":            func(c *shinkai.SignedCall) { c.Signature = "" },
		"of another key":  func(c *shinkai.SignedCall) { c.Signature = other.SignCall("shinkai/v1/login", c.Body) },
		"of another call": func(c *shinkai.SignedCall) { c.Signature = d.SignCall("shinkai/v1/login/step", c.Body) },
		"old":             func(c *shinkai.SignedCall) { *c = r.first(d, body(time.Now().Add(-6*time.Minute))) },
		"future":          func(c *shinkai.SignedCall) { *c = r.first(d, body(time.Now().Add(6*time.Minute))) },
		"no ip":           func(c *shinkai.SignedCall) { c.IP = "" },
	} {
		c := ok
		change(&c)
		_, err := r.sk.Login.Start(context.Background(), c)
		if !shinkai.IsCode(err, shinkai.CodeValidation) {
			t.Error(name, err)
		}
	}
	web := ok
	web.Web = true // a browser can't be a mobile device
	if _, err := r.sk.Login.Start(context.Background(), web); !shinkai.IsCode(err, shinkai.CodeOriginForbidden) {
		t.Error("mobile from a browser:", err)
	}
	if _, err := r.sk.Login.Start(context.Background(), ok); err != nil {
		t.Fatal(err)
	}
}

func TestPIN(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"methods":{"pin":{}},"mfa":{"confirm":"login"},`+mail+`}`)
	r.account("budi@example.com")
	d := newDevice()
	first := func(d *device.Device) (*shinkai.LoginResult, error) {
		return r.start(d, "identifier_password", "budi@example.com", goodPassword)
	}
	res, err := first(d)
	tk := r.missing(res, err, "setup", "pin")
	if s, err := r.sk.Login.Setup(context.Background(), r.call(d, "setup", map[string]string{"ticket": string(tk), "method": "pin"})); err != nil || s != nil {
		t.Fatal(s, err)
	}
	_, err = r.step(d, tk, "pin", "123456")
	want(t, err, shinkai.CodePINValidation)
	res, err = r.step(d, tk, "pin", "493027")
	r.signedIn(res, err, 1, "identifier_password", "pin")
	r.mail.wait(t, "budi@example.com", "pin_added", 0)

	// Another device: a stolen ticket is useless without the key, and dead after one step.
	d2 := newDevice()
	res, err = first(d2)
	tk = r.missing(res, err, "verify", "pin")
	_, err = r.step(d, tk, "pin", "493027")
	want(t, err, shinkai.CodeExpired)
	_, err = r.step(d2, tk, "email_otp", "123456")
	want(t, err, shinkai.CodeValidation)
	res, err = r.step(d2, tk, "pin", "493027")
	r.signedIn(res, err, 1, "identifier_password", "pin")
	_, err = r.step(d2, tk, "pin", "493027")
	want(t, err, shinkai.CodeExpired)

	// Wrong PINs: 1s, 2m, 5m, then the login ends; a new login goes on counting.
	d3 := newDevice()
	skip := func() {
		if _, err := r.db.Exec(context.Background(), `UPDATE shinkai_attempts SET banned_until=now()-interval '1 second' WHERE kind='pin' AND banned_until < now()+interval '1 hour'`); err != nil {
			t.Fatal(err)
		}
	}
	checked := 0
	for round := range 4 {
		res, err = first(d3)
		if err != nil {
			t.Fatal(err)
		}
		tk = res.Missing.Ticket
		for i := range 4 {
			_, err = r.step(d3, tk, "pin", "000007")
			if round == 3 {
				if e := want(t, err, shinkai.CodePINRateLimited); e.Meta["retry_after"].(int) < 86000 {
					t.Fatal(e.Meta)
				}
				break
			}
			checked++
			if i == 3 {
				want(t, err, shinkai.CodePINLocked)
				_, err = r.step(d3, tk, "pin", "493027")
				want(t, err, shinkai.CodeExpired)
				break
			}
			want(t, err, shinkai.CodePINInvalid)
			if _, err := r.db.Exec(context.Background(), `UPDATE shinkai_attempts SET banned_until=now()+interval '30 seconds' WHERE kind='pin' AND banned_until < now()+interval '30 seconds'`); err != nil {
				t.Fatal(err) // the first wait is only a second: too short for a slow machine
			}
			_, err = r.step(d3, tk, "pin", "493027") // the right one during the wait
			want(t, err, shinkai.CodePINRateLimited)
			skip()
		}
	}
	if checked != 12 {
		t.Fatal(checked)
	}
	res, err = first(d2) // the known device doesn't notice
	tk = r.missing(res, err, "verify", "pin")
	res, err = r.step(d2, tk, "pin", "493027")
	r.signedIn(res, err, 1, "identifier_password", "pin")
}

func TestEmailCode(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["email_otp"]}]},"methods":{"email_otp":{}},`+mail+`}`)
	r.account("budi@example.com")
	d := newDevice()
	res, err := r.start(d, "email_otp", "budi@example.com", "")
	tk := r.missing(res, err, "verify", "email_otp")
	un, err := r.start(newDevice(), "email_otp", "tidakada@example.com", "")
	r.missing(un, err, "verify", "email_otp")
	if !*res.Missing.Sent || !*un.Missing.Sent || res.Missing.ResendAfter != 70 || un.Missing.ResendAfter != 70 {
		t.Fatal("known and unknown differ", res.Missing, un.Missing)
	}
	code := string(r.mail.wait(t, "budi@example.com", "login", 0).Code)
	_, err = r.step(d, tk, "email_otp", "00000")
	want(t, err, shinkai.CodeCodeInvalid)
	ch, err := r.sk.Login.Challenge(context.Background(), r.call(d, "challenge", map[string]string{"ticket": string(tk), "method": "email_otp"}))
	if err != nil || *ch.Sent || ch.ResendAfter < 60 {
		t.Fatal(ch, err)
	}
	// 40 at once: one session.
	var wg sync.WaitGroup
	var mu sync.Mutex
	won := 0
	for range 40 {
		wg.Go(func() {
			if res, err := r.step(d, tk, "email_otp", code); err == nil && res.SignedIn != nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if won != 1 || r.sessions() != 1 || r.mail.count() != 1 {
		t.Fatal(won, r.sessions(), r.mail.count())
	}
}

func TestMFA(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["identifier_password"],"mfa":"required"}]},"methods":{"email_otp":{},"mfa_authenticator":{},"recovery_codes":{}},`+mail+`}`)
	id := r.account("budi@example.com")
	d := newDevice()
	first := func(d *device.Device) (*shinkai.LoginResult, error) {
		return r.start(d, "identifier_password", "budi@example.com", goodPassword)
	}
	res, err := first(d)
	tk := r.missing(res, err, "verify", "email_otp") // confirmed by mail before anything is added
	ch, err := r.sk.Login.Challenge(context.Background(), r.call(d, "challenge", map[string]string{"ticket": string(tk), "method": "email_otp"}))
	if err != nil || !*ch.Sent {
		t.Fatal(ch, err)
	}
	res, err = r.step(d, tk, "email_otp", string(r.mail.wait(t, "budi@example.com", "confirm", 0).Code))
	tk = r.missing(res, err, "setup", "mfa_authenticator")
	_, err = r.step(d, tk, "mfa_authenticator", "123456")
	want(t, err, shinkai.CodeValidation) // setup first
	set, err := r.sk.Login.Setup(context.Background(), r.call(d, "setup", map[string]string{"ticket": string(tk), "method": "mfa_authenticator"}))
	if err != nil {
		t.Fatal(err, r.lastReason())
	}
	code := totp(string(set.Secret), time.Now())
	res, err = r.step(d, tk, "mfa_authenticator", code)
	s := r.signedIn(res, err, 2, "identifier_password", "email_otp", "mfa_authenticator")
	if len(s.RecoveryCodes) != 10 {
		t.Fatal(s.RecoveryCodes)
	}
	r.mail.wait(t, "budi@example.com", "mfa_added", 0)

	d2 := newDevice()
	res, err = first(d2)
	tk = r.missing(res, err, "verify", "mfa_authenticator", "recovery_code")
	_, err = r.step(d2, tk, "mfa_authenticator", code) // used already
	want(t, err, shinkai.CodeMFAInvalid)
	rec := string(s.RecoveryCodes[3])
	res, err = r.step(d2, tk, "recovery_code", strings.ToLower(strings.ReplaceAll(rec, "-", " ")))
	r.signedIn(res, err, 2, "identifier_password", "recovery_code")
	res, err = first(d2)
	tk = r.missing(res, err, "verify", "mfa_authenticator", "recovery_code")
	_, err = r.step(d2, tk, "recovery_code", rec)
	want(t, err, shinkai.CodeMFAInvalid)

	// ResetMFA ends the running login and every session.
	if err := r.sk.Account.ResetMFA(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	_, err = r.step(d2, tk, "recovery_code", string(s.RecoveryCodes[4]))
	want(t, err, shinkai.CodeExpired)
	_, err = r.sk.Session.Check(context.Background(), string(s.AccessToken))
	want(t, err, shinkai.CodeSessionInvalid)
}

func TestPasswordThrottle(t *testing.T) {
	r := newRig(t, `{"methods":{"identifier_password":{"max_wait":"10s"}}}`) // slow machines need the time
	id := r.account("budi@example.com")
	known := newDevice()
	r.signedIn2(r.start(known, "identifier_password", "budi@example.com", goodPassword))
	for _, address := range []string{"budi@example.com", "tidakada@example.com"} { // both block alike
		var mu sync.Mutex
		var wg sync.WaitGroup
		got := map[string]int{}
		for range 40 {
			wg.Go(func() {
				_, err := r.start(newDevice(), "identifier_password", address, "salah salah salah")
				mu.Lock()
				got[xerr.CodeOf(err)]++
				mu.Unlock()
			})
		}
		wg.Wait()
		// On a slow machine some find no free place in time: LOGIN-BUSY, nothing was checked. The block may then come
		// before the 10th checked password (a busy try is taken back, but the block it helped to start stays), never after it.
		checked, busy := got[shinkai.CodeInvalid], got[shinkai.CodeBusy]
		if checked > 10 || busy == 0 && checked != 10 || checked+busy+got[shinkai.CodeRateLimited] != 40 {
			t.Fatal(address, got)
		}
		for {
			_, err := r.start(newDevice(), "identifier_password", address, "salah salah salah")
			if shinkai.IsCode(err, shinkai.CodeRateLimited) {
				break
			}
			want(t, err, shinkai.CodeInvalid)
			if checked++; checked > 10 {
				t.Fatal(address, "more than 10 passwords checked", got)
			}
		}
	}
	_, err := r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword)
	want(t, err, shinkai.CodeRateLimited) // also the right one
	r.signedIn2(r.start(known, "identifier_password", "budi@example.com", goodPassword))
	if err := r.sk.Account.Unlock(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	r.signedIn2(r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword))
}

// Hashing must not hold database connections, and a stuck database must end in an error, never in a session.
func TestStuckDatabase(t *testing.T) {
	r := newRig(t, `{}`)
	r.account("budi@example.com")
	s := r.signedIn2(r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword))
	var wg sync.WaitGroup
	most := int32(0)
	for i := range 40 {
		wg.Go(func() {
			_, err := r.sk.Account.Create(context.Background(), map[string]any{"email": fmt.Sprintf("a%d@example.com", i)}, shinkai.WithPassword(goodPassword))
			if err != nil && !shinkai.IsCode(err, shinkai.CodeBusy) {
				t.Error(err)
			}
		})
	}
	for range 20 {
		most = max(most, r.db.Stat().AcquiredConns())
		time.Sleep(5 * time.Millisecond)
	}
	wg.Wait()
	if most > 15 {
		t.Error("connections held while hashing:", most)
	}
	if _, err := r.db.Exec(context.Background(), "ALTER TABLE shinkai_sessions RENAME TO gone"); err != nil {
		t.Fatal(err)
	}
	info, err := r.sk.Session.Check(context.Background(), string(s.AccessToken))
	if want(t, err, shinkai.CodeSessionFailed); info != nil {
		t.Fatal(info)
	}
	res, err := r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword)
	if want(t, err, shinkai.CodeFailed); res != nil {
		t.Fatal(res)
	}
	var out strings.Builder
	slog.New(slog.NewJSONHandler(&out, nil)).Info("x", "login", *s)
	if strings.Contains(out.String(), string(s.AccessToken)) || strings.Contains(fmt.Sprintf("%+v", s), string(s.AccessToken)) {
		t.Error("a token can be printed")
	}
}

// OnEvent may use the database itself, so it must never run while a login holds its locks.
func TestOnEventOutsideOfTransactions(t *testing.T) {
	r := newRig(t, `{"notices":{"send":{"new_device":false}}}`)
	r.account("budi@example.com")
	r.signedIn2(r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword))
	seen := make(chan error, 10)
	r.mu.Lock()
	r.on = func(e shinkai.Event) {
		if e.Action == "notice" {
			_, err := r.db.Exec(context.Background(), `SELECT 1 FROM shinkai_accounts WHERE id = $1 FOR UPDATE NOWAIT`, e.AccountID)
			seen <- err
		}
	}
	r.mu.Unlock()
	r.signedIn2(r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword))
	select {
	case err := <-seen:
		if err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("no event for the skipped notice")
	}
}

// The 10th try is counted before it is checked: if it is right, nothing may show a block.
func TestCorrectTryShowsNoBlock(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"methods":{"pin":{}},"mfa":{"confirm":"login"},`+mail+`}`)
	id := r.account("budi@example.com")
	locked := func() (reason *string) {
		if err := r.db.QueryRow(context.Background(), `SELECT lock_reason FROM shinkai_accounts WHERE id=$1`, id).Scan(&reason); err != nil {
			t.Fatal(err)
		}
		return reason
	}
	for range 9 {
		_, err := r.start(newDevice(), "identifier_password", "budi@example.com", "salah salah salah")
		want(t, err, shinkai.CodeInvalid)
	}
	res, err := r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword)
	r.missing(res, err, "setup", "pin")
	if x := locked(); x != nil {
		t.Fatal("shows a block after a correct try:", *x)
	}
	_, err = r.start(newDevice(), "identifier_password", "budi@example.com", "salah salah salah")
	want(t, err, shinkai.CodeInvalid)
	if x := locked(); x == nil || *x != "identifier_password" {
		t.Fatal("a real block isn't shown")
	}
}

// A correct password must not count as wrong when the login is refused after it.
func TestRefusedLoginKeepsNoTry(t *testing.T) {
	r := newRig(t, `{"methods":{"mfa_authenticator":{},"recovery_codes":{}},"mfa":{"methods":["mfa_authenticator"]}}`)
	id := r.account("budi@example.com")
	if _, err := r.db.Exec(context.Background(), `INSERT INTO shinkai_factors (id, account_id, kind, status, public_key, credential_lookup)
		VALUES (gen_random_uuid(), $1, 'passkey', 'active', '\x00', sha256('x'))`, id); err != nil {
		t.Fatal(err)
	}
	for range 12 {
		_, err := r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword)
		want(t, err, shinkai.CodeStepUnavailable)
	}
}

// A username has nothing to prove. An email needs WithVerified.
func TestUsernameLogin(t *testing.T) {
	r := newRig(t, `{"identity":{"schema":{"type":"object","required":["username"],"additionalProperties":false,"properties":{
		"username":{"type":"string","pattern":"^[a-z][a-z0-9._-]{2,31}$"},"email":{"type":"string","format":"email"}}},
		"identifiers":[{"field":"email","type":"email"},{"field":"username","type":"username"}]}}`)
	values := map[string]any{"username": "budi", "email": "budi@example.com"}
	if _, err := r.sk.Account.Create(context.Background(), values, shinkai.WithPassword(goodPassword)); err != nil {
		t.Fatal(err)
	}
	r.signedIn2(r.start(newDevice(), "identifier_password", "Budi", goodPassword))
	_, err := r.start(newDevice(), "identifier_password", "budi@example.com", goodPassword)
	want(t, err, shinkai.CodeInvalid)
	if _, err := r.sk.Account.Create(context.Background(), values, shinkai.WithPassword(goodPassword)); !errors.Is(err, shinkai.ErrTaken) {
		t.Fatal("the same username twice:", err)
	}
}

func TestFind(t *testing.T) {
	r := newRig(t, `{}`)
	ctx := t.Context()
	id, err := r.sk.Account.Create(ctx, map[string]any{"email": "ani@example.com"}, shinkai.WithPassword(goodPassword))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.sk.Account.Find(ctx, "ani@example.com"); !shinkai.IsCode(err, shinkai.CodeAccountMissing) {
		t.Error("found by an address that is not proven:", err)
	}
	if err := r.sk.Account.Verify(ctx, id, "email"); err != nil {
		t.Fatal(err)
	}
	if got, err := r.sk.Account.Find(ctx, " Ani@Example.com "); err != nil || got != id {
		t.Error(got, err)
	}
	for _, x := range []string{"", "ani", "budi@example.com", "ani@example"} {
		if got, err := r.sk.Account.Find(ctx, x); !shinkai.IsCode(err, shinkai.CodeAccountMissing) || got != uuid.Nil {
			t.Errorf("%q: %v %v", x, got, err)
		}
	}
}

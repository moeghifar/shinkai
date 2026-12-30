package security

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The strongest option: password, code by email, PIN and MFA. And a second way in.
var allSteps = []object{methods("email_otp", "pin", "mfa_authenticator"), confirmLogin,
	options(option("required", "identifier_password", "pin"), option("", "email_otp")),
	{"session": object{"max_devices": object{"web": 100, "mobile": 100}}}}

func (s *svc) noSession(what string) {
	s.t.Helper()
	if n := scan[int](s, `SELECT count(*) FROM shinkai_sessions`); n != 0 {
		s.t.Errorf("%s: %d sessions in the database, want none", what, n)
		s.exec(`DELETE FROM shinkai_sessions`)
	}
}

func TestStepsCannotBeSkipped(t *testing.T) {
	s := newService(t, allSteps...)
	const ana, budi = "ana@example.com", "budi@example.com"
	s.person(ana)
	s.person(budi)
	secret, _ := s.client().enrol(ana, pin)
	budiSecret, _ := s.client().enrol(budi, "580316")
	s.exec(`DELETE FROM shinkai_sessions`)
	now := func(secret string) string { return totp(secret, time.Now()) }

	c := s.client()
	a := c.password(ana, password)
	want(t, "password only", a, 202, "")
	tk := a.ticket()
	bad := func(what string, a answer, status int, code string) { t.Helper(); want(t, what, a, status, code) }
	const V, E = "LOGIN-VALIDATION", "LOGIN-EXPIRED"
	bad("MFA before PIN", c.call("step", tk, "mfa_authenticator", "code", now(secret)), 400, V)
	bad("recovery code before PIN", c.call("step", tk, "recovery_code", "code", "AAAAA"), 400, V)
	bad("password as a step", c.call("step", tk, "identifier_password", "code", password), 400, V)
	bad("code by email not needed", c.call("challenge", tk, "email_otp"), 400, V)
	bad("setup of a PIN that exists", c.call("setup", tk, "pin"), 400, V)
	bad("setup of MFA before the PIN", c.call("setup", tk, "mfa_authenticator"), 400, V)
	bad("unknown method", c.call("step", tk, "none", "code", "1"), 400, V)
	bad("empty PIN", c.call("step", tk, "pin", "pin", ""), 400, V)
	bad("PIN as code", c.call("step", tk, "pin", "code", pin), 400, V)
	bad("PIN and code", c.call("step", tk, "pin", "pin", pin, "code", pin), 400, V)
	bad("channel in a step", c.call("step", tk, "pin", "pin", pin, "channel", "sms"), 400, V)
	bad("ticket as access token", c.session(tk), 401, "SESSION-INVALID")
	s.noSession("after the first step")

	other := s.client()
	bad("ticket with another device", other.call("step", tk, "pin", "pin", pin), 401, E)
	twin := &client{s, c.dev, "web", c.ip}
	bad("ticket of mobile used by web", twin.call("step", tk, "pin", "pin", pin), 403, "ORIGIN-FORBIDDEN")
	b := other.password(budi, password)
	bad("PIN of ana in the login of budi", other.call("step", b.ticket(), "pin", "pin", pin), 401, "PIN-INVALID")

	body := []byte(fmt.Sprintf(`{"ticket":%q,"method":"pin","pin":%q}`, tk, pin))
	sig := func(call string, b []byte) change {
		return header("Device-Signature", c.dev.SignCall("shinkai/v1/login/"+call, b))
	}
	step := func(b []byte, with ...change) answer { return c.send("POST", "/v1/login/step", b, with...) }
	bad("no signature", step(body), 401, E)
	bad("empty signature", step(body, header("Device-Signature", "")), 401, E)
	bad("signature of another call", step(body, sig("challenge", body)), 401, E)
	bad("signature for the first step", step(body, header("Device-Signature", c.dev.SignCall("shinkai/v1/login", body))), 401, E)
	guess := []byte(strings.Replace(string(body), pin, "000000", 1))
	bad("body changed after signing", step(body, sig("step", guess)), 401, E)
	bad("a space added", step(append([]byte(" "), body...), sig("step", body)), 401, E)
	bad("a line feed added", step(append(body[:len(body):len(body)], '\n'), sig("step", body)), 401, E)
	good := c.dev.SignCall("shinkai/v1/login/step", body)
	bad("signature with padding", step(body, header("Device-Signature", good+"==")), 401, E)
	bad("two signatures", step(body, func(r *http.Request) { r.Header["Device-Signature"] = []string{good, good} }), 400, V)
	bad("signature zero", step(body, header("Device-Signature", strings.Repeat("A", 86))), 401, E)
	if n := scan[int](s, `SELECT coalesce(sum(tries), 0) FROM shinkai_attempts WHERE kind = 'pin'`); n != 1 {
		t.Errorf("a refused call counted a PIN try: %d, want 1 (the one of budi)", n)
	}

	a = c.signed("step", body)
	want(t, "PIN, the control", a, 202, "")
	next := a.ticket()
	bad("the same step again", c.signed("step", body), 401, E)
	bad("the old ticket for MFA", c.call("step", tk, "mfa_authenticator", "code", now(secret)), 401, E)
	bad("PIN a second time", c.call("step", next, "pin", "pin", pin), 400, V)
	bad("setup of MFA that exists", c.call("setup", next, "mfa_authenticator"), 400, V)
	bad("authenticator code of budi", c.call("step", next, "mfa_authenticator", "code", now(budiSecret)), 401, "MFA-INVALID")
	s.noSession("before the last step")
	code := now(secret)
	last := c.call("step", next, "mfa_authenticator", "code", code)
	want(t, "MFA, the control", last, 200, "")
	bad("finish again", c.call("step", next, "mfa_authenticator", "code", code), 401, E)

	// the same authenticator code in a second login
	d := s.client()
	a = d.password(ana, password)
	a = d.call("step", a.ticket(), "pin", "pin", pin)
	bad("authenticator code used twice", d.call("step", a.ticket(), "mfa_authenticator", "code", code), 401, "MFA-INVALID")
	s.exec(`DELETE FROM shinkai_sessions`)

	// a login with the mailbox still needs the MFA of this person
	m := s.client()
	a = m.email(ana)
	x := s.client()
	y := x.email(budi)
	c1, c2 := s.mail.code(t, ana, 1), s.mail.code(t, budi, 1)
	if c1 != c2 {
		bad("code of ana in the login of budi", x.call("step", y.ticket(), "email_otp", "code", c1), 401, "LOGIN-CODE-INVALID")
	}
	bad("ticket of budi with the device of ana", m.call("step", y.ticket(), "email_otp", "code", c2), 401, E)
	a = m.call("step", a.ticket(), "email_otp", "code", c1)
	want(t, "code by email", a, 202, "")
	bad("setup when MFA exists", m.call("setup", a.ticket(), "mfa_authenticator"), 400, V)
	bad("the code again", m.call("step", a.ticket(), "email_otp", "code", c1), 400, V)
	s.noSession("code by email without MFA")
}

// Bodies that two programs could read differently. The signature is right for each of them.
func TestJSONBodies(t *testing.T) {
	s := newService(t, allSteps...)
	s.person("ana@example.com")
	s.client().enrol("ana@example.com", pin)
	s.exec(`DELETE FROM shinkai_sessions`)
	c := s.client()
	tk := c.password("ana@example.com", password).ticket()
	T, wrong := fmt.Sprintf(`"ticket":%q`, tk), `"pin":"000000"`
	refused := map[string]string{
		"key twice":               `{` + T + `,"method":"pin","pin":"000000","pin":"493027"}`,
		"key twice, escaped":      `{` + T + `,"method":"pin","pin":"000000","\u0070in":"493027"}`,
		"ticket twice":            `{` + T + `,` + T + `,"method":"pin",` + wrong + `}`,
		"other case":              `{` + T + `,"method":"pin","PIN":"493027"}`,
		"other case as well":      `{` + T + `,"method":"pin","pin":"493027","Pin":"1"}`,
		"unknown field":           `{` + T + `,"method":"pin","pin":"493027","done":["pin","mfa_authenticator"]}`,
		"nested junk":             `{` + T + `,"method":"pin","pin":"493027","next":{"action":"done"}}`,
		"account in the body":     `{` + T + `,"method":"pin","pin":"493027","account_id":"01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe"}`,
		"byte order mark":         "\ufeff{" + T + `,"method":"pin","pin":"493027"}`,
		"PIN as number":           `{` + T + `,"method":"pin","pin":493027}`,
		"huge number":             `{` + T + `,"method":"pin","pin":1e999999999}`,
		"PIN as list":             `{` + T + `,"method":"pin","pin":["493027"]}`,
		"PIN as object":           `{` + T + `,"method":"pin","pin":{"$ne":""}}`,
		"PIN null":                `{` + T + `,"method":"pin","pin":null}`,
		"method null":             `{` + T + `,"method":null,"pin":"493027"}`,
		"deep nesting":            `{` + T + `,"method":"pin","pin":` + strings.Repeat("[", 4000) + strings.Repeat("]", 4000) + `}`,
		"deep nesting, one field": strings.Repeat(`{"a":`, 1500) + "1" + strings.Repeat("}", 1500),
		"two values":              `{` + T + `,"method":"pin","pin":"493027"}{}`,
		"trailing text":           `{` + T + `,"method":"pin","pin":"493027"}x`,
		"trailing zero byte":      `{` + T + `,"method":"pin","pin":"493027"}` + "\x00",
		"comment":                 `{` + T + `,"method":"pin",/**/"pin":"493027"}`,
		"trailing comma":          `{` + T + `,"method":"pin","pin":"493027",}`,
		"bad UTF-8":               `{` + T + `,"method":"pin","pin":"493027` + "\xff" + `"}`,
		"half a surrogate":        `{` + T + `,"method":"pin","pin":"493027\ud800"}`,
		"list around":             `[{` + T + `,"method":"pin","pin":"493027"}]`,
		"null":                    `null`,
		"empty":                   ``,
		"empty object":            `{}`,
		"8 KiB and one":           `{` + T + `,"method":"pin","pin":"493027"` + strings.Repeat(" ", 16<<10) + `}`,
		"utf-16":                  "\xff\xfe{\x00",
	}
	for name, body := range refused {
		a := c.signed("step", []byte(body))
		if a.status != 400 && !(a.status == 401 && a.code() == "LOGIN-EXPIRED") {
			t.Errorf("%s: %v", name, a)
		}
	}
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "", "application/json; charset=utf-7",
		"application/json, text/plain", "application/jsonp", "application/vnd.api+json"} {
		body := []byte(`{` + T + `,"method":"pin","pin":"493027"}`)
		if a := c.signed("step", body, header("Content-Type", ct)); a.status != 400 {
			t.Errorf("content type %q: %v", ct, a)
		}
	}
	if n := scan[int](s, `SELECT count(*) FROM shinkai_attempts WHERE kind = 'pin' AND tries > 0`); n != 0 {
		t.Errorf("a refused body was counted as a try")
	}
	// not refused, noted: harmless, but not "exactly this spelling"
	a := c.signed("step", []byte(`{"\u0074icket":"`+tk+`","method":"pin","pin":"493027","code":null}`))
	t.Logf("escaped key and a null value: %v (the only spelling that JSON calls the same)", a)
	s.noSession("odd bodies")

	// the first step
	var m map[string]any
	json.Unmarshal(c.firstBody("identifier_password", "ana@example.com", password), &m)
	first := func(change func(map[string]any)) answer {
		var x map[string]any
		b, _ := json.Marshal(m)
		json.Unmarshal(b, &x)
		change(x)
		b, _ = json.Marshal(x)
		return s.client().send("POST", "/v1/login", c.signFirst(b)) // signed by the device of the first body, after the change
	}
	plain, _ := json.Marshal(m)
	if a := s.client().send("POST", "/v1/login", c.signFirst(plain)); a.status != 202 || a.ticket() == "" {
		t.Errorf("control: signed again, unchanged: %v", a)
	}
	s.exec(`DELETE FROM shinkai_sessions`)
	// every part of the body is signed: changed after signing, each of these is refused
	for name, old := range map[string]string{"identifier": "ana@", "identifier with a space": `"ana@`, "password": password,
		"time": `"signed_at":"2`, "method": "identifier_password"} {
		changed := bytes.Replace(plain, []byte(old), []byte(old+"x"), 1)
		switch old {
		case "ana@":
			changed = bytes.Replace(plain, []byte(old), []byte("budi@"), 1)
		case `"ana@`:
			changed = bytes.Replace(plain, []byte(old), []byte(`" ana@`), 1)
		case `"signed_at":"2`:
			changed = bytes.Replace(plain, []byte(old), []byte(`"signed_at":"3`), 1)
		}
		a := s.client().send("POST", "/v1/login", changed, header("Device-Signature", firstSig(plain)))
		if bytes.Equal(changed, plain) || a.status != 400 && a.status != 403 {
			t.Errorf("first step, %s changed after signing: %v", name, a)
		}
	}
	dev := func(k string, v any) func(map[string]any) {
		return func(x map[string]any) { x["device"].(map[string]any)[k] = v }
	}
	for name, f := range map[string]func(map[string]any){
		"type changed":          dev("type", "web"),
		"type unknown":          dev("type", "admin"),
		"time without a zone":   dev("signed_at", time.Now().UTC().Format("2006-01-02T15:04:05")),
		"signature in the body": dev("signature", "x"),
		"no key":                dev("key", ""),
		"key of someone else":   dev("key", s.client().dev.PublicKey()),
		"key not on the curve":  dev("key", "BA"+strings.Repeat("A", 85)),
		"ip in the body":        func(x map[string]any) { x["ip"] = "1.1.1.1" },
		"IP in the body":        func(x map[string]any) { x["IP"] = "1.1.1.1" },
		"channel":               func(x map[string]any) { x["channel"] = "sms" },
		"locale":                func(x map[string]any) { x["locale"] = "../../etc" },
	} {
		if a := first(f); a.status != 400 && a.status != 403 {
			t.Errorf("first step, %s: %v", name, a)
		}
	}
	for _, d := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
		x := s.client()
		b, _ := json.Marshal(object{"method": "identifier_password", "identifier": "ana@example.com", "password": password,
			"device": x.dev.FirstStep("mobile", time.Now().Add(d))})
		a := x.send("POST", "/v1/login", x.signFirst(b))
		want(t, "signed "+d.String()+" away", a, 400, "LOGIN-VALIDATION")
	}
	x := s.client()
	b, _ := json.Marshal(object{"method": "identifier_password", "identifier": "ana@example.com\nmobile", "password": password,
		"device": x.dev.FirstStep("mobile", time.Now())})
	want(t, "line feed in the identifier", x.send("POST", "/v1/login", x.signFirst(b)), 400, "LOGIN-VALIDATION")
	want(t, "no signature", x.send("POST", "/v1/login", x.firstBody("identifier_password", "ana@example.com", password), func(r *http.Request) { r.Header.Del("Device-Signature") }), 400, "LOGIN-VALIDATION")
	s.noSession("changed first steps")
}

// The same request many times at once: one winner, one session.
func TestSameStepAtOnce(t *testing.T) {
	const n = 120
	s := newService(t, allSteps...)
	s.person("ana@example.com")
	secret, last := s.client().enrol("ana@example.com", pin)
	codes := recoveryCodes(last)
	if len(codes) != 10 {
		t.Fatalf("%d recovery codes", len(codes))
	}
	s.exec(`DELETE FROM shinkai_sessions`)
	s.exec(`DELETE FROM shinkai_devices`)
	once := func(what string, all []answer, ok int, sessions int) {
		t.Helper()
		got := tally(all)
		won := 0
		for _, a := range all {
			if a.status == ok {
				won++
			}
		}
		t.Logf("%s: %v", what, got)
		if live := s.liveSessions(nil); won != 1 || live != sessions {
			t.Errorf("%s: %d answers with %d, want 1; %d sessions, want %d", what, won, ok, live, sessions)
		}
		if n := scan[int](s, `SELECT count(*) FROM shinkai_logins`); sessions == 1 && n != 0 {
			t.Errorf("%s: %d running logins left", what, n)
		}
	}
	toMFA := func(c *client) string {
		a := c.password("ana@example.com", password)
		return c.call("step", a.ticket(), "pin", "pin", pin).ticket()
	}
	many := func(c *client, call string, kv ...string) []answer {
		return parallel(n, func(int) answer { x := *c; x.ip = nextIP(); return x.call(call, kv[0], kv[1], kv[2:]...) })
	}

	c := s.client()
	tk := c.password("ana@example.com", password).ticket()
	once("PIN", many(c, "step", tk, "pin", "pin", pin), 202, 0)
	s.exec(`DELETE FROM shinkai_logins`)
	s.exec(`DELETE FROM shinkai_attempts`)

	tk = toMFA(c)
	once("recovery code, finish", many(c, "step", tk, "recovery_code", "code", codes[0]), 200, 1)
	s.exec(`DELETE FROM shinkai_sessions`)
	s.exec(`DELETE FROM shinkai_devices`)
	s.exec(`DELETE FROM shinkai_attempts`)

	// one code in many logins
	var cs []*client
	var tks []string
	for range 20 {
		x := s.client()
		s.exec(`DELETE FROM shinkai_attempts`)
		cs, tks = append(cs, x), append(tks, toMFA(x))
	}
	s.exec(`DELETE FROM shinkai_attempts`)
	s.exec(`DELETE FROM shinkai_logins WHERE NOT 'pin' = ANY(done)`)
	all := parallel(20, func(i int) answer { return cs[i].call("step", tks[i], "recovery_code", "code", codes[1]) })
	if live := s.liveSessions(nil); live > 1 {
		t.Errorf("one recovery code, 20 logins: %d sessions", live)
	}
	t.Logf("one recovery code in 20 logins: %v", tally(all))
	s.exec(`DELETE FROM shinkai_sessions`)
	s.exec(`DELETE FROM shinkai_devices`)
	s.exec(`DELETE FROM shinkai_attempts`)
	code := totp(secret, time.Now())
	all = parallel(20, func(i int) answer { return cs[i].call("step", tks[i], "mfa_authenticator", "code", code) })
	if live := s.liveSessions(nil); live > 1 {
		t.Errorf("one authenticator code, 20 logins: %d sessions", live)
	}
	t.Logf("one authenticator code in 20 logins: %v", tally(all))
	s.exec(`DELETE FROM shinkai_sessions`)
	s.exec(`DELETE FROM shinkai_devices`)
	s.exec(`DELETE FROM shinkai_attempts`)
	s.exec(`DELETE FROM shinkai_logins`)

	// a code by message, while the same login asks for a new one
	s.later(25 * time.Hour)
	a := c.email("ana@example.com")
	mail := s.mail.code(t, "ana@example.com", 1)
	s.exec(`UPDATE shinkai_otp SET resend_at = now()`)
	all = parallel(n, func(i int) answer {
		x := *c
		x.ip = nextIP()
		if i%4 == 0 {
			return x.call("challenge", a.ticket(), "email_otp")
		}
		return x.call("step", a.ticket(), "email_otp", "code", mail)
	})
	won := 0
	for i, a := range all {
		if i%4 != 0 && a.status == 202 {
			won++
		}
	}
	t.Logf("code while a new one is asked: %v", tally(all))
	if won > 1 {
		t.Errorf("one code was accepted %d times", won)
	}
	s.noSession("code with a challenge at the same time")
}

// Two logins set the first PIN and the first authenticator at the same time: one wins.
func TestTwoSetupsAtOnce(t *testing.T) {
	s := newService(t, allSteps...)
	const n = 40
	id := s.person("ana@example.com")
	var cs []*client
	var tks []string
	for i := range n {
		c := s.client()
		a := c.password("ana@example.com", password)
		cs, tks = append(cs, c), append(tks, a.ticket())
		if i%5 == 0 {
			s.exec(`DELETE FROM shinkai_attempts`)
		}
	}
	all := parallel(n, func(i int) answer { return cs[i].call("step", tks[i], "pin", "pin", fmt.Sprintf("4930%02d", i+20)) })
	var win *client
	var tk string
	for i, a := range all {
		if a.status == 202 {
			if win != nil {
				t.Errorf("two logins set the first PIN")
			}
			win, tk = cs[i], a.ticket()
		}
	}
	t.Logf("first PIN: %v", tally(all))
	if win == nil {
		t.Fatal("nobody set the PIN")
	}
	if v := scan[int](s, `SELECT login_version FROM shinkai_accounts WHERE id=$1`, id); v != 2 {
		t.Errorf("login_version %d, want 2", v)
	}

	// the same login starts and finishes many setups at once
	sets := parallel(20, func(int) answer { x := *win; x.ip = nextIP(); return x.call("setup", tk, "mfa_authenticator") })
	t.Logf("setup: %v", tally(sets))
	s.exec(`DELETE FROM shinkai_attempts`)
	now := time.Now()
	got := parallel(20, func(i int) answer {
		x := *win
		x.ip = nextIP()
		return x.call("step", tk, "mfa_authenticator", "code", totp(sets[i].field("secret"), now))
	})
	t.Logf("finish: %v", tally(got))
	if n := tally(got)["500 LOGIN-FAILED"]; n > 0 {
		t.Errorf("FINDING %d requests that lost the race got 500, want 401 LOGIN-EXPIRED: it isn't our fault, and it logs an error", n)
	}
	if n := scan[int](s, `SELECT count(*) FROM shinkai_factors WHERE status='active'`); n > 1 {
		t.Errorf("%d active authenticators", n)
	}
	if a, l := scan[int](s, `SELECT count(*) FROM shinkai_factors WHERE status='active'`), s.liveSessions(nil); a != l {
		t.Errorf("%d authenticators but %d sessions", a, l)
	}
}

// notBusy repeats a first step that got no place for hashing: only for preparing a test.
func notBusy(f func() answer) (a answer) {
	for range 10 {
		if a = f(); a.status != 503 {
			return a
		}
	}
	return a
}

// Every account has a login that is one step before the end. At the same moment its password changes, it is suspended, or
// its MFA is reset. Afterwards no session may live.
func TestChangeDuringTheLastStep(t *testing.T) {
	const n = 60
	bump := `session_version = session_version + 1, login_version = login_version + 1`
	changes := map[string]func(*svc, uuid.UUID){
		"new password": func(s *svc, id uuid.UUID) {
			s.db.Exec(ctx, `WITH d AS (DELETE FROM shinkai_devices WHERE account_id = $1) UPDATE shinkai_accounts SET password_hash = NULL, `+bump+` WHERE id = $1`, id)
		},
		"suspended": func(s *svc, id uuid.UUID) {
			s.db.Exec(ctx, `UPDATE shinkai_accounts SET status = 'suspended', `+bump+` WHERE id = $1`, id)
		},
		"ResetMFA": func(s *svc, id uuid.UUID) {
			if err := s.pkg().Account.ResetMFA(ctx, id); err != nil {
				s.t.Error(err)
			}
		},
		"ResetPIN": func(s *svc, id uuid.UUID) {
			if err := s.pkg().Account.ResetPIN(ctx, id); err != nil {
				s.t.Error(err)
			}
		},
	}
	s := newService(t, append(allSteps, options(option("", "identifier_password", "pin")), object{"login": object{"min_answer_time": "100ms"}})...)
	sealed, saved := make([]uuid.UUID, n), make([][2]string, n)
	places := make(chan bool, 6) // the PIN is hashed too
	parallel(n, func(i int) bool {
		places <- true
		defer func() { <-places }()
		e := fmt.Sprintf("p%d@example.com", i)
		sealed[i] = s.person(e)
		c := s.client()
		want(t, "first PIN", c.call("step", notBusy(func() answer { return c.password(e, password) }).ticket(), "pin", "pin", pin), 200, "")
		s.db.QueryRow(ctx, `SELECT password_hash, pin_hash FROM shinkai_accounts WHERE id = $1`, sealed[i]).Scan(&saved[i][0], &saved[i][1])
		return true
	})
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			s.exec(`DELETE FROM shinkai_sessions`)
			s.exec(`DELETE FROM shinkai_attempts`)
			s.exec(`DELETE FROM shinkai_devices`)
			for i, id := range sealed {
				s.exec(`UPDATE shinkai_accounts SET status = 'active', password_hash = $2, pin_hash = $3 WHERE id = $1`, id, saved[i][0], saved[i][1])
			}
			cs, tks := make([]*client, n), make([]string, n)
			parallel(n, func(i int) bool {
				cs[i] = s.client()
				a := notBusy(func() answer { return cs[i].password(fmt.Sprintf("p%d@example.com", i), password) })
				if a.status != 202 {
					t.Errorf("first step: %v", a)
				}
				tks[i] = a.ticket()
				return true
			})
			all := parallel(2*n, func(i int) answer {
				if i >= n {
					time.Sleep(time.Duration(rand.IntN(220)) * time.Millisecond)
					change(s, sealed[i-n])
					return answer{}
				}
				return cs[i].call("step", tks[i], "pin", "pin", pin)
			})[:n]
			t.Logf("answers: %v", tally(all))
			if live := s.liveSessions(nil); live != 0 {
				t.Errorf("%d sessions live after the change", live)
			}
			got := parallel(n, func(i int) answer {
				if t := all[i].field("access_token"); t != "" {
					return cs[i].session(t)
				}
				return answer{status: 401}
			})
			for _, a := range got {
				if a.status == 200 {
					t.Errorf("an access token works after the change")
				}
			}
		})
	}
	t.Run("password only, 200 at once", func(t *testing.T) {
		s := newService(t, object{"session": object{"max_devices": object{"mobile": 100}}})
		parallel(n, func(i int) bool { sealed[i] = s.person(fmt.Sprintf("p%d@example.com", i)); return true })
		all := parallel(200, func(i int) answer {
			if i >= 180 {
				time.Sleep(time.Duration(rand.IntN(300)) * time.Millisecond)
				for k := i - 180; k < n; k += 20 {
					changes["new password"](s, sealed[k])
				}
				return answer{}
			}
			return s.client().password(fmt.Sprintf("p%d@example.com", i%n), password)
		})
		t.Logf("answers: %v", tally(all[:180]))
		if live := s.liveSessions(nil); live != 0 {
			t.Errorf("%d sessions live after the change", live)
		}
	})
}

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func testPIN(t *testing.T) {
	d := newDB(t, "pin")
	s := d.serve(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]}}`)
	steps := []string{"identifier_password", "pin"}

	check(t, "the ladder: 12 wrong PINs, then 24 hours; the session and a known device go on", "pin-and-mfa 1, pin-and-mfa 2, login 5", func(c *C) {
		// 3 seconds, so that the right PIN arrives during the wait on a slow machine too
		s := d.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"methods":{"pin":{"throttle":{"delays":["3s","3s","3s"]}}}}`)
		p := d.create(c)
		mine := newApp(c, s, "mobile")
		session := mine.enrol(p, mine.password(p))
		n := 0
		for range 3 {
			thief := newApp(c, s, "web")
			c.next("password", thief.password(p), "verify", "pin")
			for try := range 4 {
				n++
				what := fmt.Sprintf("wrong PIN %d", n)
				if try == 3 {
					c.want(what, thief.step("pin", wrong(p.pin)), 401, "PIN-LOCKED")
					c.want("the ended login", thief.step("pin", p.pin), 401, "LOGIN-EXPIRED")
					break
				}
				c.want(what, thief.step("pin", wrong(p.pin)), 401, "PIN-INVALID")
				if r := c.want("the right PIN during the wait", thief.step("pin", p.pin), 429, "PIN-RATE-LIMITED"); r.retry() < 1 || r.retry() > 3 {
					c.Errorf("%s: wait %d s, want 1 to 3", what, r.retry())
				}
				time.Sleep(3050 * time.Millisecond)
			}
		}
		thief := newApp(c, s, "web")
		c.next("password", thief.password(p), "verify", "pin")
		r := c.want("the right PIN after 12 wrong", thief.step("pin", p.pin), 429, "PIN-RATE-LIMITED")
		if r.retry() < 86000 || r.retry() > 86400 {
			c.Errorf("wait %d s, want 24 hours", r.retry())
		}
		if tries := d.one(c, `SELECT max(tries) FROM shinkai_attempts WHERE kind='pin'`); tries != 12 {
			c.Errorf("%d tries in the database", tries)
		}
		if d.sessions(c, p) != 1 {
			c.Errorf("%d sessions", d.sessions(c, p))
		}
		c.want("the session", mine.session(session.AccessToken), 200, "")
		c.next("password", mine.password(p), "verify", "pin")
		mine.signedIn(d, p, mine.step("pin", p.pin), 1, steps...)
		w.inbox.notice(c, p.email, "could not finish a login")
		c.want("control: the unknown device still waits", thief.step("pin", p.pin), 429, "PIN-RATE-LIMITED")
		if out, err := d.cli("", "account", "unlock", "--id", p.id.String()); err != nil {
			c.Fatalf("unlock: %v %s", err, out)
		}
		thief.signedIn(d, p, thief.step("pin", p.pin), 1, steps...)
		c.proved("4th, 8th, 12th end the login, then 429 for %d s; a new login doesn't clear the count; session 200, known device 200; mail step_blocked; after unlock 200", r.retry())
	})

	check(t, "40 different wrong PINs at once: one is checked", "login 4", func(c *C) {
		p := d.create(c)
		a := newApp(c, s, "mobile")
		a.enrol(p, a.password(p))
		b := newApp(c, s, "mobile")
		c.next("password", b.password(p), "verify", "pin")
		all := parallel(40, func(i int) *answer {
			x := *b
			pin := fmt.Sprintf("7%05d", i*1237)
			return x.step("pin", pin)
		})
		checked := 0
		for _, r := range all {
			if r.code() == "PIN-INVALID" {
				checked++
			}
		}
		_, _, text := good(all)
		if checked != 1 {
			c.Errorf("%d were checked: %s", checked, text)
		}
		c.proved("%s", text)
	})

	check(t, "what clears the count: a complete login, not an unfinished one", "", func(c *C) {
		s := d.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"mfa":{"mode":"required"}}`)
		p := d.create(c)
		a := newApp(c, s, "mobile")
		a.enrol(p, a.password(p))
		b := newApp(c, s, "mobile")
		// tries until the login ends, from a new device
		round := func(want int) {
			c.next("password", b.password(p), "verify", "pin")
			for i := range want {
				code := "PIN-INVALID"
				if i == want-1 {
					code = "PIN-LOCKED"
				}
				c.want(fmt.Sprintf("wrong PIN %d of %d", i+1, want), b.step("pin", wrong(p.pin)), 401, code)
				time.Sleep(1050 * time.Millisecond)
			}
		}
		c.next("password", b.password(p), "verify", "pin")
		c.want("wrong", b.step("pin", wrong(p.pin)), 401, "PIN-INVALID")
		time.Sleep(1050 * time.Millisecond)
		c.next("right, but not finished", b.step("pin", p.pin), "verify", "mfa_authenticator", "recovery_code")
		round(3) // the first wrong one still counts, the right one doesn't
		c.next("password", b.password(p), "verify", "pin")
		c.next("right", b.step("pin", p.pin), "verify", "mfa_authenticator", "recovery_code")
		b.signedIn(d, p, b.step("mfa_authenticator", p.app.code()), 2, "identifier_password", "pin", "mfa_authenticator")
		b = newApp(c, s, "mobile")
		round(4)
		c.proved("wrong, right and unfinished: 3 more wrong ones end the login; after a complete login it takes 4 again")
	})

	check(t, "a new PIN that is too simple is refused", "", func(c *C) {
		p := d.create(c, "email", "phone")
		a := newApp(c, s, "mobile")
		c.next("password", a.password(p), "setup", "pin")
		c.want("setup", a.setup("pin"), 204, "")
		own := p.phone[len(p.phone)-6:]
		for _, pin := range []string{"123456", "111111", "654321", "121212", own, "12345", "1234567"} {
			c.want("PIN of "+fmt.Sprint(len(pin))+" digits", a.step("pin", pin), 400, "PIN-VALIDATION")
		}
		if n := d.one(c, `SELECT count(*) FROM shinkai_accounts WHERE id=$1 AND pin_hash IS NOT NULL`, p.id) + d.sessions(c, p); n != 0 {
			c.Errorf("a PIN or session exists")
		}
		p.pin = newPIN()
		a.signedIn(d, p, a.step("pin", p.pin), 1, steps...)
		w.inbox.notice(c, p.email, "A PIN was set")
		c.proved("7 PINs 400 PIN-VALIDATION, also a part of the own phone number; a good one 200; mail pin_added")
	})
}

func testMFA(t *testing.T) {
	d := newDB(t, "mfa")
	const pinAndMFA = `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"mfa":{"mode":"required","confirm":"auto"}}`
	auto := d.serve(t, pinAndMFA)
	quick := d.serve(t, `{"mfa":{"mode":"required"}}`)
	optional := d.serve(t, `{"login":{"options":[{"steps":["identifier_password"]},{"steps":["email_otp"]}]}}`)
	count := func(c *C, p *person) int {
		return d.one(c, `SELECT (SELECT count(*) FROM shinkai_factors WHERE account_id=$1 AND status='active') + (SELECT count(*) FROM shinkai_accounts WHERE id=$1 AND pin_hash IS NOT NULL)`, p.id)
	}
	last := []string{"mfa_authenticator", "recovery_code"}

	confirm := func(c *C, p *person, method, to string) {
		a := newApp(c, auto, "web")
		c.next("password", a.password(p), "verify", method)
		for _, m := range []string{"pin", "mfa_authenticator"} {
			c.want("setup before the code: "+m, a.setup(m), 400, "LOGIN-VALIDATION")
			c.want("step before the code: "+m, a.step(m, "493027"), 400, "LOGIN-VALIDATION")
		}
		c.want("wrong code", a.step(method, "000000"), 401, "LOGIN-CODE-INVALID")
		if r := c.want("ask", a.challenge(method), 202, ""); r.Sent == nil || !*r.Sent {
			c.Fatalf("no code was sent")
		}
		code := w.inbox.take(c, to)
		if code.channel == "email" && !strings.Contains(code.subject, "confirm it's you") {
			c.Errorf("the mail says %q", code.subject)
		}
		c.next("code", a.step(method, code.code), "setup", "pin")
		c.want("authenticator before the PIN", a.setup("mfa_authenticator"), 400, "LOGIN-VALIDATION")
		c.want("setup pin", a.setup("pin"), 204, "")
		p.pin = newPIN()
		c.next("PIN", a.step("pin", p.pin), "setup", "mfa_authenticator")
		c.want("code without setup", a.step("mfa_authenticator", "493027"), 400, "LOGIN-VALIDATION")
		s1 := newAuthenticator(c, c.want("setup", a.setup("mfa_authenticator"), 202, "").Secret)
		p.app = newAuthenticator(c, c.want("setup again", a.setup("mfa_authenticator"), 202, "").Secret)
		c.want("code of the replaced secret", a.step("mfa_authenticator", s1.code()), 401, "MFA-INVALID")
		r := a.signedIn(d, p, a.step("mfa_authenticator", p.app.code()), 2, "identifier_password", method, "pin", "mfa_authenticator")
		if len(r.Recovery) != 10 {
			c.Errorf("%d recovery codes", len(r.Recovery))
		}
		p.recovery = r.Recovery
		if count(c, p) != 2 {
			c.Errorf("PIN and authenticator are not in the database")
		}
		b := newApp(c, auto, "mobile")
		c.next("next login", b.password(p), "verify", "pin")
		r2 := b.step("pin", p.pin)
		c.next("next login", r2, "verify", last...)
		if r3 := b.signedIn(d, p, b.step("mfa_authenticator", p.app.code()), 2, "identifier_password", "pin", "mfa_authenticator"); len(r3.Recovery) != 0 {
			c.Errorf("recovery codes are shown twice")
		}
	}

	check(t, "first login adds PIN and authenticator, confirmed by email", "pin-and-mfa 6, pin-and-mfa 8", func(c *C) {
		p := d.create(c, "email", "phone")
		confirm(c, p, "email_otp", p.email)
		w.inbox.notice(c, p.email, "A PIN was set")
		w.inbox.notice(c, p.email, "A second step was added")
		w.inbox.notice(c, p.email, "New device")
		c.proved("password → code by email → PIN → authenticator: 200, AAL2, 10 recovery codes once; setup before the code 400; mails pin_added, mfa_added, new_device at the second device")
	})
	check(t, "first login adds PIN and authenticator, confirmed by phone if there is no email", "pin-and-mfa 6", func(c *C) {
		p := d.create(c, "phone")
		confirm(c, p, "phone_otp", p.phone)
		c.proved("code by phone, then the same")
	})
	check(t, "an unverified email doesn't count as address to confirm", "account 5", func(c *C) {
		p := d.create(c, "-email", "phone")
		p.email, p.username = "", p.phone // log in with the phone
		confirm(c, p, "phone_otp", p.phone)
		c.proved("the code goes to the verified phone, nothing to the email")
	})
	check(t, "no verified address: the steps just done are enough", "", func(c *C) {
		p := d.create(c, "username")
		a := newApp(c, auto, "mobile")
		a.signedIn(d, p, a.enrol(p, c.next("password", a.password(p), "setup", "pin")), 2, "identifier_password", "pin", "mfa_authenticator")
		c.proved("setup without a code")
	})
	check(t, "confirm: login asks for no code", "", func(c *C) {
		p := d.create(c)
		a := newApp(c, quick, "mobile")
		a.signedIn(d, p, a.enrol(p, c.next("password", a.password(p), "setup", "mfa_authenticator")), 2, "identifier_password", "mfa_authenticator")
		c.proved("password → setup → 200")
	})

	check(t, "an address exists, but no code can be sent: refused, never skipped", "pin-and-mfa 6", func(c *C) {
		s := d.serve(c.T, `{"methods":{"email_otp":null},"mfa":{"mode":"required","confirm":"auto"}}`)
		p, q := d.create(c), d.create(c, "phone")
		c.want("only an email, codes only by phone", newApp(c, s, "mobile").password(p), 403, "LOGIN-STEP-UNAVAILABLE")
		c.next("control: with a phone", newApp(c, s, "mobile").password(q), "verify", "phone_otp")
		if d.sessions(c, p)+count(c, p) != 0 {
			c.Errorf("a session or method exists")
		}
		c.proved("403 LOGIN-STEP-UNAVAILABLE, no session, no method")
	})
	check(t, "the mail server refuses the code: setup stays closed", "pin-and-mfa 6", func(c *C) {
		p := d.create(c)
		w.inbox.refuse(p.email, true)
		a := newApp(c, auto, "mobile")
		c.next("password", a.password(p), "verify", "email_otp")
		c.want("ask", a.challenge("email_otp"), 202, "")
		for end := time.Now().Add(5 * time.Second); w.inbox.refusedTries(p.email) == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		}
		c.want("setup", a.setup("pin"), 400, "LOGIN-VALIDATION")
		c.want("step", a.step("pin", newPIN()), 400, "LOGIN-VALIDATION")
		if w.inbox.refusedTries(p.email) == 0 || count(c, p)+d.sessions(c, p) != 0 {
			c.Errorf("the mail server wasn't asked, or something was added")
		}
		c.proved("setup 400, no method, no session")
	})

	check(t, "two logins add an authenticator at once: one wins", "pin-and-mfa 7", func(c *C) {
		for range 5 {
			p := d.create(c)
			var apps [2]*app
			var codes [2]string
			for i := range apps {
				a := newApp(c, quick, "mobile")
				c.next("password", a.password(p), "setup", "mfa_authenticator")
				codes[i] = newAuthenticator(c, c.want("setup", a.setup("mfa_authenticator"), 202, "").Secret).code()
				apps[i] = a
			}
			all := parallel(2, func(i int) *answer { return apps[i].step("mfa_authenticator", codes[i]) })
			n, _, text := good(all)
			if n != 1 || count(c, p) != 1 || d.sessions(c, p) != 1 || !strings.Contains(text, "401 LOGIN-EXPIRED") {
				c.Fatalf("%s; %d methods, %d sessions", text, count(c, p), d.sessions(c, p))
			}
			if n := d.one(c, `SELECT count(*) FROM shinkai_recovery_codes WHERE account_id=$1`, p.id); n != 10 {
				c.Errorf("%d recovery codes", n)
			}
		}
		c.proved("5 times: one 200, one 401 LOGIN-EXPIRED; 1 method, 10 recovery codes, 1 session")
	})
	check(t, "two logins of one account can't finish each other's setup", "pin-and-mfa 7, login 7", func(c *C) {
		p := d.create(c)
		a, b := newApp(c, quick, "mobile"), newApp(c, quick, "mobile")
		c.next("a", a.password(p), "setup", "mfa_authenticator")
		c.next("b", b.password(p), "setup", "mfa_authenticator")
		x := newAuthenticator(c, c.want("a", a.setup("mfa_authenticator"), 202, "").Secret)
		c.want("b", b.setup("mfa_authenticator"), 202, "")
		c.want("code of a in b", b.step("mfa_authenticator", x.at(time.Now().Unix()/30)), 401, "MFA-INVALID")
		a.signedIn(d, p, a.step("mfa_authenticator", x.code()), 2, "identifier_password", "mfa_authenticator")
		c.proved("401 MFA-INVALID, control 200")
	})
	check(t, "setup is never offered to someone who has a method", "pin-and-mfa 8", func(c *C) {
		p := d.create(c)
		a := newApp(c, quick, "mobile")
		a.enrol(p, a.password(p))
		b := newApp(c, quick, "web")
		c.next("password", b.password(p), "verify", last...)
		c.want("setup", b.setup("mfa_authenticator"), 400, "LOGIN-VALIDATION")
		if count(c, p) != 1 {
			c.Errorf("%d methods", count(c, p))
		}
		c.proved("verify, not setup; asking for setup 400")
	})

	check(t, "whoever has MFA is asked on every way in", "", func(c *C) {
		p, q := d.create(c), d.create(c)
		a := newApp(c, quick, "mobile")
		a.enrol(p, a.password(p))
		b := newApp(c, optional, "mobile")
		c.next("password", b.password(p), "verify", last...)
		c.next("email", b.email(p), "verify", "email_otp")
		c.next("email code", b.step("email_otp", w.inbox.take(c, p.email).code), "verify", last...)
		b.signedIn(d, p, b.step("mfa_authenticator", p.app.code()), 1, "email_otp", "mfa_authenticator")
		b.signedIn(d, q, b.password(q), 1, "identifier_password")
		c.proved("optional: with a method it is asked after password and after email code; without one 200")
	})
	check(t, "mfa.mode off: not asked", "", func(c *C) {
		s := d.serve(c.T, `{"mfa":{"mode":"off"}}`)
		p := d.create(c)
		a := newApp(c, quick, "mobile")
		a.enrol(p, a.password(p))
		b := newApp(c, s, "mobile")
		b.signedIn(d, p, b.password(p), 1, "identifier_password")
		c.proved("200 with AAL1")
	})
	check(t, "the person's method was removed from the config: refused", "", func(c *C) {
		s := d.serve(c.T, `{"mfa":{"methods":[]},"methods":{"mfa_authenticator":null}}`)
		p, q := d.create(c), d.create(c)
		a := newApp(c, quick, "mobile")
		a.enrol(p, a.password(p))
		n := d.sessions(c, p)
		c.want("with a method", newApp(c, s, "mobile").password(p), 403, "LOGIN-STEP-UNAVAILABLE")
		c.want("wrong password looks as always", newApp(c, s, "mobile").passwordAs(p.email, "falsch"), 401, "LOGIN-INVALID")
		c.want("control: without a method", newApp(c, s, "mobile").password(q), 200, "")
		if d.sessions(c, p) != n {
			c.Errorf("a session exists")
		}
		acc, err := d.accounts()
		c.must(err)
		c.must(acc.ResetMFA(c.Context(), p.id))
		c.want("after Account.ResetMFA", newApp(c, s, "mobile").password(p), 200, "")
		c.proved("403 LOGIN-STEP-UNAVAILABLE; after Account.ResetMFA 200")
	})

	check(t, "an authenticator code works once, also in another login", "pin-and-mfa 3", func(c *C) {
		p := d.create(c)
		a, b := newApp(c, quick, "mobile"), newApp(c, quick, "web")
		a.enrol(p, a.password(p))
		c.next("a", a.password(p), "verify", last...)
		c.next("b", b.password(p), "verify", last...)
		code := p.app.code()
		apps := []*app{a, b}
		all := parallel(40, func(i int) *answer { x := *apps[i%2]; return x.step("mfa_authenticator", code) })
		n, _, text := good(all)
		if n != 1 {
			c.Fatalf("two logins, one code: %s", text)
		}
		x := newApp(c, quick, "mobile")
		c.next("later", x.password(p), "verify", last...)
		c.want("the same code later", x.step("mfa_authenticator", code), 401, "MFA-INVALID")
		x.signedIn(d, p, x.step("mfa_authenticator", p.app.code()), 2, "identifier_password", "mfa_authenticator")
		c.proved("2 logins × 20 at once: %s; later 401", text)
	})
	check(t, "a recovery code works once, also in another login, in any spelling", "pin-and-mfa 3", func(c *C) {
		p := d.create(c)
		a, b := newApp(c, quick, "mobile"), newApp(c, quick, "web")
		a.enrol(p, a.password(p))
		c.next("a", a.password(p), "verify", last...)
		c.next("b", b.password(p), "verify", last...)
		apps := []*app{a, b}
		all := parallel(40, func(i int) *answer { x := *apps[i%2]; return x.step("recovery_code", p.recovery[0]) })
		n, _, text := good(all)
		if used := d.one(c, `SELECT count(*) FROM shinkai_recovery_codes WHERE account_id=$1 AND used_at IS NOT NULL`, p.id); n != 1 || used != 1 {
			c.Fatalf("%s, %d used", text, used)
		}
		x := newApp(c, quick, "mobile")
		c.next("later", x.password(p), "verify", last...)
		c.want("the same code later", x.step("recovery_code", p.recovery[0]), 401, "MFA-INVALID")
		easy := secret(strings.ToLower(strings.ReplaceAll(p.recovery[1], "-", " ")))
		x.signedIn(d, p, x.step("recovery_code", easy), 2, "identifier_password", "recovery_code")
		w.inbox.notice(c, p.email, "A recovery code was used")
		c.proved("2 logins × 20 at once: %s; later 401; lower case with spaces 200; mail recovery_code_used", text)
	})
	check(t, "the ladder: 3 wrong authenticator codes wait, the 9th ends the login, the 27th waits 24 hours", "login 4", func(c *C) {
		// 3 seconds, so that the right code arrives during the wait on a slow machine too
		s := d.serve(c.T, `{"mfa":{"mode":"required"},"methods":{"mfa_authenticator":{"throttle":{"tries_per_delay":3,"delays":["3s","3s"]}}}}`)
		p := d.create(c)
		a := newApp(c, s, "mobile")
		a.enrol(p, a.password(p))
		right := func() string { return secret(p.app.at(time.Now().Unix() / 30)) } // never checked here, so not used up
		bad := func() string { return wrong(p.app.at(time.Now().Unix() / 30)) }
		n, text := 0, ""
		for range 3 {
			b := newApp(c, s, "web")
			c.next("password", b.password(p), "verify", last...)
			for round := range 3 {
				if n == 0 {
					n = 3
					if _, _, text = good(parallel(40, func(int) *answer { x := *b; return x.step("mfa_authenticator", bad()) })); text != "37× 429 MFA-RATE-LIMITED, 3× 401 MFA-INVALID" {
						c.Errorf("40 at once: %s", text)
					}
				} else {
					for i := range 3 {
						n++
						what := fmt.Sprintf("wrong code %d", n)
						if round == 2 && i == 2 {
							c.want(what, b.step("mfa_authenticator", bad()), 401, "MFA-LOCKED")
							c.want("the ended login", b.step("mfa_authenticator", right()), 401, "LOGIN-EXPIRED")
							break
						}
						if r := c.want(what, b.step("mfa_authenticator", bad()), 401, "MFA-INVALID"); i < 2 && r.retry() != 0 || i == 2 && r.retry() != 3 {
							c.Errorf("%s: retry_after %d", what, r.retry())
						}
					}
				}
				if round == 2 {
					break
				}
				if r := c.want("the right code during the wait", b.step("mfa_authenticator", right()), 429, "MFA-RATE-LIMITED"); r.retry() < 1 || r.retry() > 3 {
					c.Errorf("after %d: wait %d s, want 1 to 3", n, r.retry())
				}
				if n == 3 {
					x := newApp(c, s, "web")
					c.next("password", x.password(p), "verify", last...)
					c.want("a wrong recovery code", x.step("recovery_code", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA"), 401, "MFA-INVALID")
					x.signedIn(d, p, x.step("recovery_code", p.recovery[0]), 2, "identifier_password", "recovery_code")
				}
				time.Sleep(3050 * time.Millisecond)
				for _, m := range w.inbox.all(p.email, false) {
					if n == 6 && strings.Contains(m.subject, "could not finish a login") {
						c.Errorf("a notice before the login ended")
					}
				}
			}
		}
		b := newApp(c, s, "web")
		c.next("password", b.password(p), "verify", last...)
		r := c.want("the right code after 27 wrong", b.step("mfa_authenticator", right()), 429, "MFA-RATE-LIMITED")
		if r.retry() < 86000 || r.retry() > 86400 {
			c.Errorf("wait %d s, want 24 hours", r.retry())
		}
		if tries := d.one(c, `SELECT max(tries) FROM shinkai_attempts WHERE kind='mfa_authenticator'`); tries != 27 {
			c.Errorf("%d tries in the database", tries)
		}
		w.inbox.notice(c, p.email, "could not finish a login")
		c.next("known device", a.password(p), "verify", last...)
		a.signedIn(d, p, a.step("mfa_authenticator", p.app.code()), 2, "identifier_password", "mfa_authenticator")
		c.proved("40 at once: %s; 3rd and 6th of a login 401 with retry_after, the right code 429; recovery code 200 during the wait; 9th, 18th, 27th 401 MFA-LOCKED, then 429 for %d s; a new login doesn't clear the count; known device 200; mail step_blocked only for an ended login", text, r.retry())
	})

	// ---- time for existing users
	day := func(n int) string { return time.Now().UTC().AddDate(0, 0, n).Format(time.DateOnly) }
	grace := func(since string) string {
		return `{"mfa":{"mode":"required","migration":{"since":"` + since + `","grace_days":14,"grace_logins":3}}}`
	}
	older := func(c *C, p *person, days int) {
		d.arrange(c, `UPDATE shinkai_accounts SET created_at = now() - make_interval(days => $2) WHERE id=$1`, p.id, days)
	}
	check(t, "grace period: 3 logins without MFA, then setup", "", func(c *C) {
		s := d.serve(c.T, grace(day(-5)))
		p, q := d.create(c), d.create(c)
		older(c, p, 30)
		for left := 2; left >= 0; left-- {
			a := newApp(c, s, "mobile")
			r := a.signedIn(d, p, a.password(p), 1, "identifier_password")
			if r.MFASetup == nil || r.MFASetup.Left != left || r.MFASetup.Until.Format(time.DateOnly) != day(9) {
				c.Fatalf("mfa_setup is %+v, want %d logins left until %s", r.MFASetup, left, day(9))
			}
		}
		a := newApp(c, s, "mobile")
		a.enrol(p, c.next("the 4th login", a.password(p), "setup", "mfa_authenticator"))
		c.next("control: new account", newApp(c, s, "mobile").password(q), "setup", "mfa_authenticator")
		c.proved("logins_left 2, 1, 0, then 202 setup; a new account has no grace")
	})
	check(t, "grace period: 40 logins at once use it 3 times", "", func(c *C) {
		s := d.serve(c.T, grace(day(-5)))
		p := d.create(c)
		older(c, p, 30)
		n, _, text := good(parallel(40, func(int) *answer {
			r := newApp(c, s, "mobile").password(p)
			if r.status == 202 {
				r.err = fmt.Errorf("setup") // not signed in
			}
			return r
		}))
		if n != 3 {
			c.Errorf("%d logins without MFA: %s", n, text)
		}
		c.proved("%s", text)
	})
	check(t, "grace period: ends for everybody on the fixed date", "pin-and-mfa 9", func(c *C) {
		over, soon := d.serve(c.T, grace(day(-15))), d.serve(c.T, grace(day(-13)))
		for _, days := range []int{16, 400} {
			p := d.create(c)
			older(c, p, days)
			c.next(fmt.Sprintf("%d days old, never logged in", days), newApp(c, over, "mobile").password(p), "setup", "mfa_authenticator")
			c.want("control: one day before the end", newApp(c, soon, "mobile").password(p), 200, "")
		}
		c.proved("since 15 days ago: setup, also for an unused account; since 13 days ago: 200")
	})

	// ---- an email code as later step, and no email
	check(t, "without_email: skip and refuse", "login 1", func(c *C) {
		conf := `{"login":{"options":[{"steps":["identifier_password","email_otp"],"without_email":"%s"}]}}`
		skip, refuse := d.serve(c.T, fmt.Sprintf(conf, "skip")), d.serve(c.T, fmt.Sprintf(conf, "refuse"))
		byDefault := d.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","email_otp"]}]}}`)
		none, unproven, has := d.create(c, "phone"), d.create(c, "phone", "-email"), d.create(c)
		unproven.email = ""
		for name, p := range map[string]*person{"no email": none, "unverified email": unproven} {
			c.want(name+", refuse", newApp(c, refuse, "mobile").password(p), 403, "LOGIN-STEP-UNAVAILABLE")
			c.want(name+", default", newApp(c, byDefault, "mobile").password(p), 403, "LOGIN-STEP-UNAVAILABLE")
			c.want(name+", wrong password", newApp(c, refuse, "mobile").passwordAs(p.login(), "falsch"), 401, "LOGIN-INVALID")
			if d.sessions(c, p) != 0 {
				c.Errorf("%s: a session exists", name)
			}
			a := newApp(c, skip, "mobile")
			a.signedIn(d, p, a.password(p), 1, "identifier_password")
		}
		c.next("skip, but there is an email", newApp(c, skip, "mobile").password(has), "verify", "email_otp")
		c.proved("refuse and default 403 LOGIN-STEP-UNAVAILABLE, only after the right password; skip 200; with an email it is never skipped")
	})
}

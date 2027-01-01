package security

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

var showLog = object{"show": object{"log": true}}

// checked counts the guesses that were really compared, from the exact reasons in the log.
func (s *svc) checked(reason string) int { return strings.Count(s.log.String(), reason) }

func TestPasswordGuesses(t *testing.T) {
	s := newService(t, showLog, object{"methods": object{"identifier_password": object{"max_wait": "10s"}}})
	id := s.person("ana@example.com")
	const mark = `"reason":"wrong_password"`
	for _, tt := range []struct {
		after time.Duration
		total int
	}{{0, 10}, {9 * time.Minute, 10}, {61 * time.Second, 20}, {10 * time.Minute, 30}, {10 * time.Minute, 40}, {10 * time.Minute, 50}, {10*time.Minute + time.Second, 60},
		{23 * time.Hour, 60}, {time.Hour, 70}} {
		s.later(tt.after)
		all := parallel(150, func(int) answer { return s.client().password("ana@example.com", wrongPW) })
		if got := s.checked(mark); got != tt.total {
			t.Errorf("%v later: %d guesses checked, want %d; answers %v", tt.after, got, tt.total, tally(all))
		}
	}
	t.Logf("9 rounds of 150 at once over 2 days: %d checked", s.checked(mark))
	want(t, "right password during the block, new device", s.client().password("ana@example.com", password), 429, "LOGIN-RATE-LIMITED")
	if s.liveSessions(id) != 0 {
		t.Error("a session during the block")
	}
	want(t, "unknown address, control", s.client().password("nobody@example.com", wrongPW), 401, "LOGIN-INVALID")
}

func TestPINGuesses(t *testing.T) {
	s := newService(t, append(allSteps, showLog)...)
	id := s.person("ana@example.com")
	s.client().enrol("ana@example.com", pin)
	s.exec(`DELETE FROM shinkai_sessions`)
	const mark = `"reason":"wrong_pin"`
	days := 3
	if full {
		days = 30
	}
	// best timing for a thief with the password: many logins at once, a try as soon as one is allowed
	day := 0
	for now := time.Duration(0); now < time.Duration(days)*24*time.Hour; {
		c := s.client()
		a := c.password("ana@example.com", password)
		if a.status != 202 {
			t.Fatalf("first step: %v", a)
		}
		var next time.Duration
		for next == 0 {
			all := parallel(40, func(int) answer {
				x := *c
				x.ip = nextIP()
				return x.call("step", a.ticket(), "pin", "pin", "000000")
			})
			for _, g := range all {
				if g.code() == "PIN-LOCKED" {
					next = time.Second
				}
			}
			if next == 0 {
				again := c.call("step", a.ticket(), "pin", "pin", "000000")
				next = time.Duration(max(1, again.number("retry_after"))) * time.Second
				if again.code() != "PIN-RATE-LIMITED" {
					next = 0
					if again.code() == "PIN-LOCKED" || again.code() == "LOGIN-EXPIRED" {
						next = time.Second
					}
				}
			}
		}
		s.later(next)
		now += next
		if d := int(now / (24 * time.Hour)); d > day {
			day = d
			t.Logf("day %d: %d guesses in total", day, s.checked(mark))
		}
	}
	if got := s.checked(mark); got > 12*(day+1) {
		t.Errorf("%d PINs checked in %d days, want at most 12 a day", got, day)
	}
	if n := s.liveSessions(id); n != 0 {
		t.Errorf("%d sessions", n)
	}
}

// everyGuess asks for codes for days, as early as allowed, and uses up all tries of each.
func TestCodeGuesses(t *testing.T) {
	s := newService(t, append(codeFirst, showLog)...)
	s.person("ana@example.com")
	const mark = `"error":"wrong code"`
	perDay, before := []int{}, 0
	for range 3 {
		for now := time.Duration(0); now < 24*time.Hour; {
			c := s.client()
			a := c.email("ana@example.com")
			if a.status != 202 {
				t.Fatalf("%v", a)
			}
			sent := strings.Contains(string(a.body), `"sent":true`)
			wait := time.Duration(max(a.number("resend_after"), 1)) * time.Second
			if sent {
				n := s.checked(mark)
				parallel(40, func(int) answer {
					x := *c
					x.ip = nextIP()
					return x.call("step", a.ticket(), "email_otp", "code", "000000")
				})
				if d := s.checked(mark) - n; d > 5 {
					t.Errorf("%d guesses for one code", d)
				}
			}
			s.later(wait)
			now += wait
		}
		n := s.checked(mark)
		perDay, before = append(perDay, n-before), n
	}
	t.Logf("guesses a day: %v, mails: %d", perDay, len(s.mail.all("ana@example.com")))
	if perDay[0] > 58 || perDay[1] > 38 || perDay[2] > 38 {
		t.Errorf("guesses a day %v, the page on messages promises at most 58 on the first day and 38 after", perDay)
	}
	if n := len(s.mail.all("ana@example.com")); n > 3*28 {
		t.Errorf("%d mails in 3 days, want at most 28 a day", n)
	}
}

// A thief with the password has both sending places of the address: open and proven.
func TestCodeGuessesWithThePassword(t *testing.T) {
	s := newService(t, methods("email_otp"), options(option("", "identifier_password", "email_otp"), option("", "email_otp")), showLog)
	s.person("ana@example.com")
	const mark = `"error":"wrong code"`
	perDay, before := []int{}, 0
	for range 2 {
		for now := time.Duration(0); now < 24*time.Hour; {
			next := time.Hour
			for _, first := range []string{"email_otp", "identifier_password"} {
				c := s.client()
				var a, sent answer
				if first == "email_otp" {
					a = c.email("ana@example.com")
					sent = a
				} else {
					a = c.password("ana@example.com", password)
					sent = c.call("challenge", a.ticket(), "email_otp")
				}
				next = min(next, time.Duration(max(sent.number("resend_after"), 1))*time.Second)
				if !strings.Contains(string(sent.body), `"sent":true`) {
					continue
				}
				parallel(20, func(int) answer {
					x := *c
					x.ip = nextIP()
					return x.call("step", a.ticket(), "email_otp", "code", "000000")
				})
			}
			s.later(next)
			now += next
		}
		n := s.checked(mark)
		perDay, before = append(perDay, n-before), n
	}
	t.Logf("guesses a day: %v, mails %d", perDay, len(s.mail.all("ana@example.com")))
	if perDay[0] > 86 || perDay[1] > 66 {
		t.Errorf("FINDING guesses a day %v, the page on messages promises at most 86 on the first day and 66 after", perDay)
	}
}

// During a block of the address the first try of a new code is still checked, but only after a proven step.
// As a first step it would be a free guess for every stranger; and a locked method stays locked.
func TestFirstTryOfACodeSurvivesTheBlock(t *testing.T) {
	s := newService(t, methods("email_otp"), options(option("", "identifier_password", "email_otp"), option("", "email_otp")))
	s.person("ana@example.com")
	mails := 0
	block := func(until string) {
		s.exec(`INSERT INTO shinkai_attempts (kind, lookup_hash, tries, banned_until, reset_at)
			SELECT DISTINCT 'email_otp', lookup_hash, 10, ` + until + `, now() + interval '7 days' FROM shinkai_otp
			ON CONFLICT (kind, lookup_hash) DO UPDATE SET tries = 10, banned_until = excluded.banned_until`)
	}
	withPassword := func() (*client, answer, string) {
		s.exec(`DELETE FROM shinkai_devices`)
		s.exec(`DELETE FROM shinkai_sessions`)
		s.exec(`UPDATE shinkai_otp SET resend_at = now()`)
		c := s.client()
		a := c.password("ana@example.com", password)
		want(t, "code after the password", c.call("challenge", a.ticket(), "email_otp"), 202, "")
		mails++
		return c, a, s.mail.code(t, "ana@example.com", mails)
	}

	stranger := s.client()
	a := stranger.email("ana@example.com")
	mails++
	code := s.mail.code(t, "ana@example.com", mails)
	block(`now() + interval '1 day'`)
	want(t, "first step, right code, blocked", stranger.call("step", a.ticket(), "email_otp", "code", code), 429, "LOGIN-RATE-LIMITED")

	owner, a, code := withPassword()
	block(`now() + interval '1 day'`)
	all := parallel(40, func(int) answer {
		x := *owner
		x.ip = nextIP()
		return x.call("step", a.ticket(), "email_otp", "code", code)
	})
	if won := tally(all)["200 "]; won != 1 || s.liveSessions(nil) != 1 {
		t.Errorf("a fresh code after the password, during a block: %v", tally(all))
	}

	b, a, code := withPassword()
	block(`now() + interval '1 day'`)
	want(t, "first try wrong", b.call("step", a.ticket(), "email_otp", "code", notCode(code)), 401, "LOGIN-CODE-INVALID")
	want(t, "second try right, blocked", b.call("step", a.ticket(), "email_otp", "code", code), 429, "LOGIN-RATE-LIMITED")
	if n := scan[int](s, `SELECT max(tries) FROM shinkai_attempts WHERE kind = 'email_otp'`); n != 11 {
		t.Errorf("the wrong try during the block was not counted: tries %d, want 11", n)
	}

	c, a, code := withPassword()
	block(`'infinity'::timestamptz`)
	want(t, "locked, first try right", c.call("step", a.ticket(), "email_otp", "code", code), 429, "LOGIN-RATE-LIMITED")
}

func TestMFAGuesses(t *testing.T) {
	for _, m := range []string{"mfa_authenticator", "recovery_code"} {
		t.Run(m, func(t *testing.T) {
			s := newService(t, methods("mfa_authenticator"), confirmLogin, options(option("required", "identifier_password")), showLog)
			s.person("ana@example.com")
			_, last := s.client().enrol("ana@example.com", "")
			codes := recoveryCodes(last)
			s.exec(`DELETE FROM shinkai_sessions`)
			s.exec(`DELETE FROM shinkai_devices`)
			guess := "000000"
			if m == "recovery_code" {
				guess = "AAAAA-AAAAA-AAAAA-AAAAA-AAAAAA"
			}
			checked := func() (n int) {
				for _, code := range []string{"MFA-INVALID", "MFA-LOCKED"} {
					n += s.checked(`"method":"` + m + `","result":"` + code + `","reason":"wrong_code"`)
				}
				return n
			}
			type later struct {
				after time.Duration
				total int
			}
			ladder := []later{{0, 5}, {9 * time.Minute, 5}, {2 * time.Minute, 10}, {59 * time.Minute, 10}, {2 * time.Minute, 15}, {23 * time.Hour, 15}, {2 * time.Hour, 20}, {25 * time.Hour, 25}}
			if m == "mfa_authenticator" { // the 9th and 18th end one login without a wait: the other logins go on
				ladder = []later{{0, 3}, {5 * time.Second, 3}, {6 * time.Second, 6}, {11 * time.Second, 12}, {11 * time.Second, 15}, {11 * time.Second, 21}, {11 * time.Second, 24},
					{11 * time.Second, 27}, {23 * time.Hour, 27}, {2 * time.Hour, 30}, {25 * time.Hour, 33}}
			}
			for _, tt := range ladder {
				s.later(tt.after)
				cs, tks := make([]*client, 8), make([]string, 8)
				for i := range cs { // many logins of a thief who has the password
					cs[i] = s.client()
					a := cs[i].password("ana@example.com", password)
					if tks[i] = a.ticket(); a.status != 202 {
						t.Fatalf("first step %v", a)
					}
				}
				parallel(80, func(i int) answer {
					x := *cs[i%8]
					x.ip = nextIP()
					return x.call("step", tks[i%8], m, "code", guess)
				})
				if got := checked(); got != tt.total {
					t.Errorf("%v later: %d guesses checked, want %d", tt.after, got, tt.total)
				}
			}
			t.Logf("%d rounds of 80 at once: %d checked", len(ladder), checked())
			// each method has its own count
			if m == "mfa_authenticator" {
				c := s.client()
				a := c.password("ana@example.com", password)
				want(t, "recovery code while the authenticator is blocked", c.call("step", a.ticket(), "recovery_code", "code", codes[0]), 200, "")
			} else if s.liveSessions(nil) != 0 {
				t.Error("a session")
			}
		})
	}
}

// Does anything that a thief with the password can do take back wrong PIN or MFA tries, or the tries of the password?
func TestCountsCannotBeWashed(t *testing.T) {
	s := newService(t, append(allSteps, showLog)...)
	s.person("ana@example.com")
	s.client().enrol("ana@example.com", pin)
	s.exec(`DELETE FROM shinkai_sessions`)
	s.exec(`DELETE FROM shinkai_devices`)
	c := s.client()
	a := c.password("ana@example.com", password)
	c.call("step", a.ticket(), "pin", "pin", "000000") // 1 wrong PIN
	tries := func(kind string) int {
		return scan[int](s, `SELECT coalesce(max(tries), 0) FROM shinkai_attempts WHERE kind = $1`, kind)
	}
	for range 20 { // right passwords, unfinished logins
		if a := s.client().password("ana@example.com", password); a.status != 202 {
			t.Errorf("%v", a)
		}
	}
	if tries("pin") != 1 {
		t.Errorf("the PIN count is %d after new logins, want 1", tries("pin"))
	}
	for range 3 {
		s.client().password("ana@example.com", wrongPW)
	}
	before := tries("identifier_password")
	parallel(30, func(int) answer { return s.client().password("ana@example.com", password) })
	if got := tries("identifier_password"); got != before {
		t.Errorf("right passwords in unfinished logins changed the count of wrong ones: %d, before %d", got, before)
	}
	// a busy server gives tries back; it must not give back more than it took
	s.exec(`DELETE FROM shinkai_attempts`)
	all := parallel(200, func(i int) answer { return s.client().password(fmt.Sprintf("x%d@example.com", i), wrongPW) })
	n := tally(all)
	left := scan[int](s, `SELECT coalesce(sum(tries), 0) FROM shinkai_attempts WHERE kind = 'identifier_password'`)
	if left != n["401 LOGIN-INVALID"] {
		t.Errorf("answers %v, but %d tries are counted", n, left)
	}
	t.Logf("200 different addresses at once: %v, tries counted %d", n, left)
}

// Many codes for one address and for many.
func TestMailBombing(t *testing.T) {
	s := newService(t, codeFirst...)
	s.person("ana@example.com")
	// one IP asks for 1000 different addresses; then 200 IPs ask for one address, 5 times each
	c := s.client()
	all := parallel(400, func(i int) answer { return c.email(fmt.Sprintf("x%d@example.com", i)) })
	if n := tally(all); n["202 "] > 10 {
		t.Errorf("one IP got %v, want at most 10 codes a minute", n)
	}
	if n := scan[int](s, `SELECT count(*) FROM shinkai_otp`); n > 10 {
		t.Errorf("one IP made %d rows", n)
	}
	all = nil
	for range 5 {
		all = append(all, parallel(200, func(int) answer { return s.client().email("ana@example.com") })...)
	}
	time.Sleep(time.Second)
	rows := scan[int](s, `SELECT count(*) FROM shinkai_otp WHERE address IS NOT NULL`)
	if n := len(s.mail.all("ana@example.com")); n != 1 || rows != 1 {
		t.Errorf("1000 requests: %d mails, %d rows, want 1 and 1", n, rows)
	}
	t.Logf("1000 requests for one address: %v, running logins %d", tally(all), scan[int](s, `SELECT count(*) FROM shinkai_logins`))
}

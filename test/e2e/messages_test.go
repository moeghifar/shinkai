package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func testMessages(t *testing.T) {
	d := newDB(t, "messages")
	const fast = `"delivery":{"email":{"send_timeout":"5s"},"sms":{"send_timeout":"5s"},"whatsapp":{"send_timeout":"5s"},"queue":{"retry_after":["5s","5s"]}}`
	otp := `{"resend_after":["30s","60s"],"ttl":"1m","throttle":{"tries_per_delay":%d}}`
	conf := func(tries int) string {
		o := fmt.Sprintf(otp, tries)
		return `{"login":{"options":[{"steps":["identifier_password"]},{"steps":["email_otp"]},{"steps":["phone_otp"]}]},"methods":{"email_otp":` + o + `,"phone_otp":` + o + `},` + fast + `}`
	}
	s := d.serve(t, conf(100))
	sent := func(c *C, what string, r *answer, want bool, low, high int) {
		c.Helper()
		if r.status != 202 || r.Sent == nil || *r.Sent != want || r.ResendAfter < low || r.ResendAfter > high {
			c.Fatalf("%s: %v sent=%v resend_after=%d, want sent=%v and %d to %d", what, r, r.Sent, r.ResendAfter, want, low, high)
		}
	}
	places := func(c *C, to string) int { // the rows that belong to the address can't be found by it, so by their login
		return d.one(c, `SELECT coalesce(sum(day_sends),0) FROM shinkai_otp o WHERE o.ticket_hash IN (SELECT ticket_hash FROM shinkai_logins)
			AND lookup_hash = (SELECT lookup_hash FROM shinkai_identifiers i JOIN shinkai_accounts a ON a.id=i.account_id WHERE a.id=$1 AND i.field='email')`, to)
	}

	check(t, "2,000 requests at once: one message, known and unknown alike", "messages 1", func(c *C) {
		p, no := d.create(c), stranger()
		before := d.one(c, `SELECT count(*) FROM shinkai_otp`)
		var texts [2]string
		for i, x := range []*person{p, no} {
			ok, closed := 0, 0
			for range 10 {
				for _, r := range parallel(200, func(int) *answer { return newApp(c, s, "mobile").email(x) }) {
					switch {
					case r.status != 202 || r.Sent == nil:
						c.Fatalf("got %v", r)
					case *r.Sent:
						ok++
					default:
						closed++
					}
				}
			}
			texts[i] = fmt.Sprintf("%d× sent, %d× closed", ok, closed)
			if ok != 1 {
				c.Errorf("%s", texts[i])
			}
		}
		w.inbox.take(c, p.email)
		time.Sleep(time.Second)
		if n, m := len(w.inbox.all(p.email, true)), len(w.inbox.all(no.email, true)); n != 1 || m != 0 {
			c.Errorf("%d and %d messages", n, m)
		}
		if n := places(c, p.id.String()); n != 1 {
			c.Errorf("day_sends is %d", n)
		}
		if n := d.one(c, `SELECT count(*) FROM shinkai_otp`) - before; n < 2 {
			c.Errorf("%d new rows", n)
		}
		c.proved("known: %s, 1 mail; unknown: %s, 0 mails; answers all 202", texts[0], texts[1])
	})

	check(t, "send again: refused before resend_after, accepted after it", "messages 2, login 3", func(c *C) {
		p, no := d.create(c), stranger()
		start := time.Now()
		var apps [2]*app
		for i, x := range []*person{p, no} {
			apps[i] = newApp(c, s, "mobile")
			sent(c, "first", apps[i].email(x), true, 30, 30)
		}
		sentAt := time.Now()
		one := w.inbox.take(c, p.email).code
		time.Sleep(time.Until(start.Add(20 * time.Second))) // far enough before the 30 for a slow machine
		for _, a := range apps {
			sent(c, "after 20 s", a.challenge("email_otp"), false, 1, 15)
		}
		time.Sleep(time.Until(sentAt.Add(31 * time.Second)))
		for _, a := range apps {
			sent(c, "after 31 s", a.challenge("email_otp"), true, 60, 60)
			sent(c, "at once again", a.challenge("email_otp"), false, 45, 60)
		}
		two := w.inbox.take(c, p.email).code
		if one != two {
			c.want("the first code after the second", apps[0].step("email_otp", one), 401, "LOGIN-CODE-INVALID")
		}
		c.want("the second code", apps[0].step("email_otp", two), 200, "")
		if n := len(w.inbox.all(p.email, true)); n != 2 {
			c.Errorf("%d mails", n)
		}
		c.proved("20 s: sent false; 31 s: sent true, then 60 s; the same for an unknown address; the older code is dead; 2 mails")
	})

	check(t, "a code dies after 5 wrong tries, only for its login", "messages 3", func(c *C) {
		p := d.create(c, "email", "phone")
		a := newApp(c, s, "web")
		sent(c, "ask", a.first("phone_otp", p.phone, fields{"channel": "whatsapp", "locale": "id"}), true, 30, 30)
		got := w.inbox.take(c, p.phone)
		if got.channel != "whatsapp" {
			c.Errorf("came by %s", got.channel)
		}
		for range 5 {
			c.want("wrong", a.step("phone_otp", wrong(got.code)), 401, "LOGIN-CODE-INVALID")
		}
		c.want("the right one, too late", a.step("phone_otp", got.code), 401, "LOGIN-CODE-INVALID")
		b := newApp(c, s, "web")
		sent(c, "email", b.email(p), true, 30, 30)
		code := w.inbox.take(c, p.email).code
		for range 4 {
			c.want("wrong", b.step("email_otp", wrong(code)), 401, "LOGIN-CODE-INVALID")
		}
		c.want("control: right after 4 wrong", b.step("email_otp", code), 200, "")
		if d.sessions(c, p) != 1 {
			c.Errorf("%d sessions", d.sessions(c, p))
		}
		c.proved("401 after 5 wrong tries; control: 200 after 4")
	})

	check(t, "a code dies after ttl, a new one works", "messages 3", func(c *C) {
		p := d.create(c)
		a := newApp(c, s, "mobile")
		sent(c, "ask", a.email(p), true, 30, 30)
		code := w.inbox.take(c, p.email).code
		time.Sleep(61 * time.Second)
		c.want("after 61 s", a.step("email_otp", code), 401, "LOGIN-CODE-INVALID")
		sent(c, "again", a.challenge("email_otp"), true, 60, 60)
		c.want("control: a new code", a.step("email_otp", w.inbox.take(c, p.email).code), 200, "")
		c.proved("401 after 61 s with ttl 1 minute; a new code 200")
	})

	check(t, "a stranger uses up the tries: after the password the code of the owner still works once", "messages 4", func(c *C) {
		both := d.serve(c.T, strings.Replace(conf(5), `{"steps":["identifier_password"]}`, `{"steps":["identifier_password","email_otp"]}`, 1))
		p, q := d.create(c), d.create(c)
		for _, x := range []*person{p, q} {
			evil := newApp(c, both, "mobile")
			sent(c, "stranger", evil.email(x), true, 30, 30)
			code := w.inbox.take(c, x.email).code
			for range 5 {
				c.want("wrong", evil.step("email_otp", wrong(code)), 401, "LOGIN-CODE-INVALID")
			}
		}
		if n := d.one(c, `SELECT count(*) FROM shinkai_attempts a JOIN shinkai_identifiers i USING (lookup_hash) WHERE a.kind='email_otp' AND banned_until > now() AND i.account_id = ANY($1)`, []string{p.id.String(), q.id.String()}); n != 2 {
			c.Fatalf("%d of 2 addresses are blocked", n)
		}
		time.Sleep(31 * time.Second)
		a, b, evil := newApp(c, both, "mobile"), newApp(c, both, "mobile"), newApp(c, both, "mobile")
		// a code as the first step is no exception: else every new code would be a free guess for a stranger
		sent(c, "stranger again", evil.email(p), true, 60, 60)
		code := w.inbox.take(c, p.email).code
		c.want("first step, right code, first try", evil.step("email_otp", code), 429, "LOGIN-RATE-LIMITED")
		c.want("password of the owner", a.password(p), 202, "")
		sent(c, "owner", a.challenge("email_otp"), true, 30, 30)
		a.signedIn(d, p, a.step("email_otp", w.inbox.take(c, p.email).code), 1, "identifier_password", "email_otp")
		// control: the block is real, only the first try passes it
		c.want("password of the control", b.password(q), 202, "")
		sent(c, "owner of the control", b.challenge("email_otp"), true, 30, 30)
		code = w.inbox.take(c, q.email).code
		c.want("wrong first try", b.step("email_otp", wrong(code)), 401, "LOGIN-CODE-INVALID")
		r := c.want("right second try", b.step("email_otp", code), 429, "LOGIN-RATE-LIMITED")
		c.proved("the address is blocked (banned_until); a code as first step 429 even at its first try; after the password the first try of the owner 200; control: a second try 429 for %d s", r.retry())
	})

	check(t, "the waits of a stranger don't show whether the owner logs in", "messages 5", func(c *C) {
		p, q, no := d.create(c), d.create(c), stranger()
		a := newApp(c, s, "mobile")
		sent(c, "owner", a.email(p), true, 30, 30)
		for _, x := range []*person{q, no} {
			sent(c, "stranger", newApp(c, s, "mobile").email(x), true, 30, 30)
		}
		start := time.Now()
		a.signedIn(d, p, a.step("email_otp", w.inbox.take(c, p.email).code), 1, "email_otp")
		// the owner logs in once more from the known device, in the other place
		b := a.again()
		sent(c, "owner, known device", b.email(p), true, 30, 30)
		b.signedIn(d, p, b.step("email_otp", w.inbox.take(c, p.email).code), 1, "email_otp")
		for i := range 2 {
			if i == 1 {
				time.Sleep(time.Until(start.Add(32 * time.Second)))
			}
			for name, x := range map[string]*person{"logged in": p, "did not": q, "unknown": no} {
				r := newApp(c, s, "mobile").email(x)
				if i == 0 {
					sent(c, name, r, false, 1, 30)
				} else {
					sent(c, name, r, true, 60, 60)
				}
			}
		}
		c.proved("sent false, then sent true with 60 s for all three: the owner logged in twice, did not, has no account")
	})

	check(t, "30 new devices at once: one notice that says how many", "messages 7", func(c *C) {
		// Its own database: servers with one database share the queue. And enough tries for a slow machine, where some logins
		// are LOGIN-BUSY: the mail is given up after the last try.
		d := newDB(c.T, "burst")
		s := d.serve(c.T, `{"methods":{"email_otp":null,"phone_otp":null},"delivery":{"queue":{"retry_after":["10s","10s","10s","10s","10s","10s","10s","10s","10s","10s"]}}}`)
		p := d.create(c)
		a := newApp(c, s, "mobile")
		a.signedIn(d, p, a.password(p), 1, "identifier_password")
		w.inbox.refuse(p.email, true) // so that no mail leaves before all happened
		n, _, text := good(parallel(30, func(int) *answer { return newApp(c, s, "web").password(p) }))
		// A mail says how many events there were when its sending began: wait until no try from before the last one runs.
		for end := time.Now().Add(10 * time.Second); time.Now().Before(end) && d.one(c,
			`SELECT count(*) FROM shinkai_notices WHERE account_id=$1 AND name='new_device' AND events=$2 AND status='waiting'`, p.id, n) != 1; time.Sleep(20 * time.Millisecond) {
		}
		w.inbox.refuse(p.email, false)
		m := w.inbox.notice(c, p.email, "New device")
		if n < 2 || !strings.Contains(m.text, fmt.Sprintf("first of %d times", n)) {
			c.Errorf("%s; the mail says: %s", text, m.text)
		}
		time.Sleep(2 * time.Second)
		if n := len(w.inbox.all(p.email, false)); n != 1 {
			c.Errorf("%d notices", n)
		}
		c.proved("%s, 1 mail with \"first of %d times\"; before, the mail server refused %d times", text, n, w.inbox.refusedTries(p.email))
	})

	check(t, "a mail server that is down never undoes a change or stops a login", "messages 8", func(c *C) {
		pin := d.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},`+fast+`}`)
		p := d.create(c)
		w.inbox.refuse(p.email, true)
		a := newApp(c, pin, "mobile")
		a.signedIn(d, p, a.enrol(p, a.password(p)), 1, "identifier_password", "pin")
		for end := time.Now().Add(5 * time.Second); w.inbox.refusedTries(p.email) == 0 && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		}
		if d.one(c, `SELECT count(*) FROM shinkai_accounts WHERE id=$1 AND pin_hash IS NOT NULL`, p.id) != 1 || w.inbox.refusedTries(p.email) == 0 {
			c.Errorf("the PIN is gone, or the mail server wasn't asked")
		}
		w.inbox.refuse(p.email, false)
		w.inbox.notice(c, p.email, "A PIN was set")
		c.proved("200 and the PIN stays while the mail server refuses; the notice arrives later")
	})

	check(t, "line breaks and strange languages in the request", "messages 10", func(c *C) {
		p := d.create(c)
		for _, id := range []string{p.email + "\r\nBcc: other@example.com", p.email + "\nX: y", "a@example.com,b@example.com", "<" + p.email + ">", "a\"@example.com", "a@example.com\x00"} {
			c.want("identifier", newApp(c, s, "mobile").first("email_otp", id, nil), 400, "LOGIN-VALIDATION")
		}
		a := newApp(c, s, "mobile")
		sent(c, "strange language", a.first("email_otp", p.email, fields{"locale": "../../etc/passwd\r\nX: y"}), true, 30, 30)
		if m := w.inbox.take(c, p.email); m.subject != "Your code to log in to Tokoku" {
			c.Errorf("subject %q", m.subject)
		}
		q := d.create(c)
		sent(c, "Indonesian", newApp(c, s, "mobile").first("email_otp", q.email, fields{"locale": "id"}), true, 30, 30)
		if m := w.inbox.take(c, q.email); m.subject != "Kode untuk masuk ke Tokoku" {
			c.Errorf("subject %q", m.subject)
		}
		c.proved("6 identifiers with line breaks or two addresses 400; an unknown language gives the default; id gives Indonesian")
	})

	check(t, "no encryption, a redirect of the provider: nothing is sent", "messages 11", func(c *C) {
		x := newDB(c.T, "plain")
		l, err := serveSMTP(w.inbox, nil) // it doesn't offer STARTTLS
		c.must(err)
		defer l.Close()
		s := x.serve(c.T, fmt.Sprintf(`{"login":{"options":[{"steps":["email_otp"]},{"steps":["phone_otp"]}]},"methods":{"phone_otp":{"channels":["sms"]}},
			"delivery":{"email":{"port":%s},"sms":{"url":"API/moved"},"queue":{"retry_after":["1s"]}}}`, l.Addr().String()[len("127.0.0.1:"):]))
		p := x.create(c, "email", "phone")
		sent(c, "email", newApp(c, s, "mobile").email(p), true, 70, 70)
		sent(c, "sms", newApp(c, s, "mobile").first("phone_otp", p.phone, fields{"channel": "sms"}), true, 70, 70)
		for end := time.Now().Add(10 * time.Second); x.one(c, `SELECT count(*) FROM shinkai_otp WHERE status='failed'`) < 2 && time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		}
		got := x.text(c, `SELECT string_agg(channel || ' ' || status || ' ' || coalesce(last_error,'-'), ', ' ORDER BY channel) FROM shinkai_otp`)
		if got != "email failed tls, sms failed refused" || len(w.inbox.all(p.email, true))+len(w.inbox.all(p.phone, true)) != 0 {
			c.Errorf("%s", got)
		}
		for name, conf := range map[string][2]string{
			"tls none": {`{"delivery":{"email":{"tls":"none"}}}`, "delivery.email: tls"}, "http address": {`{"delivery":{"sms":{"url":"http://localhost/sms"}}}`, "delivery.sms: url"}} {
			if out := x.refused(c, conf[0]); !strings.Contains(out, conf[1]) {
				c.Errorf("%s: the error doesn't name %s: %s", name, conf[1], out)
			}
		}
		c.proved("shinkai_otp: %s; no message arrived; tls none and http are refused at start", got)
	})
}

func testSessions(t *testing.T) {
	d := newDB(t, "sessions")
	s := d.serve(t, `{"mfa":{"mode":"required"}}`)
	short := d.serve(t, `{"session":{"access_ttl":"1m","aal2_max_age":"1m"}}`)
	aging := d.serve(t, `{"session":{"aal2_max_age":"1m"}}`)
	two := d.serve(t, `{"session":{"max_devices":{"web":2,"mobile":3}}}`)
	one := d.serve(t, `{}`)

	check(t, "unknown, expired, replaced and ended tokens: the same answer", "session 1", func(c *C) {
		p, q, r := d.create(c), d.create(c), d.create(c)
		start := newApp(c, short, "mobile")
		dead := map[string]string{"expired": c.want("login", start.password(p), 200, "").AccessToken, "unknown": strings.Repeat("A", 43), "malformed": "x", "empty": ""}
		a, b := newApp(c, one, "mobile"), newApp(c, one, "mobile")
		dead["replaced"] = c.want("first device", a.password(q), 200, "").AccessToken
		alive := c.want("second device", b.password(q), 200, "")
		dead["refresh token as access token"] = alive.RefreshToken
		dead["ended"] = c.want("login", a.password(r), 200, "").AccessToken
		acc, err := d.accounts()
		c.must(err)
		c.must(acc.ResetMFA(c.Context(), r.id))
		out := newApp(c, one, "mobile")
		gone := c.want("login", out.password(d.create(c)), 200, "")
		c.want("logout", out.logout(gone.AccessToken, ""), 204, "")
		dead["signed out"], dead["refresh token of a signed-out session"] = gone.AccessToken, gone.RefreshToken
		fresh := c.want("login", out.password(d.create(c)), 200, "")
		c.want("refresh", out.refresh(fresh), 200, "")
		dead["before the refresh"] = fresh.AccessToken
		c.want("control: before the end", start.session(dead["expired"]), 200, "")
		time.Sleep(61 * time.Second)
		got := map[string]string{}
		for name, token := range dead {
			got[c.want(name, a.session(token), 401, "SESSION-INVALID").same()] = name
			got[c.want(name+" as cookie", newApp(c, one, "web").session(token), 401, "SESSION-INVALID").same()] = name
		}
		got[c.want("cookie and bearer", a.send("GET", "/session", nil, map[string]string{"Cookie": "__Host-shinkai=" + alive.AccessToken, "Authorization": "Bearer " + alive.AccessToken}), 401, "SESSION-INVALID").same()] = "both"
		got[c.want("no token", a.send("GET", "/session", nil, nil), 401, "SESSION-INVALID").same()] = "none"
		if len(got) != 1 {
			c.Errorf("%d different answers", len(got))
		}
		c.want("control: living token", b.session(alive.AccessToken), 200, "")
		c.proved("%d kinds of dead tokens, one answer; controls 200", len(dead)+2)
	})
	check(t, "AAL2 older than aal2_max_age is shown as 1", "session 5", func(c *C) {
		p := d.create(c)
		a := newApp(c, s, "mobile")
		a.enrol(p, a.password(p))
		b := newApp(c, aging, "mobile")
		c.next("password", b.password(p), "verify", "mfa_authenticator", "recovery_code")
		r := b.signedIn(d, p, b.step("mfa_authenticator", p.app.code()), 2, pw, "mfa_authenticator")
		time.Sleep(61 * time.Second)
		if x := c.want("later", b.session(r.AccessToken), 200, ""); x.AAL != 1 {
			c.Errorf("AAL%d after 61 s", x.AAL)
		}
		if x := c.want("control", newAppLike(b, one).session(r.AccessToken), 200, ""); x.AAL != 2 {
			c.Errorf("control: AAL%d", x.AAL)
		}
		c.proved("AAL2, after 61 s AAL1, still signed in; control with 24 hours: AAL2")
	})
	check(t, "40 devices at once never get more places than allowed", "session 3, login 2", func(c *C) {
		p := d.create(c)
		all := parallel(40, func(i int) *answer { return newApp(c, two, []string{"web", "mobile"}[i%2]).password(p) })
		n, _, text := good(all)
		alive := map[string]int{}
		for i, r := range all {
			kind := []string{"web", "mobile"}[i%2]
			if r.status == 200 && newApp(c, two, kind).session(r.AccessToken).status == 200 {
				alive[kind]++
			}
		}
		// a slow machine answers some with LOGIN-BUSY; the places are the proof
		busy := 0
		for _, r := range all {
			if r.code() == "LOGIN-BUSY" {
				busy++
			}
		}
		if n+busy != 40 || n < 10 || alive["web"] != 2 || alive["mobile"] != 3 || d.sessions(c, p) != 5 {
			c.Errorf("%s, alive %v, %d rows", text, alive, d.sessions(c, p))
		}
		lower := 0
		for i, r := range all {
			if newApp(c, one, []string{"web", "mobile"}[i%2]).session(r.AccessToken).status == 200 {
				lower++
			}
		}
		if lower != 2 {
			c.Errorf("a lower limit leaves %d sessions", lower)
		}
		c.proved("%s; 2 web and 3 mobile tokens live, 5 rows; a server with limit 1 accepts 2 of them", text)
	})
	check(t, "web and mobile have own places, the same device takes its own again", "session 3", func(c *C) {
		p := d.create(c)
		web, phone := newApp(c, one, "web"), newApp(c, one, "mobile")
		x, y := c.want("web", web.password(p), 200, ""), c.want("mobile", phone.password(p), 200, "")
		c.want("web", web.session(x.AccessToken), 200, "")
		c.want("mobile", phone.session(y.AccessToken), 200, "")
		z := c.want("web again", web.password(p), 200, "")
		c.want("old web", web.session(x.AccessToken), 401, "SESSION-INVALID")
		c.want("new web", web.session(z.AccessToken), 200, "")
		c.want("mobile", phone.session(y.AccessToken), 200, "")
		c.proved("both live; a new web login replaces only the web session")
	})
	check(t, "suspended: the session ends at once", "session 2", func(c *C) {
		p := d.create(c)
		a := newApp(c, one, "mobile")
		r := c.want("login", a.password(p), 200, "")
		d.arrange(c, `UPDATE shinkai_accounts SET status='suspended', status_until=now()+interval '2 seconds' WHERE id=$1`, p.id)
		c.want("only the status changed", a.session(r.AccessToken), 401, "SESSION-INVALID")
		c.want("refresh", a.refresh(r), 401, "SESSION-INVALID")
		c.want("login", a.password(p), 401, "LOGIN-INVALID")
		time.Sleep(2100 * time.Millisecond)
		c.want("the old session after the suspension", a.session(r.AccessToken), 401, "SESSION-INVALID")
		c.want("the old refresh token after the suspension", a.refresh(r), 401, "SESSION-INVALID")
		if n := d.sessions(c, p); n != 0 {
			c.Errorf("%d sessions are kept for later", n)
		}
		c.want("control: the suspension is over", a.password(p), 200, "")
		c.proved("session 401, refresh 401, login 401; after status_until the old tokens stay dead and a new login gives 200")
	})
}

// newAppLike is the same device at another server.
func newAppLike(a *app, s *server) *app { b := a.again(); b.s = s; return b }

func testAccounts(t *testing.T) {
	d := newDB(t, "accounts")
	s := d.serve(t, `{}`)

	check(t, "one email created many times: only one account can verify it", "account 1", func(c *C) {
		email := secret("sama" + digits(10) + "@example.com")
		people := make([]*person, 6)
		out := make([]error, 6)
		run := func(f func(i int)) {
			parallel(len(people), func(i int) *answer { f(i); return &answer{} })
		}
		run(func(i int) {
			p := &person{email: email, password: secret("sandi sama " + digits(12))}
			var id string
			id, out[i] = d.cli(p.password, "account", "create", "--data", `{"email":"`+email+`"}`)
			p.username, people[i] = id, p
		})
		for i, err := range out {
			if err != nil {
				c.Fatalf("create %d: %v", i, err)
			}
			c.want("before verify", newApp(c, s, "mobile").passwordAs(email, people[i].password), 401, "LOGIN-INVALID")
		}
		run(func(i int) {
			_, out[i] = d.cli("", "account", "verify", "--id", people[i].username, "--field", "email")
		})
		won := 0
		for i, err := range out {
			want, code := 401, "LOGIN-INVALID"
			if err == nil {
				won++
				want, code = 200, ""
			}
			c.want("login", newApp(c, s, "mobile").passwordAs(email, people[i].password), want, code)
		}
		if won != 1 {
			c.Errorf("%d accounts verified the same email", won)
		}
		c.proved("6 accounts, none can log in; 6× verify at once: 1 works; only its password logs in")
	})
	check(t, "weak passwords are refused with the reason, never shown", "account 2", func(c *C) {
		n := 0
		for pw, want := range map[string]string{"terlalu pendek": "15 characters", "passwordpassword": "too common", "aaaaaaaaaaaaaaaaaa": "pattern", "orang.kuat@example.com": "own data",
			strings.Repeat("panjang sekali ", 18): "256 bytes"} {
			out, err := d.cli(pw, "account", "create", "--data", `{"email":"orang.kuat@example.com"}`, "--verified", "email")
			if err == nil || !strings.Contains(out, want) {
				c.Errorf("password with %d characters: %v, the reason %q is missing in: %s", len(pw), err, want, out)
			}
			if strings.Contains(out, pw) {
				c.Errorf("the password is in the output")
			}
			n++
		}
		out, err := d.cli("", "account", "create", "--data", `{"email":"orang.kuat@example.com"}`, "--password", "x")
		if err == nil {
			c.Errorf("a password as argument is accepted: %s", out)
		}
		c.proved("%d weak passwords refused with their reason; a password as argument is refused", n)
	})
	check(t, "values that don't fit the schema", "", func(c *C) {
		for data, bad := range map[string]string{`{"email":"no address"}`: "no address", `{"nik":"123"}`: "", `[]`: "", `{"username":"Ä"}`: "Ä", `{}`: ""} {
			out, err := d.cli("sandi yang cukup panjang", "account", "create", "--data", data)
			if err == nil || bad != "" && strings.Contains(out, bad) {
				c.Errorf("%s: %v %s", data, err, out)
			}
		}
		c.proved("5 refused, the value isn't repeated")
	})
	check(t, "an unverified email or phone never logs in", "account 5", func(c *C) {
		p := d.create(c, "-email", "-phone")
		for _, id := range []string{p.email, p.phone} {
			c.want("before", newApp(c, s, "mobile").passwordAs(id, p.password), 401, "LOGIN-INVALID")
		}
		if out, err := d.cli("", "account", "verify", "--id", p.id.String(), "--field", "phone"); err != nil {
			c.Fatalf("verify: %v %s", err, out)
		}
		c.want("the phone after verify", newApp(c, s, "mobile").passwordAs(p.phone, p.password), 200, "")
		c.want("the email", newApp(c, s, "mobile").passwordAs(p.email, p.password), 401, "LOGIN-INVALID")
		c.proved("401 for both; after `account verify` of the phone 200 with it, still 401 with the email")
	})
	check(t, "an encrypted value copied to another person can't be opened", "account 4", func(c *C) {
		evil, victim := d.create(c), d.create(c)
		old := d.text(c, `SELECT password_hash FROM shinkai_accounts WHERE id=$1`, victim.id)
		d.arrange(c, `UPDATE shinkai_accounts SET password_hash=(SELECT password_hash FROM shinkai_accounts WHERE id=$1) WHERE id=$2`, evil.id, victim.id)
		c.want("password of the other", newApp(c, s, "mobile").passwordAs(victim.email, evil.password), 500, "LOGIN-FAILED")
		if d.sessions(c, victim) != 0 {
			c.Errorf("a session exists")
		}
		d.arrange(c, `UPDATE shinkai_accounts SET password_hash=$2 WHERE id=$1`, victim.id, old)
		c.want("control", newApp(c, s, "mobile").password(victim), 200, "")
		c.proved("copied password hash: 500, no session; put back: 200")
	})
}

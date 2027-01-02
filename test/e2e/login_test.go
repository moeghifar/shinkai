package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// strict has the default limits of wrong tries and requests. Only the answers come faster.
const strict = `"methods":{"identifier_password":{"throttle":{"tries_per_delay":10}}},
	"rate_limit":{"login_per_ip":"100/1m","login_failures_per_ip":"50/10m","login_per_ip_and_identifier":"3/1m","codes_per_ip":"10/1m"}`

func testLogin(t *testing.T) {
	d := newDB(t, "login")
	loose := d.serve(t, `{"login":{"options":[{"steps":["identifier_password"]},{"steps":["email_otp"]},{"steps":["phone_otp"]}]}}`)
	limits := d.serve(t, `{`+strict+`}`)
	pin := d.serve(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]}}`)
	all := d.serve(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"mfa":{"mode":"required"}}`)
	full := `{"login":{"options":[{"steps":["identifier_password","email_otp"]},{"steps":["email_otp","pin"]}]}}`
	codes := d.serve(t, full)

	check(t, "GET /login/options is the same for everybody", "login 14", func(c *C) {
		a := newApp(c, loose, "web").send("GET", "/login/options", nil, nil)
		c.want("options", a, 200, "")
		want := `{"first_steps":["identifier_password","email_otp","phone_otp"],"identifiers":["email","phone","username"],"phone_channels":["whatsapp","sms"]}`
		if string(a.body) != want {
			c.Errorf("got %s", a.body)
		}
		c.proved("in the order of the config")
	})

	check(t, "unknown, wrong password, suspended, unverified, no password: the same answer", "login 3, account 5", func(c *C) {
		ok, off, not := d.create(c), d.create(c), d.create(c, "-email")
		empty := &person{email: secret("tanpa" + digits(9) + "@example.com")}
		if out, err := d.cli("", "account", "create", "--data", `{"email":"`+empty.email+`"}`, "--verified", "email", "--no-password"); err != nil {
			c.Fatalf("%v %s", err, out)
		}
		d.arrange(c, sqlSuspend, off.id)
		no := stranger()
		got := map[string]string{}
		for name, x := range map[string][2]string{
			"unknown address": {no.email, no.password}, "wrong password": {ok.email, no.password}, "suspended, right password": {off.email, off.password},
			"unverified, right password": {not.email, not.password}, "account without password": {empty.email, no.password},
			"unknown phone": {no.phone, no.password}, "text that is no identifier": {"??", no.password}} {
			a := newApp(c, loose, "web")
			r := c.want(name, a.passwordAs(x[0], x[1]), 401, "LOGIN-INVALID")
			got[r.same()] = name
		}
		if len(got) != 1 {
			c.Errorf("%d different answers: %v", len(got), got)
		}
		newApp(c, loose, "web").signedIn(d, ok, newApp(c, loose, "web").password(ok), 1, "identifier_password")
		if d.sessions(c, off)+d.sessions(c, not) != 0 {
			c.Errorf("a session exists")
		}
		c.proved("7 reasons, one answer: 401 LOGIN-INVALID with the same headers; control: 200")
	})

	check(t, "code by message: an address without an account can't be told apart", "login 3, account 5", func(c *C) {
		off, not := d.create(c, "email", "phone"), d.create(c, "-email", "-phone")
		d.arrange(c, sqlSuspend, off.id)
		no, ok := stranger(), d.create(c, "email", "phone")
		for _, m := range []string{"email_otp", "phone_otp"} {
			seen := map[string][]string{}
			for name, p := range map[string]*person{"unknown": no, "suspended": off, "unverified": not, "active": ok} {
				to, more := p.email, fields{"locale": "id"}
				if m == "phone_otp" {
					to, more = p.phone, fields{"locale": "id", "channel": "sms"}
				}
				a := newApp(c, loose, "web")
				var l []string
				add := func(r *answer) {
					s := r.same()
					for i := 60; i <= 70; i++ { // seconds go by while the test runs
						s = strings.ReplaceAll(s, fmt.Sprintf(`"resend_after":%d`, i), `"resend_after":"60 to 70"`)
					}
					l = append(l, s)
				}
				add(c.next(name, a.first(m, to, more), "verify", m))
				if name == "active" {
					w.inbox.take(c, to)
				}
				add(a.challenge(m))
				for range 6 { // the 6th is refused because the code is dead
					add(a.step(m, "000000"))
				}
				add(a.setup("pin"))
				add(a.step("pin", "493027"))
				b := newApp(c, loose, "web") // the place is closed for a second login
				add(b.first(m, to, more))
				add(b.step(m, "000000"))
				k := strings.Join(l, "\n")
				seen[k] = append(seen[k], name)
			}
			if len(seen) != 1 {
				c.Errorf("%s: %d kinds of answers", m, len(seen))
				for k, v := range seen {
					c.Logf("%v:\n%s", v, k)
				}
			}
		}
		time.Sleep(time.Second)
		for _, to := range []string{no.email, no.phone, off.email, off.phone, not.email, not.phone} {
			if len(w.inbox.all(to, true)) != 0 {
				c.Errorf("a code was sent to an address that can't log in")
			}
		}
		rows := d.one(c, `SELECT count(DISTINCT (day_sends, channel, locale, purpose, lane)) FROM shinkai_otp WHERE lane='open' AND channel='email' AND locale='id'`)
		if rows != 1 {
			c.Errorf("the rows of the queue differ")
		}
		c.proved("12 calls each for unknown, suspended, unverified and active, by email and SMS: same answers and headers; only the active one gets a message")
	})

	check(t, "an identifier of the wrong kind is refused for everybody", "", func(c *C) {
		p := d.create(c, "email", "phone")
		for _, x := range [][2]string{{"email_otp", p.phone}, {"email_otp", stranger().phone}, {"phone_otp", p.email}, {"phone_otp", stranger().email}} {
			c.want(x[0], newApp(c, loose, "mobile").first(x[0], x[1], map[bool]fields{true: {"channel": "sms"}}[x[0] == "phone_otp"]), 400, "LOGIN-VALIDATION")
		}
		c.proved("400 with and without an account")
	})

	check(t, "40 wrong passwords at once: only 10 are checked, then a block", "login 4", func(c *C) {
		p := d.create(c)
		results := parallel(40, func(int) *answer { return newApp(c, limits, "mobile").passwordAs(p.email, stranger().password) })
		_, _, text := good(results)
		checked, wait := 0, 0
		for _, r := range results {
			if r.status == 401 {
				checked++
			}
			wait = max(wait, r.retry())
		}
		tries := d.one(c, `SELECT tries FROM shinkai_attempts a JOIN shinkai_identifiers i USING (lookup_hash) WHERE i.account_id=$1 AND a.kind='identifier_password'`, p.id)
		if checked > 10 || tries != 10 || wait < 590 || wait > 600 {
			c.Errorf("%d checked, %d counted, wait %d s", checked, tries, wait)
		}
		c.want("right password during the block", newApp(c, limits, "mobile").password(p), 429, "LOGIN-RATE-LIMITED")
		if n := d.one(c, `SELECT count(*) FROM shinkai_accounts WHERE id=$1 AND locked_until > now() AND lock_reason='identifier_password'`, p.id); n != 1 {
			c.Errorf("the account isn't shown as locked")
		}
		if d.sessions(c, p) != 0 {
			c.Errorf("a session exists")
		}
		if out, err := d.cli("", "account", "unlock", "--id", p.id.String()); err != nil {
			c.Fatalf("unlock: %v %s", err, out)
		}
		a := newApp(c, limits, "mobile")
		a.signedIn(d, p, a.password(p), 1, "identifier_password")
		c.proved("%s; shinkai_attempts has 10 tries; the right password is refused too; after `account unlock` it works", text)
	})

	check(t, "a block for unknown devices leaves known devices and sessions alone", "login 5", func(c *C) {
		p := d.create(c)
		mine := newApp(c, limits, "mobile")
		r := mine.signedIn(d, p, mine.password(p), 1, "identifier_password")
		for i := range 10 {
			c.want(fmt.Sprintf("wrong password %d", i+1), newApp(c, limits, "mobile").passwordAs(p.email, stranger().password), 401, "LOGIN-INVALID")
		}
		c.want("control: unknown device", newApp(c, limits, "mobile").password(p), 429, "LOGIN-RATE-LIMITED")
		c.want("the session", mine.session(r.AccessToken), 200, "")
		mine.signedIn(d, p, mine.password(p), 1, "identifier_password")
		c.want("control: still blocked for others", newApp(c, limits, "mobile").password(p), 429, "LOGIN-RATE-LIMITED")
		c.proved("unknown device 429, known device 200, session 200")
	})

	check(t, "request limits: 3 a minute per IP and identifier, 10 codes a minute per IP", "", func(c *C) {
		a, p := newApp(c, limits, "mobile"), stranger()
		for range 3 {
			c.want("in the limit", a.passwordAs(p.email, p.password), 401, "LOGIN-INVALID")
		}
		r := c.want("the 4th", a.passwordAs(p.email, p.password), 429, "LOGIN-RATE-LIMITED")
		c.want("another identifier", a.passwordAs(stranger().email, p.password), 401, "LOGIN-INVALID")
		c.want("another IP", newApp(c, limits, "mobile").passwordAs(p.email, p.password), 401, "LOGIN-INVALID")
		b := newApp(c, d.serve(c.T, `{"login":{"options":[{"steps":["email_otp"]}]},`+strict+`}`), "mobile")
		for range 10 {
			c.want("a code", b.email(stranger()), 202, "")
		}
		c.want("the 11th code", b.email(stranger()), 429, "LOGIN-RATE-LIMITED")
		c.proved("the 4th password waits %d s, the 11th code is refused", r.retry())
	})

	check(t, "a right password is free: it gives back its own try and clears nothing", "login 4", func(c *C) {
		ip := newApp(c, limits, "mobile").ip
		from := func() *app { a := newApp(c, limits, "mobile"); a.ip = ip; return a } // a new device each time
		p, q, off := d.create(c), d.create(c), d.create(c)
		d.arrange(c, sqlSuspend, off.id)
		bad := func(what string, x *person, status int, code string) {
			c.want(what, from().passwordAs(x.email, stranger().password), status, code)
		}
		tries := func(x *person) int {
			return d.one(c, `SELECT coalesce(sum(a.tries), 0) FROM shinkai_attempts a JOIN shinkai_identifiers i USING (lookup_hash) WHERE i.account_id=$1 AND a.kind='identifier_password'`, x.id)
		}
		right := func() {
			a := from()
			a.signedIn(d, p, a.password(p), 1, "identifier_password")
		}
		for range 10 {
			right()
		}
		for range 2 {
			bad("wrong password", p, 401, "LOGIN-INVALID")
			bad("wrong password for a suspended account", off, 401, "LOGIN-INVALID")
		}
		right()
		right()
		c.want("suspended, right password", from().password(off), 401, "LOGIN-INVALID")
		c.want("suspended, the 4th", from().password(off), 429, "LOGIN-RATE-LIMITED")
		if tries(p) != 2 || tries(off) != 3 {
			c.Errorf("tries in the database: %d and %d, want 2 and 3", tries(p), tries(off))
		}
		bad("the 3rd wrong password", p, 401, "LOGIN-INVALID")
		bad("the 4th wrong password", p, 429, "LOGIN-RATE-LIMITED")
		c.want("the right password during the limit", from().password(p), 429, "LOGIN-RATE-LIMITED")

		ip = newApp(c, limits, "mobile").ip // 50 failures of one IP in 10 minutes block it
		failed := 0
		for _, r := range parallel(49, func(int) *answer { return from().passwordAs(stranger().email, stranger().password) }) {
			if r.status == 401 {
				failed++
			}
		}
		for ; failed < 49; failed++ { // a busy server answers 503, and that is no failure of the IP
			bad("a failure after a busy answer", stranger(), 401, "LOGIN-INVALID")
		}
		right()
		bad("the 50th failure", q, 401, "LOGIN-INVALID")
		r := c.want("after 50 failures", from().password(p), 429, "LOGIN-RATE-LIMITED")
		c.proved("10 right passwords in a row 200; 2 wrong and 2 right leave 2 counted: the 3rd wrong 401, the 4th 429; a suspended account keeps the try of its right password; 49 failures, a right password, 1 failure: the IP waits %d s", r.retry())
	})

	check(t, "a made-up X-Forwarded-For doesn't change the counted IP", "login 11", func(c *C) {
		one := `"rate_limit":{"login_per_ip":"5/1m"}`
		direct := d.serve(c.T, `{"trusted_proxies":[],`+one+`}`)
		for i := range 6 {
			a, want := newApp(c, direct, "mobile"), [2]any{401, "LOGIN-INVALID"} // each has another X-Forwarded-For
			if i == 5 {
				want = [2]any{429, "LOGIN-RATE-LIMITED"}
			}
			c.want(fmt.Sprintf("without a proxy, request %d", i+1), a.passwordAs(stranger().email, "x"), want[0].(int), want[1].(string))
		}
		proxied := d.serve(c.T, `{`+one+`}`)
		for i := range 6 {
			a := newApp(c, proxied, "mobile")
			a.header = map[string]string{"X-Forwarded-For": fmt.Sprintf("1.2.3.%d, 203.0.113.7", i)} // the proxy adds the last one
			want := [2]any{401, "LOGIN-INVALID"}
			if i == 5 {
				want = [2]any{429, "LOGIN-RATE-LIMITED"}
			}
			c.want(fmt.Sprintf("behind a proxy, request %d", i+1), a.passwordAs(stranger().email, "x"), want[0].(int), want[1].(string))
		}
		c.want("control: another real IP", newApp(c, proxied, "mobile").passwordAs(stranger().email, "x"), 401, "LOGIN-INVALID")
		c.proved("6 different headers, one counter: the 6th request gets 429; control with another real IP 401")
	})

	check(t, "device signature of the first step: missing, old, for other data", "login 8", func(c *C) {
		p := d.create(c)
		a := newApp(c, loose, "mobile")
		at := func(t time.Time) []byte {
			b, _ := json.Marshal(fields{"method": "identifier_password", "identifier": p.email, "password": p.password, "device": a.dev.FirstStep("mobile", t)})
			return b
		}
		now := time.Now()
		good := at(now)
		sig := func(v string) map[string]string { return map[string]string{"Device-Signature": v} }
		own := a.dev.SignCall("shinkai/v1/login", good)
		changed := func(old, new string) []byte { return bytes.Replace(good, []byte(old), []byte(new), 1) }
		for name, x := range map[string]struct {
			body []byte
			h    map[string]string
		}{
			"no signature":                     {good, sig("")},
			"signed by another key":            {good, sig(newApp(c, loose, "mobile").dev.SignCall("shinkai/v1/login", good))},
			"signed for another call":          {good, sig(a.dev.SignCall("shinkai/v1/login/step", good))},
			"time changed after signing":       {changed(`"signed_at":"2`, `"signed_at":"3`), sig(own)},
			"identifier changed after signing": {changed(p.email, stranger().email), sig(own)},
			"password changed after signing":   {changed(p.password, p.password+"x"), sig(own)},
			"a field added after signing":      {changed(`{"`, `{"locale":"id","`), sig(own)},
			"6 minutes old":                    {at(now.Add(-6 * time.Minute)), nil},
			"6 minutes ahead":                  {at(now.Add(6 * time.Minute)), nil},
		} {
			if bytes.Equal(x.body, good) != (x.h != nil && !strings.Contains(name, "after signing")) {
				c.Fatalf("%s: the test does not change what it says", name)
			}
			r := c.want(name, a.send("POST", "/login", x.body, x.h), 400, "LOGIN-VALIDATION")
			if strings.Contains(name, "minutes") && r.Errors[0].Meta.ServerTime == "" {
				c.Errorf("%s: meta.server_time is missing", name)
			}
		}
		if d.sessions(c, p) != 0 {
			c.Errorf("a session exists")
		}
		a.signedIn(d, p, a.send("POST", "/login", at(now.Add(-4*time.Minute)), nil), 1, "identifier_password")
		c.proved("9 wrong signatures 400: the whole body is signed, a wrong clock is told the server time; control: 4 minutes old 200")
	})

	check(t, "device signature of a call with a ticket: missing, other call, body, device", "login 8, login 7", func(c *C) {
		p := d.create(c)
		a := newApp(c, pin, "mobile")
		a.enrol(p, a.password(p))
		n := d.sessions(c, p)
		r := c.next("password", a.password(p), "verify", "pin")
		body := ticketBody("step", r.Ticket, "pin", p.pin)
		other := newApp(c, pin, "mobile")
		for name, h := range map[string]map[string]string{
			"missing": nil, "for another call": a.sign("challenge", body), "for another body": a.sign("step", ticketBody("step", r.Ticket, "pin", wrong(p.pin))),
			"body with one more space": a.sign("step", append(slices.Clone(body), ' ')), "of another device": other.sign("step", body), "not base64": {"Device-Signature": "??"}} {
			c.want(name, a.send("POST", "/login/step", body, h), 401, "LOGIN-EXPIRED")
		}
		c.want("setup signed for step", a.send("POST", "/login/setup", ticketBody("setup", r.Ticket, "pin", ""), a.sign("step", ticketBody("setup", r.Ticket, "pin", ""))), 401, "LOGIN-EXPIRED")
		if d.sessions(c, p) != n {
			c.Errorf("a session exists")
		}
		a.signedIn(d, p, a.step("pin", p.pin), 1, "identifier_password", "pin")
		c.proved("7 wrong signatures 401, the ticket stays alive; control 200")
	})

	check(t, "content types, unknown, repeated and differently spelled fields, large bodies", "login 9", func(c *C) {
		p := d.create(c)
		a := newApp(c, loose, "mobile")
		body := string(a.firstBody("identifier_password", p.email, fields{"password": p.password}))
		in := func(s string) string { return strings.Replace(body, "{", "{"+s+",", 1) }
		cases := []struct{ name, body, kind string }{
			{"text/plain", body, "text/plain"}, {"form", body, "application/x-www-form-urlencoded"}, {"no content type", body, ""},
			{"JSON:API", body, "application/vnd.api+json"}, {"utf-16", body, "application/json; charset=utf-16"},
			{"unknown field", in(`"admin":true`), "application/json"}, {"repeated field", in(`"password":"x"`), "application/json"},
			{"repeated in device", strings.Replace(body, `"device":{`, `"device":{"type":"web",`, 1), "application/json"},
			{"Password instead of password", strings.Replace(body, `"password":`, `"Password":`, 1), "application/json"},
			{"escaped spelling twice", in(`"p\u0061ssword":"x"`), "application/json"},
			{"two documents", body + body, "application/json"}, {"a list", "[" + body + "]", "application/json"}, {"null", "null", "application/json"},
			{"empty", "", "application/json"}, {"cut off", body[:len(body)-1], "application/json"}, {"number as password", strings.Replace(body, `"`+p.password+`"`, "1", 1), "application/json"},
			{"8 KiB and one byte", body + strings.Repeat(" ", 8<<10+1-len(body)), "application/json"},
			{"locale with a password", in(`"locale":"id"`), "application/json"},
		}
		for _, x := range cases {
			c.want(x.name, a.send("POST", "/login", []byte(x.body), map[string]string{"Content-Type": x.kind}), 400, "LOGIN-VALIDATION")
		}
		if d.sessions(c, p) != 0 {
			c.Errorf("a session exists")
		}
		full := body + strings.Repeat(" ", 8<<10-len(body))
		a.signedIn(d, p, a.send("POST", "/login", []byte(full), map[string]string{"Content-Type": "application/json; charset=utf-8"}), 1, "identifier_password")
		// the same rules for a call with a ticket
		b := newApp(c, loose, "mobile")
		t := b.email(stranger()).Ticket
		for name, x := range map[string]string{
			"unknown field": `{"ticket":"` + t + `","method":"email_otp","code":"000000","x":1}`, "repeated ticket": `{"ticket":"` + t + `","ticket":"` + t + `","method":"email_otp","code":"000000"}`,
			"field of another method": `{"ticket":"` + t + `","method":"email_otp","pin":"000000"}`, "Code": `{"ticket":"` + t + `","method":"email_otp","Code":"000000"}`} {
			c.want("step: "+name, b.send("POST", "/login/step", []byte(x), b.sign("step", []byte(x))), 400, "LOGIN-VALIDATION")
		}
		c.proved("%d first steps and 4 later steps refused with 400; control: exactly 8 KiB 200", len(cases))
	})

	check(t, "requests of other websites, and mobile from a web page", "login 10", func(c *C) {
		p := d.create(c)
		own := loose.url
		try := func(kind string, h map[string]string) *answer {
			a := newApp(c, loose, kind)
			a.header = map[string]string{"Origin": "", "Sec-Fetch-Site": ""}
			b := a.firstBody("identifier_password", p.email, fields{"password": p.password})
			return a.send("POST", "/login", b, h)
		}
		n := 0
		for name, x := range map[string]struct {
			kind string
			h    map[string]string
		}{
			"web without Origin": {"web", nil}, "other website": {"web", map[string]string{"Origin": "https://evil.example"}},
			"Origin null": {"web", map[string]string{"Origin": "null"}}, "http instead of https": {"web", map[string]string{"Origin": "http://app.example.com"}},
			"similar name": {"web", map[string]string{"Origin": "https://app.example.com.evil.example"}}, "other port": {"web", map[string]string{"Origin": "https://app.example.com:8443"}},
			"mobile with Origin": {"mobile", map[string]string{"Origin": own}}, "mobile with a trusted Origin": {"mobile", map[string]string{"Origin": "https://app.example.com"}},
			"mobile with Sec-Fetch-Site": {"mobile", map[string]string{"Sec-Fetch-Site": "same-origin"}},
		} {
			c.want(name, try(x.kind, x.h), 403, "ORIGIN-FORBIDDEN")
			n++
		}
		if d.sessions(c, p) != 0 {
			c.Errorf("a session exists")
		}
		c.want("control: own host", try("web", map[string]string{"Origin": own}), 200, "")
		c.want("control: trusted website", try("web", map[string]string{"Origin": "https://app.example.com"}), 200, "")
		// a login that a browser started can't be finished as mobile
		a := newApp(c, loose, "web")
		x := d.create(c)
		c.next("email", a.email(x), "verify", "email_otp")
		code := w.inbox.take(c, x.email).code
		b := *a
		b.kind = "mobile"
		c.want("web ticket used by an app", b.step("email_otp", code), 403, "ORIGIN-FORBIDDEN")
		c.want("control: by the browser", a.step("email_otp", code), 200, "")
		c.proved("%d wrong origins 403; own host and trusted website 200; a web ticket gives no tokens in a body", n)
	})

	check(t, "every call with a ticket: other websites and the limit per IP", "login 10", func(c *C) {
		few := d.serve(c.T, `{"login":{"options":[{"steps":["email_otp"]}]},"rate_limit":{"login_per_ip":"5/1m"}}`)
		a := newApp(c, few, "web")
		c.next("email", a.email(stranger()), "verify", "email_otp")
		for _, x := range []string{"challenge", "step", "setup"} {
			b := ticketBody(x, a.ticket, "email_otp", map[string]string{"step": "000000"}[x])
			h := a.sign(x, b)
			for _, origin := range []string{"https://evil.example", ""} {
				h["Origin"] = origin
				c.want(x+" from another website", a.send("POST", "/login/"+x, b, h), 403, "ORIGIN-FORBIDDEN")
			}
		}
		for range 4 {
			c.want("in the limit", a.step("email_otp", "000000"), 401, "LOGIN-CODE-INVALID")
		}
		for _, x := range []string{"challenge", "step", "setup"} {
			b := ticketBody(x, a.ticket, "email_otp", map[string]string{"step": "000000"}[x])
			c.want(x+" above the limit", a.send("POST", "/login/"+x, b, a.sign(x, b)), 429, "LOGIN-RATE-LIMITED")
		}
		c.proved("challenge, step and setup: 403 from another website or without Origin, 429 above 5 requests a minute")
	})

	check(t, "a browser of another website gets no CORS permission", "login 10", func(c *C) {
		ask := func(origin string) *http.Response {
			req, _ := http.NewRequest("OPTIONS", loose.url+"/v1/login", nil)
			req.Header.Set("Origin", origin)
			req.Header.Set("Access-Control-Request-Method", "POST")
			req.Header.Set("Access-Control-Request-Headers", "content-type,device-signature")
			res, err := w.http.Do(req)
			c.must(err)
			res.Body.Close()
			return res
		}
		if h := ask("https://evil.example").Header.Get("Access-Control-Allow-Origin"); h != "" {
			c.Errorf("allowed: %s", h)
		}
		if h := ask("https://app.example.com").Header; h.Get("Access-Control-Allow-Origin") != "https://app.example.com" || h.Get("Access-Control-Allow-Credentials") != "true" {
			c.Errorf("the trusted website isn't allowed")
		}
		c.proved("no header for a foreign website; control: the trusted one")
	})

	// ---- changes during a login
	type change struct {
		name string
		do   func(c *C, p *person)
	}
	goCall := func(f string) func(c *C, p *person) {
		return func(c *C, p *person) {
			acc, err := d.accounts()
			c.must(err)
			if f == "pin" {
				c.must(acc.ResetPIN(c.Context(), p.id))
			} else {
				c.must(acc.ResetMFA(c.Context(), p.id))
			}
		}
	}
	for _, x := range []change{
		{"suspension", func(c *C, p *person) { d.arrange(c, sqlSuspend, p.id) }},
		{"new password", func(c *C, p *person) { d.arrange(c, sqlNewPassword, p.id) }},
		{"only the status changes, not login_version", func(c *C, p *person) {
			d.arrange(c, `UPDATE shinkai_accounts SET status='deactivated' WHERE id=$1`, p.id)
		}},
		{"Account.ResetPIN", goCall("pin")}, {"Account.ResetMFA", goCall("mfa")},
	} {
		check(t, "during a login: "+x.name, "login 6, session 2", func(c *C) {
			p := d.create(c)
			a := newApp(c, all, "mobile")
			old := a.enrol(p, a.password(p))
			c.next("password", a.password(p), "verify", "pin")
			c.next("PIN", a.step("pin", p.pin), "verify", "mfa_authenticator", "recovery_code")
			before := newApp(c, all, "web") // this one waits for its PIN
			c.next("password", before.password(p), "verify", "pin")
			x.do(c, p)
			c.want("last step after the change", a.step("mfa_authenticator", p.app.code()), 401, "LOGIN-EXPIRED")
			c.want("PIN after the change", before.step("pin", p.pin), 401, "LOGIN-EXPIRED")
			if !strings.HasPrefix(x.name, "only") {
				c.want("the old session", a.session(old.AccessToken), 401, "SESSION-INVALID")
			}
			if n := d.one(c, `SELECT count(*) FROM shinkai_sessions s JOIN shinkai_accounts a ON a.id=s.account_id WHERE a.id=$1 AND s.id<>$2`, p.id, old.SessionID); n != 0 {
				c.Errorf("a new session exists")
			}
			c.proved("the running logins get 401 LOGIN-EXPIRED, the old session ends, no new session")
		})
	}

	check(t, "a login that adds a method ends the other running logins", "login 6", func(c *C) {
		p := d.create(c)
		a, b := newApp(c, pin, "mobile"), newApp(c, pin, "mobile")
		c.next("first", a.password(p), "setup", "pin")
		ra := a.ticket
		c.next("second", b.password(p), "setup", "pin")
		a.ticket = ra
		a.signedIn(d, p, a.enrol(p, c.next("again", a.again().password(p), "setup", "pin")), 1, "identifier_password", "pin")
		c.want("the other one", b.step("pin", newPIN()), 401, "LOGIN-EXPIRED")
		c.proved("401 LOGIN-EXPIRED for the other")
	})

	check(t, "suspension while 60 logins run: no token works afterwards", "session 2, login 6", func(c *C) {
		for range 8 { // until the change falls between the logins
			p := d.create(c)
			a := newApp(c, loose, "mobile")
			c.want("control: before", a.password(p), 200, "")
			all := parallel(61, func(i int) *answer {
				time.Sleep(time.Duration(i) * 5 * time.Millisecond)
				if i == 30 {
					time.Sleep(100 * time.Millisecond)
					_, err := d.pool.Exec(c.Context(), sqlSuspend, p.id)
					return &answer{status: 401, err: err}
				}
				b := *a
				return b.password(p)
			})
			for _, r := range all {
				if r.err != nil {
					c.Fatalf("%v", r)
				}
				if r.status == 200 && a.session(r.AccessToken).status != 401 {
					c.Errorf("a token works after the suspension")
				}
			}
			c.want("a new login", a.password(p), 401, "LOGIN-INVALID")
			if n, _, _ := good(all); n > 0 && n < 60 {
				c.proved("%d of 60 logins came before the change and got 200, the others 401; afterwards every token is dead", n)
				return
			}
		}
		c.Errorf("the change never fell between the logins")
	})

	check(t, "a ticket, code or MFA code of another account is refused", "login 7, messages 3", func(c *C) {
		p, q := d.create(c, "email", "phone"), d.create(c, "email", "phone")
		pa, qa := newApp(c, all, "mobile"), newApp(c, all, "mobile")
		pa.enrol(p, pa.password(p))
		qa.enrol(q, qa.password(q))
		n := d.sessions(c, p) + d.sessions(c, q)
		// authenticator and recovery codes
		c.next("p", pa.password(p), "verify", "pin")
		c.next("p", pa.step("pin", p.pin), "verify", "mfa_authenticator", "recovery_code")
		c.want("authenticator code of q", pa.step("mfa_authenticator", q.app.code()), 401, "MFA-INVALID")
		c.want("recovery code of q", pa.step("recovery_code", q.recovery[0]), 401, "MFA-INVALID")
		// the ticket of q, signed by the device of p
		c.next("q", qa.password(q), "verify", "pin")
		x := pa.again()
		x.ticket = qa.ticket
		c.want("ticket of q with the device of p", x.step("pin", q.pin), 401, "LOGIN-EXPIRED")
		// codes by message
		pc, qc := newApp(c, loose, "mobile"), newApp(c, loose, "mobile")
		c.next("p", pc.email(p), "verify", "email_otp")
		c.next("q", qc.email(q), "verify", "email_otp")
		cp, cq := w.inbox.take(c, p.email).code, w.inbox.take(c, q.email).code
		if cp != cq {
			c.want("code of q in the login of p", pc.step("email_otp", cq), 401, "LOGIN-CODE-INVALID")
		}
		c.want("made-up ticket", func() *answer { y := pc.again(); y.ticket = strings.Repeat("A", 43); return y.step("email_otp", cp) }(), 401, "LOGIN-EXPIRED")
		if d.sessions(c, p)+d.sessions(c, q) != n {
			c.Errorf("a session exists")
		}
		c.next("control: own code", pc.step("email_otp", cp), "verify", "mfa_authenticator", "recovery_code")
		pa.signedIn(d, p, pa.step("recovery_code", p.recovery[0]), 2, "identifier_password", "pin", "recovery_code")
		c.proved("codes 401, ticket 401 LOGIN-EXPIRED; control: the own ones are accepted")
	})

	check(t, "a code for one option can't be used in another", "login 1, messages 3", func(c *C) {
		p := d.create(c)
		a, b := newApp(c, codes, "mobile"), newApp(c, codes, "mobile")
		c.next("password", a.password(p), "verify", "email_otp")
		c.want("ask", a.challenge("email_otp"), 202, "")
		code := w.inbox.take(c, p.email).code
		c.next("email first", b.email(p), "verify", "email_otp")
		if other := w.inbox.take(c, p.email).code; other != code {
			c.want("code of the other login", b.step("email_otp", code), 401, "LOGIN-CODE-INVALID")
		}
		a.signedIn(d, p, a.step("email_otp", code), 1, "identifier_password", "email_otp")
		c.proved("401 in the other login of the same person, 200 in its own")
	})

	check(t, "a method that is not in the config", "", func(c *C) {
		for _, m := range []string{"oidc:google", "mfa_passkey", "mfa_device_lock", "phone_otp", "nothing", ""} {
			a := newApp(c, codes, "mobile")
			c.want(m, a.send("POST", "/login", a.firstBody(m, "", nil), nil), 403, "LOGIN-METHOD-OFF")
		}
		c.proved("403 LOGIN-METHOD-OFF")
	})
}

// testTiming runs alone, with the default min_answer_time.
func testTiming(t *testing.T) {
	name := "answer times don't separate unknown, wrong and suspended"
	t.Run("times", func(t *testing.T) {
		d := newDB(t, "timing")
		s := d.serve(t, `{"login":{"min_answer_time":"500ms","options":[{"steps":["identifier_password"]},{"steps":["email_otp"]}]}}`)
		checkNow(t, name, "login 3", func(c *C) {
			ok, off := d.create(c), d.create(c)
			d.arrange(c, sqlSuspend, off.id)
			kinds := []string{"unknown", "wrong password", "suspended", "right password", "code for unknown", "code for known"}
			times := map[string][]time.Duration{}
			for range 15 {
				parallel(len(kinds), func(i int) *answer {
					a, no := newApp(c, s, "mobile"), stranger()
					var r *answer
					switch i {
					case 0:
						r = a.password(no)
					case 1:
						r = a.passwordAs(ok.email, no.password)
					case 2:
						r = a.password(off)
					case 3:
						r = a.password(ok)
					case 4:
						r = a.email(no)
					case 5:
						r = a.email(ok)
					}
					results.Lock()
					times[kinds[i]] = append(times[kinds[i]], r.took)
					results.Unlock()
					return r
				})
			}
			var l []string
			low, high := time.Hour, time.Duration(0)
			for _, k := range kinds {
				slices.Sort(times[k])
				m := times[k][len(times[k])/2]
				low, high = min(low, m), max(high, m)
				if times[k][0] < 500*time.Millisecond {
					c.Errorf("%s: an answer after %v, before min_answer_time", k, times[k][0])
				}
				l = append(l, fmt.Sprintf("%s %.1f ms", k, float64(m.Microseconds())/1000))
			}
			if high-low > 10*time.Millisecond {
				c.Errorf("the medians are %v apart", high-low)
			}
			c.proved("medians of 15: %s", strings.Join(l, ", "))
		})
	})
}

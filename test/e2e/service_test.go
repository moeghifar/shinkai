package e2e

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	passwordPIN = `{"login":{"options":[{"steps":["identifier_password","pin"]}]}}`
	pw          = "identifier_password"
)

func testService(t *testing.T) {
	d := newDB(t, "service")
	enrol := d.serve(t, passwordPIN)
	enrolled := func(c *C, verified ...string) *person {
		p := d.create(c, verified...)
		a := newApp(c, enrol, "mobile")
		a.enrol(p, a.password(p))
		return p
	}

	check(t, "killed in the middle of a login: the login goes on in the new process", "login 12", func(c *C) {
		conf := `{"login":{"options":[{"steps":["identifier_password","email_otp","pin"]}]},"delivery":{"queue":{"retry_after":["3s","5s"]}}}`
		p := enrolled(c)
		n := d.sessions(c, p)
		one := d.serve(c.T, conf)
		a := newApp(c, one, "web")
		c.next("password", a.password(p), "verify", "email_otp")
		w.inbox.refuse(p.email, true)
		c.want("ask", a.challenge("email_otp"), 202, "")
		for end := time.Now().Add(5 * time.Second); w.inbox.refusedTries(p.email) == 0 && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		}
		time.Sleep(200 * time.Millisecond) // the worker notes the failed try
		one.stop(syscall.SIGKILL)
		w.inbox.refuse(p.email, false)
		if d.sessions(c, p) != n {
			c.Errorf("a session exists")
		}
		a.s = d.serve(c.T, conf)
		c.next("email code after the crash", a.step("email_otp", w.inbox.take(c, p.email).code), "verify", "pin")
		a.s.stop(syscall.SIGTERM)
		a.s = d.serve(c.T, conf)
		a.signedIn(d, p, a.step("pin", p.pin), 1, pw, "email_otp", "pin")
		c.proved("SIGKILL after the code was asked: the next process sends it; the ticket works in the second and third process")
	})

	check(t, "killed under load: a 200 has its session, a wrong password never", "login 12", func(c *C) {
		people := make([]*person, 8)
		for i := range people {
			people[i] = d.create(c)
		}
		s := d.serve(c.T, `{}`)
		all := parallel(80, func(i int) *answer {
			time.Sleep(time.Duration(i) * 4 * time.Millisecond)
			p := people[i%8]
			if i%8 >= 4 {
				return newApp(c, s, "mobile").passwordAs(p.email, "falsch")
			}
			r := newApp(c, s, "mobile").password(p)
			if r.status == 200 { // the first one: many others are still running
				s.stop(syscall.SIGKILL)
			}
			return r
		})
		ok, lost := 0, 0
		for i, r := range all {
			switch {
			case r.err != nil:
				lost++
			case r.status == 200:
				ok++
				if i%8 >= 4 || d.sessions(c, people[i%8]) != 1 {
					c.Errorf("200 without a session, or with a wrong password")
				}
			}
		}
		for _, p := range people[4:] {
			if d.sessions(c, p) != 0 {
				c.Errorf("a session after a wrong password")
			}
		}
		if ok == 0 || lost == 0 {
			c.Errorf("the kill came too early or too late: %d× 200, %d without an answer", ok, lost)
		}
		c.proved("80 logins, half with a wrong password: %d× 200 with session, %d lost in the crash, no session for a wrong password", ok, lost)
	})

	check(t, "two processes on one database: tickets, codes and counts are shared", "", func(c *C) {
		conf := `{"login":{"options":[{"steps":["identifier_password","email_otp","pin"]}]},"methods":{"identifier_password":{"throttle":{"tries_per_delay":10}}}}`
		a, b := d.serve(c.T, conf), d.serve(c.T, conf)
		p, q := enrolled(c), d.create(c)
		x := newApp(c, a, "mobile")
		c.next("password at A", x.password(p), "verify", "email_otp")
		x.s = b
		c.want("code asked at B", x.challenge("email_otp"), 202, "")
		x.s = a
		c.next("code at A", x.step("email_otp", w.inbox.take(c, p.email).code), "verify", "pin")
		body := ticketBody("step", x.ticket, "pin", p.pin)
		head := x.sign("step", body)
		all := parallel(40, func(i int) *answer {
			y := *x
			y.s = []*server{a, b}[i%2]
			return y.send("POST", "/login/step", body, head)
		})
		n, won, text := good(all)
		if n != 1 {
			c.Fatalf("PIN 40 times at both: %s", text)
		}
		x.s = b
		x.signedIn(d, p, won, 1, pw, "email_otp", "pin")
		time.Sleep(time.Second)
		if n := len(w.inbox.all(p.email, true)); n != 1 {
			c.Errorf("%d mails", n)
		}
		checked := 0
		for _, r := range parallel(40, func(i int) *answer {
			return newApp(c, []*server{a, b}[i%2], "mobile").passwordAs(q.email, "falsch "+digits(9))
		}) {
			if r.status == 401 {
				checked++
			}
		}
		if checked > 10 {
			c.Errorf("%d wrong passwords were checked by both together", checked)
		}
		for _, s := range []*server{a, b} {
			c.want("blocked at both", newApp(c, s, "mobile").password(q), 429, "LOGIN-RATE-LIMITED")
		}
		c.proved("ticket and code go from A to B; the PIN 40 times at both: %s; 1 mail; %d of 40 wrong passwords checked together, then both 429", text, checked)
	})

	check(t, "graceful stop: a running request gets its answer", "", func(c *C) {
		s := d.serve(c.T, `{"login":{"min_answer_time":"2s"}}`)
		p := d.create(c)
		got := make(chan *answer)
		a := newApp(c, s, "mobile")
		go func() { got <- a.password(p) }()
		time.Sleep(700 * time.Millisecond)
		start := time.Now()
		err := s.stop(syscall.SIGTERM)
		took := time.Since(start)
		r := c.want("the running login", <-got, 200, "")
		if err != nil || took > 12*time.Second {
			c.Errorf("exit: %v after %v", err, took)
		}
		if s.status("/livez") != 0 {
			c.Errorf("the port is still open")
		}
		c.want("the session at another process", newAppLike(a, enrol).session(r.AccessToken), 200, "")
		c.proved("SIGTERM during a request: 200, the session works, exit 0 after %.1f s", took.Seconds())
	})

	check(t, "the database is gone for a moment: 500, never signed in, then it goes on", "login 12, session 4", func(c *C) {
		u, err := url.Parse(d.dsn)
		c.must(err)
		wire, err := newWire(u.Host)
		c.must(err)
		defer wire.l.Close()
		u.Host = wire.l.Addr().String()
		far := *d
		far.dsn = u.String()
		s := far.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","pin"]},{"steps":["email_otp"]}]}}`)
		p := enrolled(c)
		n := d.sessions(c, p)
		signed := newApp(c, s, "web")
		c.next("password", signed.password(p), "verify", "pin")
		token := c.want("PIN", signed.step("pin", p.pin), 200, "").AccessToken
		a, b := newApp(c, s, "mobile"), newApp(c, s, "mobile")
		c.next("password", a.password(p), "verify", "pin")
		c.next("email", b.email(p), "verify", "email_otp")
		code := w.inbox.take(c, p.email).code

		wire.set(true)
		for name, f := range map[string]func() *answer{
			"right password": func() *answer { return newApp(c, s, "mobile").password(p) }, "wrong password": func() *answer { return newApp(c, s, "mobile").passwordAs(p.email, "falsch") },
			"unknown address": func() *answer { return newApp(c, s, "mobile").password(stranger()) }, "email": func() *answer { return newApp(c, s, "mobile").email(p) },
			"right PIN": func() *answer { return a.step("pin", p.pin) }, "right code": func() *answer { return b.step("email_otp", code) },
			"challenge": func() *answer { return b.challenge("email_otp") }, "setup": func() *answer { return a.setup("pin") }} {
			c.want(name, f(), 500, "LOGIN-FAILED")
		}
		c.want("a living session", signed.session(token), 500, "SESSION-FAILED")
		c.want("options need no database", a.send("GET", "/login/options", nil, nil), 200, "")
		ready := 0
		for end := time.Now().Add(6 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if ready = s.status("/readyz"); ready == 503 {
				break
			}
		}
		if ready != 503 || s.status("/livez") != 200 {
			c.Errorf("/readyz %d, /livez %d", ready, s.status("/livez"))
		}
		if d.sessions(c, p) != n+1 {
			c.Errorf("%d sessions, want %d", d.sessions(c, p), n+1)
		}
		wire.set(false)
		if !s.wait("/readyz") {
			c.Fatalf("not ready again")
		}
		c.want("the session", signed.session(token), 200, "")
		a.signedIn(d, p, a.step("pin", p.pin), 1, pw, "pin")
		b.signedIn(d, p, b.step("email_otp", code), 1, "email_otp")

		// cut while logins run: a 200 always has its session, anything else has no token
		people := make([]*person, 6)
		for i := range people {
			people[i] = d.create(c)
		}
		plain := far.serve(c.T, `{}`)
		var apps [48]*app
		go func() { time.Sleep(110 * time.Millisecond); wire.set(true) }()
		all := parallel(len(apps), func(i int) *answer {
			time.Sleep(time.Duration(i) * 4 * time.Millisecond)
			apps[i] = newApp(c, plain, "mobile")
			return apps[i].password(people[i%len(people)])
		})
		wire.set(false)
		plain.wait("/readyz")
		_, _, text := good(all)
		for i, r := range all {
			if r.status != 200 && r.AccessToken != "" {
				c.Errorf("a token without 200")
			}
			if r.status == 200 && d.one(c, sqlSessions, people[i%len(people)].id) == 0 {
				c.Errorf("200 without a session")
			}
		}
		c.proved("8 calls 500 LOGIN-FAILED, session 500 SESSION-FAILED, /readyz 503, /livez 200, no new session; afterwards the same tickets finish with 200; cut under load: %s", text)
	})

	check(t, "40 requests at once with one database connection", "", func(c *C) {
		s := d.serve(c.T, passwordPIN, "DB_MAX_POOL=1")
		p := enrolled(c)
		start := time.Now()
		all := parallel(40, func(int) *answer { return newApp(c, s, "mobile").password(p) })
		n, _, text := good(all)
		if n+strings.Count(text, "BUSY") < 1 || time.Since(start) > time.Minute { // who waits for a second connection gets 500, seen below
			c.Errorf("%s in %v", text, time.Since(start))
		}
		for _, r := range all {
			if r.status != 202 && r.code() != "LOGIN-BUSY" {
				c.Errorf("got %v", r)
			}
		}
		c.proved("%s in %.1f s: no request waits for a second connection", text, time.Since(start).Seconds())
	})

	check(t, "too many passwords at once: LOGIN-BUSY, and the try doesn't count", "", func(c *C) {
		s := d.serve(c.T, `{"methods":{"identifier_password":{"max_parallel":1,"max_wait":"100ms"}}}`)
		p := d.create(c)
		all := parallel(40, func(int) *answer { return newApp(c, s, "mobile").passwordAs(p.email, "falsch") })
		busy := 0
		for _, r := range all {
			if r.code() == "LOGIN-BUSY" {
				busy++
				if r.status != 503 || r.retry() != 1 || r.header.Get("Retry-After") != "1" {
					c.Errorf("LOGIN-BUSY doesn't say when to try again: %d, retry_after %d, Retry-After %q", r.status, r.retry(), r.header.Get("Retry-After"))
				}
			}
		}
		_, _, text := good(all)
		tries := d.one(c, `SELECT coalesce(max(tries),0) FROM shinkai_attempts a JOIN shinkai_identifiers i USING (lookup_hash) WHERE i.account_id=$1`, p.id)
		if busy == 0 || tries != 40-busy {
			c.Errorf("%s, %d tries counted", text, tries)
		}
		a := newApp(c, s, "mobile")
		a.signedIn(d, p, a.password(p), 1, pw)
		c.proved("%s, each with Retry-After 1; %d tries counted; then 200", text, tries)
	})

	check(t, "master key: wrong, missing, short, all zero", "", func(c *C) {
		other := secret(randomKey())
		n := 0
		for name, x := range map[string][2]string{"wrong": {other, "master key"}, "missing": {"", "SHINKAI_MASTER_KEY"}, "short": {"c2hvcnQ=", "SHINKAI_MASTER_KEY"},
			"all zero": {base64.StdEncoding.EncodeToString(make([]byte, 32)), "master key is a pattern"}, "not base64": {"??", "SHINKAI_MASTER_KEY"}} {
			out := d.refused(c, "", "SHINKAI_MASTER_KEY="+x[0])
			if !strings.Contains(strings.ToLower(out), strings.ToLower(x[1])) {
				c.Errorf("%s: the reason is missing: %s", name, out)
			}
			n++
		}
		c.proved("%d times the service refuses to start and says why", n)
	})
	check(t, "master key: change it, then the old one is dead", "", func(c *C) {
		x := newDB(c.T, "rekey")
		p := x.create(c)
		fresh := secret(randomKey())
		s := x.serve(c.T, "", "SHINKAI_MASTER_KEY="+fresh, "SHINKAI_PREVIOUS_MASTER_KEY="+x.key)
		c.want("login with the new key", newApp(c, s, "mobile").password(p), 200, "")
		out := x.refused(c, "")
		if out == "" {
			c.Errorf("the old key alone still starts")
		}
		b, _ := base64.StdEncoding.DecodeString(fresh)
		s = x.serve(c.T, "", "SHINKAI_MASTER_KEY="+secret(hex.EncodeToString(b)))
		c.want("the new key alone, as hex", newApp(c, s, "mobile").password(p), 200, "")
		c.proved("new and previous key: 200; old key alone refused; new key alone: 200")
	})

	check(t, "a wrong config is refused with the name of the setting", "pin-and-mfa 5", func(c *C) {
		bad := []struct{ conf, name string }{
			{`{"logn":{}}`, "logn"}, {`{"login":{"option":[]}}`, "login.option"}, {`{"login":{"ticket_ttl":"2h"}}`, "login.ticket_ttl"},
			{`{"login":{"ticket_ttl":"x"}}`, "login.ticket_ttl"}, {`{"login":{"min_answer_time":"1ms"}}`, "login.min_answer_time"},
			{`{"login":{"options":[]}}`, "login.options"},
			{`{"login":{"options":[{"steps":["identifier_password"]},{"steps":["identifier_password","pin"]}]}}`, "login.options[1].steps[0]"},
			{`{"login":{"options":[{"steps":["pin"]}]}}`, "login.options[0].steps[0]"},
			{`{"login":{"options":[{"steps":["email_otp","identifier_password"]}]}}`, "login.options[0].steps[1]"},
			{`{"login":{"options":[{"steps":["identifier_password","pin","pin"]}]}}`, "login.options[0].steps[2]"},
			{`{"login":{"options":[{"steps":["identifier_password","pin"]}]},"methods":{"pin":null}}`, "login.options[0].steps[1]"},
			{`{"login":{"options":[{"steps":["identifier_password"],"without_email":"skip"}]}}`, "login.options[0].without_email"},
			{`{"login":{"options":[{"steps":["mfa_passkey"]}]}}`, "login.options[0].steps[0]"},
			{`{"login":{"options":[{"steps":["mfa_device_lock"]}]}}`, "login.options[0].steps[0]"},
			{`{"login":{"options":[{"steps":["oidc:google"]}]}}`, "login.options[0].steps[0]"},
			{`{"mfa":{"mode":"always"}}`, "mfa.mode"}, {`{"mfa":{"mode":"off"},"login":{"options":[{"steps":["identifier_password"],"mfa":"required"}]}}`, "login.options[0].mfa"},
			{`{"mfa":{"mode":"required","methods":[]}}`, "login.options[0].mfa"},
			{`{"mfa":{"mode":"required","confirm":"auto"},"methods":{"email_otp":null,"phone_otp":null}}`, "mfa.confirm"},
			{`{"mfa":{"migration":{"since":"soon"}}}`, "mfa.migration.since"},
			{`{"methods":{"identifier_password":{"hash":{"iterations":1000}}}}`, "methods.identifier_password.hash.iterations"},
			{`{"methods":{"identifier_password":{"throttle":{"tries_per_delay":0}}}}`, "methods.identifier_password.throttle.tries_per_delay"},
			{`{"methods":{"email_otp":{"resend_after":["50s"]}}}`, "methods.email_otp.resend_after[0]"},
			{`{"methods":{"phone_otp":{"channels":["fax"]}}}`, "methods.phone_otp.channels[0]"},
			{`{"methods":{"mfa_device_lock":{"algorithms":["ml-dsa-65+p256"]}}}`, "methods.mfa_device_lock"},
			{`{"session":{"max_devices":{"web":0}}}`, "session.max_devices.web"}, {`{"session":{"max_devices":{"tv":1}}}`, "session.max_devices"},
			{`{"rate_limit":{"login_per_ip":"many"}}`, "rate_limit.login_per_ip"}, {`{"trusted_origins":["https://app.example.com/"]}`, "trusted_origins[0]"},
			{`{"trusted_proxies":["0.0.0.0/0"]}`, "trusted_proxies[0]"}, {`{"service_name":"To\nkoku"}`, "service_name"},
			{`{"delivery":{"email":{"from":"a@example.com\nBcc: b@example.com"}}}`, "delivery.email"}, {`{"notices":{"help":"http://x.example"}}`, "notices.help"},
			{`{"notices":{"ttl":"1h"}}`, "notices.ttl"}, {`{"i18n":{"default":"fr"}}`, "i18n.default"}, {`{"messages":{"id":{"NOPE":"x"}}}`, "messages"},
			{`{"identity":{"schema":{"additionalProperties":true}}}`, "identity"},
			{`{"log":{"level":"loud"}}`, "LOG_LEVEL"}, {`{"delivery":{"templates_dir":"/nowhere"}}`, "templates"},
		}
		all := parallel(len(bad), func(i int) *answer {
			cliPlaces <- struct{}{}
			defer func() { <-cliPlaces }()
			out := d.refused(c, bad[i].conf)
			if !strings.Contains(out, bad[i].name) {
				c.Errorf("%s: the error doesn't name %s: %s", bad[i].conf, bad[i].name, out)
			}
			return &answer{}
		})
		file := filepath.Join(w.dir, "broken.json")
		c.must(os.WriteFile(file, []byte(`{"login":`), 0o600))
		d.refused(c, "", "SHINKAI_CONFIG="+file)
		if out := d.refused(c, "", "SHINKAI_CONFIG=/nowhere.json"); !strings.Contains(out, "SHINKAI_CONFIG") {
			c.Errorf("a missing file isn't named: %s", out)
		}
		c.proved("%d wrong settings, a broken and a missing file: exit with an error that names it", len(all))
	})

	check(t, "/livez, /readyz and `shinkai health`; nothing else is open", "", func(c *C) {
		s := d.serve(c.T, `{}`)
		if s.status("/livez") != 200 || s.status("/readyz") != 200 {
			c.Errorf("/livez %d, /readyz %d", s.status("/livez"), s.status("/readyz"))
		}
		for _, p := range []string{"/openapi.json", "/docs", "/metrics", "/debug/pprof/", "/v1/session/refresh", "/v1/logout", "/"} {
			if n := s.status(p); n != 404 && n != 405 {
				c.Errorf("%s answers %d", p, n)
			}
		}
		health := func() error {
			x := exec.Command(w.bin, "health")
			x.Dir, x.Env = w.dir, append(os.Environ(), "APP_PORT="+s.url[strings.LastIndexByte(s.url, ':')+1:])
			return x.Run()
		}
		if err := health(); err != nil {
			c.Errorf("health: %v", err)
		}
		s.stop(syscall.SIGTERM)
		if health() == nil {
			c.Errorf("health is fine without a service")
		}
		c.proved("200 and 200; health exits 0, after the stop 1; OpenAPI page, metrics and profiling 404")
	})

	check(t, "db up: needed before the start, safe to repeat, also three at once", "", func(c *C) {
		x := emptyDB(c.T, "empty")
		if out := x.refused(c, ""); out == "" {
			c.Errorf("the service started without tables")
		}
		status := func(want string) {
			if out, err := x.cli("", "db", "status"); err != nil || !strings.Contains(out, want) {
				c.Errorf("db status: want %q, got %v %s", want, err, out)
			}
		}
		status("would install")
		parallel(3, func(int) *answer {
			if out, err := x.cli("", "db", "up"); err != nil {
				c.Errorf("db up: %v %s", err, out)
			}
			return &answer{}
		})
		status("nothing to do")
		x.serve(c.T, "").stop(syscall.SIGTERM)
		x.arrange(c, `UPDATE shinkai_migrations SET version = version - 1`)
		status("would apply the updates")
		if out := x.refused(c, ""); !strings.Contains(out, "shinkai db up") {
			c.Errorf("older tables: the service must refuse and name the command, got %s", out)
		}
		x.arrange(c, `UPDATE shinkai_migrations SET version = version + 2`)
		if out := x.refused(c, ""); !strings.Contains(out, "update the program") {
			c.Errorf("newer tables: the service must refuse, got %s", out)
		}
		if out, err := x.cli("", "db", "up"); err == nil {
			c.Errorf("db up on newer tables must fail, got %s", out)
		}
		c.proved("without tables, with older and with newer tables refused; 3× db up at once, then the service starts; db status says what db up would do")
	})
}

var secretText = regexp.MustCompile(`type the secret ([A-Z2-7]+)`)

func testExamples(t *testing.T) {
	d := newDB(t, "examples")
	bin := map[string]string{}
	for _, x := range []string{"xttp", "fiber", "direct", "client"} {
		bin[x] = filepath.Join(w.dir, "example-"+x)
		var flags []string
		if x == "xttp" || x == "fiber" { // the port is fixed in the example; only this changes, and only in the build
			src := filepath.Join(w.repo, "examples", x, "main.go")
			b, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			s := strings.Replace(string(b), `"127.0.0.1:8080"`, `"127.0.0.1:"+os.Getenv("APP_PORT")`, 1)
			if s == string(b) {
				t.Fatalf("examples/%s has another address now", x)
			}
			file := filepath.Join(w.dir, x+".go.txt")
			o, _ := json.Marshal(map[string]any{"Replace": map[string]string{src: file}})
			if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file+".json", o, 0o600); err != nil {
				t.Fatal(err)
			}
			flags = []string{"-overlay", file + ".json"}
		}
		if err := build(bin[x], "./examples/"+x, flags...); err != nil {
			t.Fatal(err)
		}
	}

	page := func(c *C, s *server, path, token string) (int, string) {
		req, err := http.NewRequest("GET", s.url+path, nil)
		c.must(err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := w.http.Do(req)
		c.must(err)
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}

	check(t, "examples/xttp: log in, own page, and a page that needs AAL2", "session 5", func(c *C) {
		s := d.start(c.T, bin["xttp"], nil, "", "/v1/login/options")
		p := d.create(c)
		for _, x := range []struct {
			kind   string
			header map[string]string
		}{{"mobile", nil}, {"web", map[string]string{"Origin": s.url, "Sec-Fetch-Site": "same-origin"}}} {
			a := newApp(c, s, x.kind)
			a.header = x.header
			r := a.signedIn(d, p, a.password(p), 1, pw)
			if code, body := page(c, s, "/me", r.AccessToken); code != 200 || !strings.Contains(body, p.id.String()) {
				c.Errorf("/me: %d %s", code, body)
			}
			if code, body := page(c, s, "/salary", r.AccessToken); code != 403 || !strings.Contains(body, "MFA-REQUIRED") {
				c.Errorf("/salary: %d %s", code, body)
			}
		}
		if code, _ := page(c, s, "/me", ""); code != 401 {
			c.Errorf("/me without a session: %d", code)
		}
		c.want("wrong password", newApp(c, s, "mobile").passwordAs(p.email, "falsch"), 401, "LOGIN-INVALID")
		if err := s.stop(syscall.SIGTERM); err != nil {
			c.Errorf("exit: %v", err)
		}
		c.proved("web and mobile: 200, /me 200 with the account, /salary 403 MFA-REQUIRED, without session 401; stops cleanly")
	})
	check(t, "examples/fiber: log in with own paths", "", func(c *C) {
		s := d.start(c.T, bin["fiber"], nil, "", "/masuk/pilihan")
		p := d.create(c)
		a := newApp(c, s, "mobile")
		a.paths = map[string]string{"/login": "/masuk", "/login/options": "/masuk/pilihan", "/login/challenge": "/masuk/kode", "/login/step": "/masuk/langkah", "/login/setup": "/masuk/pasang", "/session": "/sesi"}
		c.want("options", a.send("GET", "/login/options", nil, nil), 200, "")
		r := a.signedIn(d, p, a.password(p), 1, pw)
		c.want("wrong password", a.passwordAs(p.email, "falsch"), 401, "LOGIN-INVALID")
		a.ticket = strings.Repeat("A", 43)
		c.want("step", a.step("pin", "493027"), 401, "LOGIN-EXPIRED")
		c.want("challenge", a.challenge("email_otp"), 401, "LOGIN-EXPIRED")
		c.want("setup", a.setup("pin"), 401, "LOGIN-EXPIRED")
		if code, body := page(c, s, "/profil", r.AccessToken); code != 200 || !strings.Contains(body, p.id.String()) {
			c.Errorf("/profil: %d %s", code, body)
		}
		if code, _ := page(c, s, "/profil", ""); code != 401 {
			c.Errorf("/profil without a session: %d", code)
		}
		if err := s.stop(syscall.SIGTERM); err != nil {
			c.Errorf("exit: %v", err)
		}
		c.proved("200, /sesi and /profil 200, without session 401, every path answers by the contract; stops cleanly")
	})
	check(t, "examples/direct: log in without HTTP", "", func(c *C) {
		p := d.create(c)
		run := func(password string) (string, error) {
			x := exec.Command(bin["direct"], p.email)
			x.Dir, x.Env = w.dir, append(d.env(""), "SHINKAI_PASSWORD="+password)
			b, err := x.CombinedOutput()
			newOutput().Write(b)
			return string(b), err
		}
		out, err := run(p.password)
		if err != nil || !strings.Contains(out, "account "+p.id.String()+" is signed in") {
			c.Fatalf("%v: %s", err, out)
		}
		if out, err := run(stranger().password); err == nil || !strings.Contains(out, "wrong email or password") {
			c.Errorf("wrong password: %v: %s", err, out)
		}
		if d.sessions(c, p) != 1 {
			c.Errorf("%d sessions", d.sessions(c, p))
		}
		c.proved("signed in, 1 session in the database; a wrong password ends with an error")
	})
	check(t, "examples/client: first login with setup, second login, against the service", "", func(c *C) {
		x := newDB(c.T, "client")
		s := x.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","pin"]},{"steps":["email_otp"]}]},"mfa":{"mode":"required","confirm":"auto"}}`)
		p := x.create(c)
		talk := func(method string, answers func(ask func(prompt string) string, say func(string))) string {
			x := exec.CommandContext(c.Context(), bin["client"], "-url", s.url, "-identifier", p.email, "-method", method)
			x.Dir = w.dir
			in, err := x.StdinPipe()
			c.must(err)
			out := &output{} // the terminal of the person: secrets belong there
			x.Stdout, x.Stderr = out, out
			c.must(x.Start())
			at := 0
			ask := func(prompt string) string {
				for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
					if s := out.String()[at:]; strings.HasSuffix(s, prompt+": ") {
						at += len(s)
						return s
					}
				}
				x.Process.Kill()
				c.Fatalf("the client didn't ask for %q", prompt)
				return ""
			}
			answers(ask, func(s string) { io.WriteString(in, s+"\n") })
			if err := x.Wait(); err != nil {
				c.Fatalf("the client ended with %v", err)
			}
			return out.String()[at:]
		}
		end := talk("identifier_password", func(ask func(string) string, say func(string)) {
			ask("Password")
			say(p.password)
			ask("Code for email_otp")
			say(w.inbox.take(c, p.email).code)
			ask("PIN")
			p.pin = newPIN()
			say(p.pin)
			m := secretText.FindStringSubmatch(ask("Code for mfa_authenticator"))
			p.app = newAuthenticator(c, secret(m[1]))
			say(p.app.code())
		})
		if !strings.Contains(end, "Signed in as account "+p.id.String()+" with identifier_password + email_otp + pin + mfa_authenticator, AAL2") || strings.Count(end, "-") < 40 {
			c.Errorf("the client doesn't say who is signed in")
		}
		if !strings.Contains(end, "New tokens without a new login") || !strings.HasSuffix(strings.TrimSpace(end), "Signed out") || x.sessions(c, p) != 0 {
			c.Errorf("the client doesn't refresh and sign out: %d sessions", x.sessions(c, p))
		}
		end = talk("email_otp", func(ask func(string) string, say func(string)) {
			ask("Code for email_otp")
			say(w.inbox.take(c, p.email).code)
			ask("Which one? mfa_authenticator, recovery_code")
			say("mfa_authenticator")
			ask("Code for mfa_authenticator")
			say(p.app.code())
		})
		if !strings.Contains(end, "with email_otp + mfa_authenticator, AAL1") {
			c.Errorf("second login: %s", end)
		}
		if !strings.HasSuffix(strings.TrimSpace(end), "Signed out") || x.sessions(c, p) != 0 {
			c.Errorf("%d sessions after the client signed out", x.sessions(c, p))
		}
		c.proved("password, code by mail, new PIN, new authenticator: AAL2; then email code and authenticator: AAL1; each time a refresh and a logout, no session is left")
	})
}

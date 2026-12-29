package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var short = map[string]string{"identifier_password": "password", "email_otp": "email code", "phone_otp": "phone code", "pin": "PIN", "mfa_authenticator": "authenticator"}

func names(steps []string) string {
	var l []string
	for _, s := range steps {
		l = append(l, short[s])
	}
	return strings.Join(l, " → ")
}

// orders gives every selection of from, in every order, with at most most entries.
func orders(from []string, most int) [][]string {
	out := [][]string{{}}
	if most == 0 {
		return out
	}
	for i, x := range from {
		rest := slices.Concat(from[:i], from[i+1:])
		for _, tail := range orders(rest, most-1) {
			out = append(out, append([]string{x}, tail...))
		}
	}
	return out
}

// testOptions logs in with every option this version can have, up to 4 steps, with and without an authenticator.
func testOptions(t *testing.T) {
	d := newDB(t, "options")
	enrol := map[bool]*server{ // by "with PIN"
		true:  d.serve(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]}}`),
		false: d.serve(t, `{"mfa":{"mode":"required"}}`),
	}
	both := d.serve(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"mfa":{"mode":"required"}}`)

	// Options with the same first step can't be in one config, so each config gets one of each kind.
	lists := map[string][][]string{}
	for first, later := range map[string][]string{
		"identifier_password": {"email_otp", "phone_otp", "pin"}, "email_otp": {"phone_otp", "pin"}, "phone_otp": {"email_otp", "pin"}} {
		for _, o := range orders(later, 3) {
			lists[first] = append(lists[first], append([]string{first}, o...))
		}
	}
	places := make(chan struct{}, 6)
	for i := range lists["identifier_password"] {
		var options [][]string
		for _, first := range []string{"identifier_password", "email_otp", "phone_otp"} {
			if i < len(lists[first]) {
				options = append(options, lists[first][i])
			}
		}
		t.Run(fmt.Sprintf("config %02d", i+1), func(t *testing.T) {
			t.Parallel()
			places <- struct{}{}
			t.Cleanup(func() { <-places })
			var conf []map[string]any
			for _, o := range options {
				conf = append(conf, map[string]any{"steps": o})
			}
			b, _ := json.Marshal(conf)
			s := d.serve(t, `{"login":{"options":`+string(b)+`}}`)
			for _, o := range options {
				for _, mfa := range []bool{false, true} {
					steps := o
					if mfa {
						steps = append(slices.Clone(o), "mfa_authenticator")
					}
					if len(steps) > 4 {
						continue
					}
					e := enrol[slices.Contains(o, "pin")]
					if mfa && slices.Contains(o, "pin") {
						e = both
					}
					t.Run(names(steps), func(t *testing.T) { t.Parallel(); testOption(t, d, s, e, steps) })
				}
			}
		})
	}
}

const (
	partFull = iota
	partLeftOut
	partRepeated
	partSwapped
	part40
)

var partNames = []string{"complete", "a step left out", "a step repeated", "steps swapped", "40 at once"}

func testOption(t *testing.T, d *database, s, enrol *server, steps []string) {
	name := names(steps)
	parts := make([]*part, len(partNames))
	for i := range parts {
		parts[i] = &part{}
	}
	done, start := false, time.Now()
	var took time.Duration
	t.Run("flow", func(t *testing.T) {
		c := &C{T: t}
		defer func() {
			if !done {
				parts[partFull].bad("the login stopped: %s", strings.Join(c.fails, "; "))
			}
		}()
		optionFlow(c, d, s, enrol, steps, parts)
		done, took = true, time.Since(start)
	})
	for i, p := range parts {
		if len(steps) == 1 && i != partFull && i != part40 && i != partRepeated {
			continue // nothing to leave out or swap
		}
		full := name + ": " + partNames[i]
		t.Run(partNames[i], func(t *testing.T) {
			checkNow(t, full, map[int]string{part40: "login 2"}[i]+map[bool]string{true: "login 1"}[i != part40], func(c *C) {
				if i == partFull {
					c.took = took // of all parts together: they are one login
				}
				for _, f := range p.fails {
					c.Errorf("%s", f)
				}
				if !done && i != partFull {
					c.Errorf("the login stopped before")
				}
				c.proved("%s", strings.Join(p.proof, "; "))
			})
		})
	}
}

type part struct{ fails, proof []string }

func (p *part) bad(format string, a ...any)    { p.fails = append(p.fails, fmt.Sprintf(format, a...)) }
func (p *part) proved(format string, a ...any) { p.proof = append(p.proof, fmt.Sprintf(format, a...)) }

func optionFlow(c *C, d *database, s, enrol *server, steps []string, parts []*part) {
	p := d.create(c, "email", "phone")
	mfa, pin := slices.Contains(steps, "mfa_authenticator"), slices.Contains(steps, "pin")
	if mfa || pin {
		a := newApp(c, enrol, "mobile")
		a.enrol(p, a.password(p))
	}
	before := d.sessions(c, p)
	a := newApp(c, s, []string{"web", "mobile"}[number.Add(1)%2])
	channel := []string{"sms", "whatsapp"}[number.Add(1)%2]
	addressOf := map[string]string{"email_otp": p.email, "phone_otp": p.phone}
	refused := func(p *part, what string, r *answer, status int, code string) {
		if r.status != status || r.code() != code {
			p.bad("%s: got %v, want %d %s", what, r, status, code)
		}
	}

	// A later step can't be the first one.
	for _, m := range []string{"pin", "mfa_authenticator", "recovery_code"} {
		b := newApp(c, s, a.kind)
		refused(parts[partSwapped], m+" as first step", b.send("POST", "/login", b.firstBody(m, p.email, nil), nil), 403, "LOGIN-METHOD-OFF")
	}

	// first step
	var r *answer
	todo := steps[1:]
	switch first := steps[0]; first {
	case "identifier_password":
		if len(steps) > 1 {
			r = a.password(p)
			break
		}
		all := parallel(40, func(int) *answer { b := *a; return b.password(p) })
		n, _, text := good(all)
		alive := 0
		for _, x := range all {
			if x.status == 200 && a.session(x.AccessToken).status == 200 {
				alive++
			}
		}
		if n == 0 || alive != 1 || d.sessions(c, p) != 1 {
			parts[part40].bad("%s: %d living tokens, %d sessions", text, alive, d.sessions(c, p))
		}
		parts[part40].proved("40 logins of one device: %s; 1 session, 1 living token", text)
		x := a.signedIn(d, p, a.password(p), 1, steps...)
		y := a.signedIn(d, p, a.password(p), 1, steps...)
		if a.session(x.AccessToken).status != 401 || a.session(y.AccessToken).status != 200 || d.sessions(c, p) != 1 {
			parts[partRepeated].bad("a second login must replace the first one")
		}
		parts[partRepeated].proved("the second login takes the place of the first: old token 401, 1 session")
		parts[partFull].proved("200, session in the database, methods %v, AAL1", steps)
		return
	default:
		more := fields{}
		if first == "phone_otp" {
			more["channel"] = channel
		}
		r = a.first(first, addressOf[first], more)
		todo = steps
	}

	for i, m := range todo {
		c.next("before "+short[m], r, "verify", needed(m)...)
		value := func(m string) string {
			switch m {
			case "pin":
				return p.pin
			case "mfa_authenticator":
				return p.app.at(p.app.last + 1) // correct, and not used up here
			}
			return "493027"
		}

		// Try to go on without this step: with every other one, setup, and the ticket as a token.
		for j, x := range todo {
			if j <= i {
				continue
			}
			where := parts[partSwapped]
			if j == len(todo)-1 {
				where = parts[partLeftOut]
			}
			refused(where, short[x]+" instead of "+short[m], a.step(x, value(x)), 400, "LOGIN-VALIDATION")
			if addressOf[x] != "" {
				refused(where, "asking for the "+short[x]+" too early", a.challenge(x), 400, "LOGIN-VALIDATION")
			}
			if j < len(todo)-1 || len(todo)-i == 2 {
				parts[partSwapped].proved("%s before %s: 400", short[x], short[m])
			}
		}
		for _, x := range []string{"pin", "mfa_authenticator"} {
			refused(parts[partLeftOut], "setup "+x, a.setup(x), 400, "LOGIN-VALIDATION")
		}
		refused(parts[partLeftOut], "the ticket as a token", a.session(a.ticket), 401, "SESSION-INVALID")
		if n := d.sessions(c, p); n != before {
			parts[partLeftOut].bad("%d sessions before %s, want %d", n, short[m], before)
		}
		parts[partLeftOut].proved("without %s: no session", short[m])

		// the right value of this step
		var code string
		switch m {
		case "pin":
			code = p.pin
		case "mfa_authenticator":
			code = p.app.code()
		default:
			if i > 0 || steps[0] == "identifier_password" {
				ch := ""
				if m == "phone_otp" {
					ch = channel
				}
				sent := 0
				for _, x := range parallel(40, func(int) *answer { b := *a; return b.call("challenge", m, ch) }) {
					if x.status != 202 || x.Sent == nil || !*x.Sent && x.ResendAfter < 1 {
						parts[part40].bad("asking for the code: %v", x)
					} else if *x.Sent {
						sent++
					}
				}
				if sent != 1 {
					parts[part40].bad("40 requests for a code at once: %d were sent", sent)
				}
				parts[part40].proved("%s asked 40×: sent once", short[m])
			}
			got := w.inbox.take(c, addressOf[m])
			if m == "phone_otp" && got.channel != channel {
				parts[partFull].bad("the code came by %s, asked for %s", got.channel, channel)
			}
			code = got.code
		}

		// 40 identical requests: same bytes, same signature
		body := ticketBody("step", a.ticket, m, code)
		w.contract.request("/login/step", body)
		head := a.sign("step", body)
		all := parallel(40, func(int) *answer { b := *a; return b.send("POST", "/login/step", body, head) })
		n, won, text := good(all)
		if n != 1 {
			parts[part40].bad("%s: %s", short[m], text)
			c.Fatalf("%s 40 times: %s", short[m], text)
		}
		for _, x := range all {
			if x != won && x.status != 401 && x.status != 429 && x.status != 400 {
				parts[part40].bad("%s: %v", short[m], x)
			}
		}
		parts[part40].proved("%s: %s", short[m], text)
		r = won
		refused(parts[partRepeated], short[m]+" again with the old ticket", a.send("POST", "/login/step", body, head), 401, "LOGIN-EXPIRED")
		if won.Ticket != "" {
			a.ticket = won.Ticket
			refused(parts[partRepeated], short[m]+" again with the new ticket", a.step(m, code), 400, "LOGIN-VALIDATION")
		}
		parts[partRepeated].proved("%s: old ticket 401, new ticket 400", short[m])
	}
	aal := 1
	if mfa && steps[0] == "identifier_password" {
		aal = 2
	}
	a.signedIn(d, p, r, aal, steps...)
	if n, l := d.sessions(c, p), d.one(c, sqlLogins, p.id); n > before+1 || l != 0 {
		c.Fatalf("%d sessions, before %d; %d login rows", n, before, l)
	}
	for _, m := range todo {
		if to := addressOf[m]; to != "" {
			if n := len(w.inbox.all(to, true)); n != 1 {
				parts[part40].bad("%d messages with a %s arrived, want 1", n, short[m])
			}
		}
	}
	parts[partFull].proved("200, session in the database, methods %v, AAL%d, login row gone", steps, aal)
}

func needed(m string) []string {
	if m == "mfa_authenticator" {
		return []string{m, "recovery_code"}
	}
	return []string{m}
}

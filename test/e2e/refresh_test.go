package e2e

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func testRefresh(t *testing.T) {
	d := newDB(t, "refresh")
	one := d.serve(t, `{}`)
	more := d.serve(t, `{"session":{"max_devices":{"web":3,"mobile":3}}}`)
	quick := d.serve(t, `{"session":{"retry_window":"2s","max_devices":{"web":3,"mobile":3}}}`)
	const cached = `{"cache":{"session_ttl":"3s"},"session":{"max_devices":{"web":3,"mobile":3}}}`
	here, there := d.serve(t, cached), d.serve(t, cached)

	login := func(c *C, s *server, kind string, p *person) (*app, *answer) {
		a := newApp(c, s, kind)
		return a, c.want("login", a.password(p), 200, "")
	}
	alive := func(a *app, token string) bool { return a.session(token).status == 200 }

	for _, kind := range []string{"mobile", "web"} {
		check(t, kind+": refresh gives a new pair, the old one is dead, a lost answer can be repeated for retry_window", "session 6", func(c *C) {
			p := d.create(c)
			a, first := login(c, quick, kind, p)
			r := c.want("refresh", a.refresh(first), 200, "")
			if r.SessionID != first.SessionID || r.AccountID != p.id.String() || r.AccessToken == first.AccessToken || r.RefreshToken == first.RefreshToken ||
				r.RefreshNonce == first.RefreshNonce || len(r.RefreshNonce) != 43 || r.RefreshUntil != first.RefreshUntil || !at(r.ExpiresAt).After(at(first.ExpiresAt)) {
				c.Fatalf("the answer of the refresh doesn't fit the login")
			}
			c.want("the old access token", a.session(first.AccessToken), 401, "SESSION-INVALID")
			c.want("the new access token", a.session(r.AccessToken), 200, "")
			lost := r
			r = c.want("the old refresh token again, as after a lost answer", a.refresh(first), 200, "")
			c.want("the pair of the lost answer", a.session(lost.AccessToken), 401, "SESSION-INVALID")
			c.want("its refresh token", a.refresh(lost), 401, "SESSION-INVALID")
			time.Sleep(2100 * time.Millisecond)
			c.want("the old refresh token after retry_window", a.refresh(first), 401, "SESSION-INVALID")
			c.want("the session is still there: the key was right", a.session(r.AccessToken), 200, "")
			r = c.want("the newest pair", a.refresh(r), 200, "")
			if d.sessions(c, p) != 1 {
				c.Errorf("%d sessions", d.sessions(c, p))
			}
			c.proved("200 with new tokens; old access token 401 at once; old refresh token 200 again within 2 s, then 401; 1 session")
		})
	}

	check(t, "web: two tabs and a reloaded page get the new nonce, nothing ends", "session 7", func(c *C) {
		p := d.create(c)
		a, first := login(c, more, "web", p)
		r := c.want("tab A", a.refresh(first), 200, "")
		old := c.want("tab B: the new cookie, the old nonce", a.refreshWith(r.RefreshToken, first.RefreshNonce), 409, "SESSION-NONCE-OLD")
		if old.Errors[0].Meta.RefreshNonce != r.RefreshNonce {
			c.Fatalf("the 409 doesn't carry the nonce of the cookie")
		}
		c.want("nothing ended", a.session(r.AccessToken), 200, "")
		r2 := c.want("tab B signs the nonce it got", a.refreshWith(r.RefreshToken, old.Errors[0].Meta.RefreshNonce), 200, "")
		reload := c.want("a reloaded page knows no nonce", a.refreshWith(r2.RefreshToken, ""), 409, "SESSION-NONCE-OLD")
		c.want("and signs the one it got", a.refreshWith(r2.RefreshToken, reload.Errors[0].Meta.RefreshNonce), 200, "")
		c.proved("409 SESSION-NONCE-OLD with meta.refresh_nonce, then 200; the session lives")
	})

	check(t, "a refresh token without the device key is useless and ends the session", "session 7", func(c *C) {
		n := 0
		for _, kind := range []string{"mobile", "web"} {
			for name, sign := range map[string]func(a, thief *app, body []byte) string{
				"the key of another device": func(_, thief *app, b []byte) string { return thief.dev.SignCall("shinkai/v1/session/refresh", b) },
				"no signature":              func(_, _ *app, _ []byte) string { return "" },
				"signed for another call":   func(a, _ *app, b []byte) string { return a.dev.SignCall("shinkai/v1/login/step", b) },
				"signed for another body":   func(a, _ *app, _ []byte) string { return a.dev.SignCall("shinkai/v1/session/refresh", []byte(`{}`)) },
			} {
				p := d.create(c)
				a, first := login(c, more, kind, p)
				other, stays := login(c, more, kind, p)
				b, h := a.refreshBody(first.RefreshToken, first.RefreshNonce)
				h["Device-Signature"] = sign(a, newApp(c, more, kind), b)
				got := c.want(kind+", "+name, a.send("POST", "/session/refresh", b, h), 401, "SESSION-INVALID")
				if unknown := a.refreshWith(strings.Repeat("A", 43), first.RefreshNonce); got.same() != unknown.same() {
					c.Errorf("%s, %s: the answer differs from the one for an unknown token", kind, name)
				}
				c.want("the session is ended", a.session(first.AccessToken), 401, "SESSION-INVALID")
				c.want("also for the owner", a.refresh(first), 401, "SESSION-INVALID")
				c.want("control: the other device of the person", other.session(stays.AccessToken), 200, "")
				if d.sessions(c, p) != 1 {
					c.Errorf("%d sessions, want the one of the other device", d.sessions(c, p))
				}
				n++
			}
		}
		c.proved("%d ways to refresh without the key: 401 like an unknown token, the session is deleted, the other device stays", n)
	})

	check(t, "40 refreshes at once leave exactly one working pair", "session 6", func(c *C) {
		text := ""
		for _, kind := range []string{"mobile", "web"} {
			p := d.create(c)
			a, first := login(c, more, kind, p)
			all := parallel(40, func(int) *answer { b := *a; return b.refresh(first) })
			n, _, got := good(all)
			pairs := 0
			for _, r := range all {
				if r.status != 200 {
					continue
				}
				works := alive(a, r.AccessToken)
				if works != (a.refresh(r).status == 200) {
					c.Errorf("half a pair works")
				}
				if works {
					pairs++
				}
			}
			if n == 0 || pairs != 1 || d.sessions(c, p) != 1 {
				c.Errorf("%s: %s; %d working pairs, %d sessions", kind, got, pairs, d.sessions(c, p))
			}
			text += fmt.Sprintf("%s: %s, 1 working pair; ", kind, got)
		}
		c.proved("%s1 session each", text)
	})

	check(t, "logout ends this session for real, twice and without a session it is 204, other devices stay", "logout 1, logout 2, logout 3", func(c *C) {
		p := d.create(c)
		web, w1 := login(c, more, "web", p)
		phone, m1 := login(c, more, "mobile", p)
		other, m2 := login(c, more, "mobile", p)
		c.want("web logout", web.logout(w1.AccessToken, w1.RefreshToken), 204, "")
		c.want("the access token", web.session(w1.AccessToken), 401, "SESSION-INVALID")
		c.want("the refresh token", web.refresh(w1), 401, "SESSION-INVALID")
		c.want("again", web.logout(w1.AccessToken, w1.RefreshToken), 204, "")
		c.want("without cookies", web.logout("", ""), 204, "")
		c.want("mobile logout by the access token", phone.logout(m1.AccessToken, ""), 204, "")
		c.want("the access token", phone.session(m1.AccessToken), 401, "SESSION-INVALID")
		c.want("the refresh token", phone.refresh(m1), 401, "SESSION-INVALID")
		c.want("without a token", phone.logout("", ""), 204, "")
		c.want("a made-up token", phone.logout(strings.Repeat("A", 43), ""), 204, "")
		if n := phone.plain("POST", "/v1/logout?token="+m2.AccessToken+"&access_token="+m2.AccessToken+"&refresh_token="+m2.RefreshToken, nil); n != 204 {
			c.Errorf("a logout with the tokens in the address answers %d", n)
		}
		c.want("the other device stays", other.session(m2.AccessToken), 200, "")
		if d.sessions(c, p) != 1 {
			c.Fatalf("%d rows, want only the other device", d.sessions(c, p))
		}
		// after a refresh whose answer was lost, the old refresh token still names the session
		r := c.want("refresh", other.refresh(m2), 200, "")
		c.want("logout by the refresh token before the current one", other.logout("", m2.RefreshToken), 204, "")
		c.want("the new access token", other.session(r.AccessToken), 401, "SESSION-INVALID")
		// a web page whose access cookie ran out has only the refresh cookie
		_, w2 := login(c, more, "web", p)
		c.want("logout with the refresh cookie alone", web.logout("", w2.RefreshToken), 204, "")
		c.want("the access token", web.session(w2.AccessToken), 401, "SESSION-INVALID")
		if d.sessions(c, p) != 0 {
			c.Errorf("%d rows are left", d.sessions(c, p))
		}
		c.proved("204 and both cookies removed; access and refresh token 401 at once; again, without a token and with a made-up one 204; the row is deleted; the other device lives until its own logout")
	})

	check(t, "logout and refresh from another website: 403, the session keeps working", "logout 4", func(c *C) {
		p := d.create(c)
		a, r := login(c, more, "web", p)
		cookies := a.tokens(r.AccessToken, r.RefreshToken)["Cookie"]
		n := 0
		for name, h := range map[string]map[string]string{
			"another website":       {"Origin": "https://evil.example"},
			"no origin":             {"Origin": "", "Sec-Fetch-Site": ""},
			"a hidden page":         {"Origin": ""},
			"origin null":           {"Origin": "null"},
			"a subdomain":           {"Origin": "https://x.app.example.com"},
			"the own host, by http": {"Origin": "http://app.example.com"},
		} {
			h["Cookie"], h["Content-Type"] = cookies, ""
			for _, path := range []string{"/logout", "/logout/all"} {
				got := c.want(path+" from "+name, a.send("POST", path, nil, h), 403, "ORIGIN-FORBIDDEN")
				if len(got.header.Values("Set-Cookie")) != 0 {
					c.Errorf("%s from %s removes the cookies", path, name)
				}
				n++
			}
			b, rh := a.refreshBody(r.RefreshToken, r.RefreshNonce)
			for k, v := range h {
				if k != "Content-Type" {
					rh[k] = v
				}
			}
			if got := a.send("POST", "/session/refresh", b, rh); got.status == 200 || len(got.header.Values("Set-Cookie")) != 0 {
				c.Errorf("refresh from %s: %v", name, got)
			}
			n++
		}
		for _, x := range []string{"GET", "PUT", "DELETE"} {
			if got := a.plain(x, "/v1/logout", map[string]string{"Cookie": cookies, "Origin": "https://app.example.com"}); got != 404 && got != 405 {
				c.Errorf("%s /v1/logout answers %d", x, got)
			}
		}
		c.want("the session", a.session(r.AccessToken), 200, "")
		c.want("the refresh token", a.refresh(r), 200, "")
		c.proved("%d requests: 403 without a changed cookie; GET, PUT and DELETE are no logout; the session and its refresh token work", n)
	})

	check(t, "sign out everywhere: every session and running login of the person ends", "logout 3", func(c *C) {
		pin := d.serve(c.T, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"session":{"max_devices":{"web":3,"mobile":3}}}`)
		p, q := d.create(c), d.create(c)
		first := newApp(c, pin, "mobile")
		first.enrol(p, first.password(p))
		in := func(kind string, p *person) (*app, *answer) {
			a := newApp(c, pin, kind)
			if r := a.password(p); r.status == 202 && r.Next.Action == "setup" {
				return a, a.enrol(p, r)
			}
			return a, c.want("PIN", a.step("pin", p.pin), 200, "")
		}
		web, w1 := in("web", p)
		phone, m1 := in("mobile", p)
		stranger, s1 := in("mobile", q)
		running := newApp(c, pin, "mobile")
		c.next("a login that waits for its PIN", running.password(p), "verify", "pin")
		c.want("without a session", newApp(c, pin, "mobile").logoutAll(""), 401, "SESSION-INVALID")
		c.want("with a refresh token", phone.logoutAll(m1.RefreshToken), 401, "SESSION-INVALID")
		c.want("nothing ended", phone.session(m1.AccessToken), 200, "")
		got := c.want("sign out everywhere", web.logoutAll(w1.AccessToken), 204, "")
		if len(got.header.Values("Set-Cookie")) != 2 {
			c.Errorf("the cookies of this browser are kept")
		}
		c.want("this device", web.session(w1.AccessToken), 401, "SESSION-INVALID")
		c.want("the other device", phone.session(m1.AccessToken), 401, "SESSION-INVALID")
		c.want("its refresh token", phone.refresh(m1), 401, "SESSION-INVALID")
		c.want("the running login", running.step("pin", p.pin), 401, "LOGIN-EXPIRED")
		c.want("again", web.logoutAll(w1.AccessToken), 401, "SESSION-INVALID")
		c.want("somebody else", stranger.session(s1.AccessToken), 200, "")
		if n, k := d.sessions(c, p), d.one(c, `SELECT count(*) FROM shinkai_devices WHERE account_id=$1`, p.id); n != 0 || k != 0 {
			c.Errorf("%d sessions and %d known devices are left", n, k)
		}
		c.proved("204; all sessions of the person 401, the running login 401 LOGIN-EXPIRED, no known device left; without a session 401; another person stays signed in")
	})

	check(t, "a logout during 40 refreshes: no session is left", "logout 6, session 8", func(c *C) {
		text := ""
		for _, kind := range []string{"mobile", "web"} {
			p := d.create(c)
			a, first := login(c, more, kind, p)
			all := parallel(41, func(i int) *answer {
				b := *a
				if i == 20 {
					return b.logout(first.AccessToken, first.RefreshToken)
				}
				return b.refresh(first)
			})
			_, _, text = good(all)
			for i, r := range all {
				if i != 20 && r.status == 200 && (alive(a, r.AccessToken) || a.refresh(r).status == 200) {
					c.Errorf("%s: a pair works after the logout", kind)
				}
			}
			if all[20].status != 204 || d.sessions(c, p) != 0 || alive(a, first.AccessToken) {
				c.Errorf("%s: logout %v, %d sessions", kind, all[20], d.sessions(c, p))
			}
		}
		c.proved("web and mobile, the last run: %s; afterwards no token works and no row is left", text)
	})

	check(t, "session cache on: logout and refresh count at once here, and within session_ttl on the other server", "logout 1, session 10", func(c *C) {
		p := d.create(c)
		for _, what := range []string{"logout", "refresh", "wrong device key", "sign out everywhere"} {
			a, r := login(c, here, "mobile", p)
			b := newAppLike(a, there)
			c.want("known at both servers", a.session(r.AccessToken), 200, "")
			c.want("known at both servers", b.session(r.AccessToken), 200, "")
			start := time.Now()
			switch what {
			case "logout":
				c.want(what, a.logout(r.AccessToken, ""), 204, "")
			case "refresh":
				c.want(what, a.refresh(r), 200, "")
			case "wrong device key":
				c.want(what, newApp(c, here, "mobile").refresh(r), 401, "SESSION-INVALID")
			default:
				c.want(what, a.logoutAll(r.AccessToken), 204, "")
			}
			c.want(what+": the access token on this server", a.session(r.AccessToken), 401, "SESSION-INVALID")
			if what != "refresh" {
				c.want(what+": the refresh token on the other server", b.refresh(r), 401, "SESSION-INVALID")
			}
			if got := b.session(r.AccessToken); got.status != 200 && time.Since(start) < 2*time.Second {
				c.Errorf("%s: the other server has no cache", what)
			}
			time.Sleep(3100*time.Millisecond - time.Since(start))
			c.want(what+": the access token on the other server after session_ttl", b.session(r.AccessToken), 401, "SESSION-INVALID")
		}
		c.proved("logout, refresh, a wrong device key and sign out everywhere: the old access token is 401 at once on the server that did it and after 3 s on the other; the refresh token is 401 at once on both")
	})

	check(t, "refresh ends with max_age and idle_timeout, and never renews the MFA time", "session 8, session 5", func(c *C) {
		aging := d.serve(c.T, `{"session":{"aal2_max_age":"1m","idle_timeout":"48h","max_devices":{"mobile":3}}}`)
		p := d.create(c)
		a, r := login(c, aging, "mobile", p)
		d.arrange(c, `UPDATE shinkai_sessions SET aal=2, mfa_proved_at=now()-interval '30 seconds' WHERE id=$1`, r.SessionID)
		if x := c.want("refresh", a.refresh(r), 200, ""); x.AAL != 2 {
			c.Fatalf("control: AAL%d", x.AAL)
		} else {
			r = x
		}
		d.arrange(c, `UPDATE shinkai_sessions SET mfa_proved_at=now()-interval '61 seconds' WHERE id=$1`, r.SessionID)
		if x := c.want("refresh after aal2_max_age", a.refresh(r), 200, ""); x.AAL != 1 || a.session(x.AccessToken).AAL != 1 {
			c.Errorf("a refresh renewed the MFA time: AAL%d", x.AAL)
		} else {
			r = x
		}
		d.arrange(c, `UPDATE shinkai_sessions SET refreshed_at=now()-interval '49 hours' WHERE id=$1`, r.SessionID)
		c.want("after idle_timeout", a.refresh(r), 401, "SESSION-INVALID")
		d.arrange(c, `UPDATE shinkai_sessions SET refreshed_at=now(), created_at=now()-interval '169 hours' WHERE id=$1`, r.SessionID)
		c.want("after max_age", a.refresh(r), 401, "SESSION-INVALID")
		d.arrange(c, `UPDATE shinkai_sessions SET created_at=now()-interval '167 hours 30 minutes' WHERE id=$1`, r.SessionID)
		x := c.want("30 minutes before max_age", a.refresh(r), 200, "")
		if left := time.Until(at(x.ExpiresAt)); left > 30*time.Minute || left < 29*time.Minute || x.ExpiresAt != x.RefreshUntil {
			c.Errorf("the access token ends in %v, the session in 30 minutes", left)
		}
		c.proved("AAL2 stays 2 within aal2_max_age and is 1 after it, also in GET /session; 401 after idle_timeout and after max_age; the last access token ends with the session")
	})

	check(t, "a lost device key: the session is dead, the device is a new one", "session 9", func(c *C) {
		p := d.create(c)
		a, r := login(c, one, "mobile", p)
		fresh := newApp(c, one, "mobile") // the same phone after the app was installed again
		c.want("refresh with the new key", fresh.refresh(r), 401, "SESSION-INVALID")
		c.want("the session", a.session(r.AccessToken), 401, "SESSION-INVALID")
		n := c.want("login with the new key", fresh.password(p), 200, "")
		if k := d.one(c, `SELECT count(*) FROM shinkai_devices WHERE account_id=$1`, p.id); k != 2 {
			c.Errorf("%d known devices, want the old and the new one", k)
		}
		if k := d.one(c, `SELECT count(*) FROM shinkai_notices WHERE account_id=$1 AND name='new_device'`, p.id); k != 1 {
			c.Errorf("%d notices about a new device", k)
		}
		// browser data cleared: nothing is left to send. The next login of this type takes the place
		again, m := login(c, one, "mobile", p)
		c.want("the session of the lost key", fresh.session(n.AccessToken), 401, "SESSION-INVALID")
		c.want("its refresh token", fresh.refresh(n), 401, "SESSION-INVALID")
		c.want("the new session", again.session(m.AccessToken), 200, "")
		c.proved("refresh with another key 401 and the session is gone; the login with the new key is a new device with its notice; the next login of the type replaces a session that lost its tokens")
	})

	check(t, "what a session stores about the device: the browser name, and the address only as a hash", "", func(c *C) {
		p := d.create(c)
		a := newApp(c, more, "web")
		long := "Mozilla/5.0 (X11; Linux x86_64) " + strings.Repeat("x", 300)
		a.header = map[string]string{"User-Agent": long}
		r := c.want("login", a.password(p), 200, "")
		row := func() (agent, hash, all string) {
			c.must(d.pool.QueryRow(c.Context(), `SELECT user_agent, encode(last_ip_hash, 'hex'), s::text FROM shinkai_sessions s WHERE id=$1`, r.SessionID).Scan(&agent, &hash, &all))
			return
		}
		agent, first, all := row()
		if agent != long[:200] || len(first) != 64 || strings.Contains(all, a.ip) {
			c.Fatalf("user agent of %d characters, address hash %q", len(agent), first)
		}
		a.header, a.ip = map[string]string{"User-Agent": "Firefox"}, "10.200.200.200"
		c.want("refresh from another address", a.refresh(r), 200, "")
		if agent, second, all := row(); agent != "Firefox" || second == first || len(second) != 64 || strings.Contains(all, a.ip) {
			c.Errorf("after the refresh: %q, the hash changed: %v", agent, second != first)
		}
		c.proved("User-Agent cut at 200 characters, replaced at the refresh; the address is a 32 byte hash that changes with it and is nowhere in the row")
	})
}

func at(text string) time.Time {
	t, _ := time.Parse(time.RFC3339, text)
	return t
}

// plain sends a request that is not in the contract, without a body, and returns only the status.
func (a *app) plain(method, path string, header map[string]string) int {
	req, err := http.NewRequest(method, a.s.url+path, nil)
	if err != nil {
		return 0
	}
	req.Header.Set("X-Forwarded-For", a.ip)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	res, err := w.http.Do(req)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

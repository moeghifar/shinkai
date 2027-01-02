package security

import (
	crand "crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

// pair is what a device keeps after a login or a refresh.
type pair struct{ session, access, refresh, nonce string }

func (c *client) pair(a answer) pair {
	c.s.t.Helper()
	if a.status != 200 {
		c.s.t.Fatalf("no session: %v %s", a, a.body)
	}
	p := pair{a.field("session_id"), a.field("access_token"), a.field("refresh_token"), a.field("refresh_nonce")}
	if c.typ == "web" {
		cs := cookies(a)
		p.access, p.refresh = cs["__Host-shinkai"][:43], cs["__Host-shinkai-refresh"][:43]
	}
	return p
}

func (c *client) login(email string) pair {
	c.s.t.Helper()
	return c.pair(notBusy(func() answer { return c.password(email, password) }))
}

func cookie(p pair) change {
	return header("Cookie", "__Host-shinkai="+p.access+"; __Host-shinkai-refresh="+p.refresh)
}

// refreshCall is the request of this device for these tokens: the body, and the headers with its signature.
func (c *client) refreshCall(p pair) ([]byte, []change) {
	m, with := object{"refresh_token": p.refresh}, []change(nil)
	if c.typ == "web" {
		m, with = object{"refresh_nonce": p.nonce}, []change{header("Cookie", "__Host-shinkai-refresh="+p.refresh)}
	}
	b, _ := json.Marshal(m)
	return b, append(with, header("Device-Signature", c.dev.SignCall("shinkai/v1/session/refresh", b)))
}

func (c *client) refresh(p pair, more ...change) answer {
	c.s.t.Helper()
	b, with := c.refreshCall(p)
	return c.send("POST", "/v1/session/refresh", b, append(with, more...)...)
}

func (c *client) logout(p pair, more ...change) answer {
	c.s.t.Helper()
	with := []change{header("Authorization", "Bearer "+p.refresh)}
	if c.typ == "web" {
		with = []change{cookie(p)}
	}
	return c.send("POST", "/v1/logout", nil, append(with, more...)...)
}

func (c *client) works(p pair) bool { return c.session(p.access).status == 200 }

var requestID = regexp.MustCompile(`"id":"[^"]*",?`)

// seen is everything of an answer that a client can tell apart, without what is random by design.
func seen(a answer) string {
	h := a.header.Clone()
	for _, k := range []string{"Date", "X-Request-Id", "Content-Length"} {
		h.Del(k)
	}
	return fmt.Sprintf("%d %v %s", a.status, h, requestID.ReplaceAllString(string(a.body), ""))
}

// both runs an attack without and with the session cache.
func both(t *testing.T, f func(t *testing.T, s *svc), more ...object) {
	for name, cache := range map[string]object{"cache off": {}, "cache on": {"cache": object{"session_ttl": "30s"}}} {
		t.Run(name, func(t *testing.T) {
			f(t, newService(t, append([]object{{"session": object{"max_devices": object{"web": 5, "mobile": 5}}}, cache}, more...)...))
		})
	}
}

func (s *svc) sessions(id uuid.UUID) int {
	return scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE account_id = $1`, id)
}

// A refresh token without the key of its device: nothing comes back, and the session is ended.
func TestRefreshTokenAlone(t *testing.T) {
	both(t, func(t *testing.T, s *svc) {
		id := s.person("ana@example.com")
		for _, typ := range []string{"mobile", "web"} {
			attacks := map[string]func(owner, thief *client, p pair) answer{
				"no signature": func(_, thief *client, p pair) answer {
					return thief.refresh(p, func(r *http.Request) { r.Header.Del("Device-Signature") })
				},
				"empty signature": func(_, thief *client, p pair) answer { return thief.refresh(p, header("Device-Signature", "")) },
				"garbage": func(_, thief *client, p pair) answer {
					return thief.refresh(p, header("Device-Signature", strings.Repeat("A", 86)))
				},
				"the key of a thief":            func(_, thief *client, p pair) answer { return thief.refresh(p) },
				"the access token as signature": func(_, thief *client, p pair) answer { return thief.refresh(p, header("Device-Signature", p.access)) },
				"a signature of the owner for a login step": func(owner, thief *client, p pair) answer {
					b, _ := owner.refreshCall(p)
					return thief.refresh(p, header("Device-Signature", owner.dev.SignCall("shinkai/v1/login/step", b)))
				},
				"a signature of the owner over another body": func(owner, thief *client, p pair) answer {
					return thief.refresh(p, header("Device-Signature", owner.dev.SignCall("shinkai/v1/session/refresh", []byte(`{}`))))
				},
				"a signature of the owner from the login": func(owner, thief *client, p pair) answer {
					return thief.refresh(p, header("Device-Signature", firstSig(owner.firstBody("identifier_password", "ana@example.com", password))))
				},
			}
			for name, attack := range attacks {
				owner, other, thief := s.client(), s.client(), s.client()
				owner.typ, other.typ, thief.typ = typ, typ, typ
				p, stays := owner.login("ana@example.com"), other.login("ana@example.com")
				unknown := p
				unknown.refresh = strings.Repeat("A", 43)
				a, b := attack(owner, thief, p), attack(owner, thief, unknown)
				want(t, typ+", "+name, a, 401, "SESSION-INVALID")
				if seen(a) != seen(b) {
					t.Errorf("%s, %s: a real token answers differently from an unknown one:\n%s\n%s", typ, name, seen(a), seen(b))
				}
				if len(a.header["Set-Cookie"]) != 0 || strings.Contains(string(a.body), "token") || strings.Contains(string(a.body), "nonce") {
					t.Errorf("%s, %s: the answer gives something away: %s", typ, name, a.body)
				}
				if owner.works(p) || scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE id = $1`, p.session) != 0 {
					t.Errorf("%s, %s: the session lives on", typ, name)
				}
				want(t, "the owner afterwards", owner.refresh(p), 401, "SESSION-INVALID")
				if !other.works(stays) {
					t.Errorf("%s, %s: another device of the person was signed out", typ, name)
				}
				s.exec(`DELETE FROM shinkai_sessions`)
			}
		}
		if s.sessions(id) != 0 {
			t.Error("sessions are left")
		}

		// the way of the token: a web token in a body, a mobile token in a cookie. Without the key both are theft
		w, m := s.client(), s.client()
		w.typ = "web"
		pw, pm := w.login("ana@example.com"), m.login("ana@example.com")
		asPhone, _ := json.Marshal(object{"refresh_token": pw.refresh})
		want(t, "web token in a body, right key", m.send("POST", "/v1/session/refresh", asPhone, header("Device-Signature", w.dev.SignCall("shinkai/v1/session/refresh", asPhone))), 403, "ORIGIN-FORBIDDEN")
		asWeb, _ := json.Marshal(object{"refresh_nonce": pm.nonce})
		want(t, "mobile token in a cookie, right key", w.send("POST", "/v1/session/refresh", asWeb, header("Cookie", "__Host-shinkai-refresh="+pm.refresh),
			header("Device-Signature", m.dev.SignCall("shinkai/v1/session/refresh", asWeb))), 403, "ORIGIN-FORBIDDEN")
		if !w.works(pw) || !m.works(pm) {
			t.Error("a token that travelled the wrong way with the right key ended its session")
		}
		want(t, "the access token as refresh token", m.refresh(pair{refresh: pm.access}), 401, "SESSION-INVALID")
		if !m.works(pm) {
			t.Error("an access token in the place of the refresh token ended the session")
		}
	})
}

// A recorded refresh request, sent again: only within retry_window, and never with a newer token.
func TestRefreshReplay(t *testing.T) {
	both(t, func(t *testing.T, s *svc) {
		s.person("ana@example.com")
		for _, typ := range []string{"mobile", "web"} {
			c := s.client()
			c.typ = typ
			p := c.login("ana@example.com")
			body, with := c.refreshCall(p) // the attacker has all of it: token, body and signature
			replay := func() answer {
				x := s.client() // another machine, with everything that was on the wire
				x.typ = typ
				return x.send("POST", "/v1/session/refresh", body, with...)
			}
			first := c.pair(c.refresh(p))
			again := replay()
			t.Logf("NOTE %s: a complete recorded request, sent again within retry_window: %v (the answer for a lost one)", typ, again)
			newest := first
			if again.status == 200 {
				newest = c.pair(again)
				if c.works(first) {
					t.Errorf("%s: two pairs work after the repeat", typ)
				}
			}
			time.Sleep(1100 * time.Millisecond)
			late := replay()
			want(t, typ+": the recorded request after retry_window", late, 401, "SESSION-INVALID")
			if !c.works(newest) {
				t.Errorf("%s: a late replay ended the session", typ)
			}
			// with the newest token the old body and signature are worth nothing
			if typ == "web" {
				a := s.client().send("POST", "/v1/session/refresh", body, header("Origin", s.base), header("Cookie", "__Host-shinkai-refresh="+newest.refresh), with[1])
				want(t, "old body and signature with the newest cookie", a, 409, "SESSION-NONCE-OLD")
				if len(a.header["Set-Cookie"]) != 0 || strings.Contains(string(a.body), "_token") || !c.works(newest) {
					t.Errorf("the 409 gives tokens, or ended the session: %s", a.body)
				}
				// the nonce it names needs a new signature, which only the device can make
				var doc struct {
					Errors []struct{ Meta map[string]string }
				}
				json.Unmarshal(a.body, &doc)
				next, _ := json.Marshal(object{"refresh_nonce": doc.Errors[0].Meta["refresh_nonce"]})
				a = s.client().send("POST", "/v1/session/refresh", next, header("Origin", s.base), header("Cookie", "__Host-shinkai-refresh="+newest.refresh), with[1])
				want(t, "the new nonce with the old signature", a, 401, "SESSION-INVALID")
				if c.works(newest) {
					t.Error("a wrong signature over the new nonce didn't end the session")
				}
			}
		}
	}, object{"session": object{"retry_window": "1s"}})
}

// Many refreshes at the same moment, alone and against a logout and against every change of the account.
func TestRefreshRaces(t *testing.T) {
	both(t, func(t *testing.T, s *svc) {
		id := s.person("ana@example.com")
		for _, typ := range []string{"mobile", "web"} {
			c := s.client()
			c.typ = typ
			p := c.login("ana@example.com")
			all := parallel(40, func(int) answer { return c.refresh(p) })
			pairs := 0
			for _, a := range all {
				if a.status != 200 {
					continue
				}
				x := c.pair(a)
				access, refresh := c.works(x), c.refresh(x).status == 200
				if access != refresh {
					t.Errorf("%s: half a pair works", typ)
				}
				if access {
					pairs++
				}
			}
			if pairs != 1 || s.sessions(id) != 1 || c.works(p) {
				t.Errorf("%s, 40 refreshes at once: %v, %d working pairs, %d rows", typ, tally(all), pairs, s.sessions(id))
			}
			s.exec(`DELETE FROM shinkai_sessions`)
		}

		ends := map[string]func(c *client, p pair){
			"logout":             func(c *client, p pair) { want(t, "logout", c.logout(p), 204, "") },
			"suspended with SQL": func(*client, pair) { s.exec(`UPDATE shinkai_accounts SET status = 'suspended' WHERE id = $1`, id) },
			"new session_version": func(*client, pair) {
				s.exec(`UPDATE shinkai_accounts SET session_version = session_version + 1 WHERE id = $1`, id)
			},
			"ResetMFA": func(*client, pair) {
				if err := s.pkg().Account.ResetMFA(ctx, id); err != nil {
					t.Error(err)
				}
			},
			"Session.EndAll": func(*client, pair) {
				if err := s.pkg().Session.EndAll(ctx, id); err != nil {
					t.Error(err)
				}
			},
		}
		for name, end := range ends {
			for round := range 3 {
				s.exec(`UPDATE shinkai_accounts SET status = 'active' WHERE id = $1`, id)
				c := s.client()
				if round == 1 {
					c.typ = "web"
				}
				p := c.login("ana@example.com")
				all := parallel(41, func(i int) answer {
					if i == 40 {
						time.Sleep(time.Duration(rand.IntN(8)) * time.Millisecond)
						end(c, p)
						return answer{}
					}
					time.Sleep(time.Duration(rand.IntN(8)) * time.Millisecond)
					return c.refresh(p)
				})[:40]
				if live := s.liveSessions(id); live != 0 {
					t.Errorf("%s: %d sessions live afterwards: %v", name, live, tally(all))
				}
				for _, a := range all {
					if a.status != 200 {
						continue
					}
					if x := c.pair(a); c.works(x) || c.refresh(x).status == 200 {
						t.Errorf("%s: a pair of a refresh works afterwards", name)
					}
				}
				if c.works(p) {
					t.Errorf("%s: the old access token works", name)
				}
			}
		}
		s.exec(`UPDATE shinkai_accounts SET status = 'active' WHERE id = $1`, id)
		if p := s.client().login("ana@example.com"); !s.client().works(p) {
			t.Error("control: no login afterwards")
		}
	}, object{"methods": object{"identifier_password": object{"max_wait": "10s", "throttle": object{"tries_per_delay": 100}}}})
}

// Logout and refresh from a browser: other websites, planted cookies, tokens in the address.
func TestLogoutAndRefreshFromTheWeb(t *testing.T) {
	both(t, func(t *testing.T, s *svc) {
		id := s.person("ana@example.com")
		s.person("eve@example.com")
		w := s.client()
		w.typ = "web"
		p := w.login("ana@example.com")
		origin := func(v ...string) change {
			return func(r *http.Request) {
				r.Header.Del("Origin")
				for _, o := range v {
					r.Header.Add("Origin", o)
				}
			}
		}
		foreign := map[string]change{
			"another website":   origin("https://evil.example"),
			"no origin":         origin(),
			"null":              origin("null"),
			"a subdomain":       origin("https://x.app.example.com"),
			"trusted as prefix": origin("https://app.example.com.evil.example"),
			"trusted, http":     origin("http://app.example.com"),
			"two origins":       origin("https://app.example.com", "https://evil.example"),
			"own host, https":   origin("https://" + strings.TrimPrefix(s.base, "http://")),
			"a hidden page":     func(r *http.Request) { r.Header.Del("Origin"); r.Header.Set("Sec-Fetch-Site", "cross-site") },
			"a form": func(r *http.Request) {
				r.Header.Set("Origin", "https://evil.example")
				r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			},
		}
		for name, f := range foreign {
			for _, path := range []string{"/v1/logout", "/v1/logout/all"} {
				a := w.send("POST", path, nil, cookie(p), f)
				want(t, path+" from "+name, a, 403, "ORIGIN-FORBIDDEN")
				if len(a.header["Set-Cookie"]) != 0 {
					t.Errorf("%s from %s changes the cookies", path, name)
				}
			}
			if a := w.refresh(p, f); a.status == 200 || len(a.header["Set-Cookie"]) != 0 {
				t.Errorf("refresh from %s: %v", name, a)
			}
		}
		for _, m := range []string{"GET", "HEAD", "PUT", "DELETE", "PATCH"} {
			for _, path := range []string{"/v1/logout", "/v1/logout/all", "/v1/session/refresh"} {
				if a := w.send(m, path, nil, cookie(p)); a.status != 404 && a.status != 405 {
					t.Errorf("%s %s: %v", m, path, a)
				}
			}
		}
		// a token in the address or in a body is never read
		none := s.client()
		for name, a := range map[string]answer{
			"logout, tokens in the address": none.send("POST", "/v1/logout?token="+p.access+"&access_token="+p.access+"&refresh_token="+p.refresh+"&__Host-shinkai="+p.access, nil),
			"logout, tokens in a body":      none.send("POST", "/v1/logout", []byte(`{"access_token":"`+p.access+`","refresh_token":"`+p.refresh+`"}`)),
			"logout, token as Basic":        none.send("POST", "/v1/logout", nil, header("Authorization", "Basic "+p.refresh)),
			"logout, token in a header":     none.send("POST", "/v1/logout", nil, header("X-Access-Token", p.access), header("X-Auth-Token", p.refresh)),
		} {
			want(t, name, a, 204, "")
		}
		b, with := w.refreshCall(p)
		want(t, "refresh, the cookie value in the address", w.send("POST", "/v1/session/refresh?refresh_token="+p.refresh+"&__Host-shinkai-refresh="+p.refresh, b, with[1]), 401, "SESSION-INVALID")
		want(t, "everywhere, token in the address", none.send("POST", "/v1/logout/all?access_token="+p.access, nil), 401, "SESSION-INVALID")
		if !w.works(p) || s.sessions(id) != 1 {
			t.Fatal("one of these requests ended the session")
		}

		// planted cookies: the tokens of the attacker in the browser of the victim
		evil := s.client()
		evil.typ = "web"
		pe := evil.login("eve@example.com")
		a := w.refresh(pair{refresh: pe.refresh, nonce: p.nonce})
		want(t, "the refresh cookie of the attacker, signed by the victim", a, 401, "SESSION-INVALID")
		if len(a.header["Set-Cookie"]) != 0 || evil.works(pe) {
			t.Error("a planted refresh cookie was turned into new cookies, or the session of the attacker lives on")
		}
		pe = evil.login("eve@example.com")
		a = w.send("POST", "/v1/session/refresh", b, append(with, header("Cookie", "__Host-shinkai="+pe.access+"; __Host-shinkai-refresh="+p.refresh))...)
		fresh := w.pair(a)
		if fresh.access == pe.access || fresh.refresh == p.refresh || len(a.header["Set-Cookie"]) != 2 || !w.works(fresh) {
			t.Error("a refresh keeps a planted access cookie")
		}
		if who := w.session(fresh.access); who.field("account_id") != id.String() {
			t.Errorf("the refreshed session belongs to %s", who.field("account_id"))
		}
		for name, c := range map[string]string{
			"two refresh cookies":                "__Host-shinkai-refresh=" + fresh.refresh + "; __Host-shinkai-refresh=" + pe.refresh,
			"two refresh cookies, the same":      "__Host-shinkai-refresh=" + fresh.refresh + "; __Host-shinkai-refresh=" + fresh.refresh,
			"the token without the prefix":       "shinkai-refresh=" + fresh.refresh,
			"the token in the access cookie":     "__Host-shinkai=" + fresh.refresh,
			"a cookie with another first letter": "__host-shinkai-refresh=" + fresh.refresh,
		} {
			body, with := w.refreshCall(fresh)
			want(t, "refresh with "+name, w.send("POST", "/v1/session/refresh", body, with[1], header("Cookie", c)), 401, "SESSION-INVALID")
		}
		if !w.works(fresh) {
			t.Error("strange cookies ended the session")
		}

		// a real logout: both cookies go, with the attributes they were set with, and both tokens are dead
		a = w.logout(fresh)
		want(t, "logout", a, 204, "")
		if !slices.Equal(a.header["Set-Cookie"], []string{"__Host-shinkai=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax",
			"__Host-shinkai-refresh=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict"}) {
			t.Errorf("cookies after the logout: %q", a.header["Set-Cookie"])
		}
		if w.works(fresh) || w.refresh(fresh).status != 401 || s.sessions(id) != 0 {
			t.Error("the session lives after the logout")
		}
		want(t, "logout again", w.logout(fresh), 204, "")
		want(t, "logout of a phone sets no cookie", none.logout(pair{refresh: strings.Repeat("A", 43)}), 204, "")
		if !evil.works(pe) {
			t.Error("the logout of one person ended the session of another")
		}
		// the logout of one person with the token of another in the same request ends what is named, nothing else
		want(t, "sign out everywhere without a session", w.send("POST", "/v1/logout/all", nil, cookie(fresh)), 401, "SESSION-INVALID")
		if !evil.works(pe) {
			t.Error("a dead session signed somebody else out")
		}
	}, object{"trusted_origins": []string{"https://app.example.com"}})
}

// Unknown, signed out, refreshed away, expired, ended by theft: one answer, and no difference in time.
func TestDeadTokensLookTheSame(t *testing.T) {
	both(t, func(t *testing.T, s *svc) {
		s.person("ana@example.com")
		type held struct {
			c *client
			p pair
		}
		in := func() held { c := s.client(); return held{c, c.login("ana@example.com")} } // each on its own device
		c := s.client()
		random := func() string { b := make([]byte, 32); crand.Read(b); return base64.RawURLEncoding.EncodeToString(b) }
		dead := map[string]held{"never existed": {c, pair{access: random(), refresh: random()}}}
		x := in()
		want(t, "logout", x.c.logout(x.p), 204, "")
		dead["signed out"] = x
		x = in()
		lost := x.c.pair(x.c.refresh(x.p))
		x.c.pair(x.c.refresh(x.p)) // the answer of the first one was lost
		dead["the pair of a lost answer"] = held{x.c, lost}
		x = in()
		s.client().refresh(x.p)
		dead["ended by a wrong key"] = x
		x = in()
		s.exec(`UPDATE shinkai_sessions SET created_at = created_at - interval '8 days', expires_at = now() WHERE id = $1`, x.p.session)
		dead["older than max_age"] = x
		x = in()
		s.exec(`UPDATE shinkai_sessions SET refreshed_at = refreshed_at - interval '8 days', expires_at = now() WHERE id = $1`, x.p.session)
		dead["idle for too long"] = x
		x = in()
		newest := x.c.pair(x.c.refresh(x.p))
		s.exec(`UPDATE shinkai_sessions SET refreshed_at = refreshed_at - interval '2 minutes' WHERE id = $1`, x.p.session)
		dead["before the current one, after retry_window"] = x

		checks, refreshes := map[string]string{}, map[string]string{}
		for name, x := range dead {
			checks[seen(x.c.session(x.p.access))] = name
			refreshes[seen(x.c.refresh(x.p))] = name
		}
		if !x.c.works(newest) {
			t.Error("an old refresh token with the right key ended the session")
		}
		for name, x := range dead {
			want(t, "logout with "+name, x.c.logout(x.p), 204, "")
		}
		if len(checks) != 1 || len(refreshes) != 1 {
			t.Errorf("dead tokens can be told apart: %d answers of the check, %d of the refresh\n%v\n%v", len(checks), len(refreshes), checks, refreshes)
		}
		for a := range refreshes {
			if !strings.HasPrefix(a, "401 ") || !strings.Contains(a, "SESSION-INVALID") {
				t.Errorf("a dead refresh token gets %s", a)
			}
		}

		// time: an unknown token against one of a session that ended. Both are one query that finds nothing
		a, b := dead["never existed"].p, dead["signed out"].p
		var ta, tb []time.Duration
		for range 40 {
			ta, tb = append(ta, c.refresh(a).took), append(tb, c.refresh(b).took)
		}
		slices.Sort(ta)
		slices.Sort(tb)
		diff := (ta[20] - tb[20]).Abs()
		t.Logf("median refresh: unknown token %v, signed-out token %v", ta[20], tb[20])
		if diff > 5*time.Millisecond {
			t.Errorf("an unknown and an ended refresh token differ by %v in time", diff)
		}
	}, object{"rate_limit": object{"refresh_per_ip": "10000/1m"}})
}

// The log of the service with show.log: events for unknown tokens are few, and no event or line shows a token.
func TestSessionEventsAreLimited(t *testing.T) {
	s := newService(t, object{"show": object{"log": true}, "session": object{"max_devices": object{"mobile": 5}}})
	id := s.person("ana@example.com")
	c := s.client()
	p := c.login("ana@example.com")
	var tokens []string
	count := func(text string) int { return strings.Count(s.log.String(), text) }
	for i := range 60 {
		tk := fmt.Sprintf("%043d", i)
		tokens = append(tokens, tk)
		switch i % 3 {
		case 0:
			want(t, "check", c.session(tk), 401, "SESSION-INVALID")
		case 1:
			want(t, "refresh", c.refresh(pair{refresh: tk}), 401, "SESSION-INVALID")
		default:
			want(t, "logout", c.logout(pair{refresh: tk}), 204, "")
		}
	}
	for range 30 {
		want(t, "no token", c.send("GET", "/v1/session", nil), 401, "SESSION-INVALID")
		want(t, "no token", c.send("POST", "/v1/logout", nil), 204, "")
	}
	time.Sleep(200 * time.Millisecond)
	if n := count(`"reason":"unknown_token"`); n != 10 {
		t.Errorf("%d events for 60 unknown tokens and 60 requests without one from one address, want 10", n)
	}
	other := s.client() // another address has its own count
	want(t, "check", other.session(tokens[0]), 401, "SESSION-INVALID")
	time.Sleep(100 * time.Millisecond)
	if n := count(`"reason":"unknown_token"`); n != 11 || count(`"ip":"`+other.ip+`"`) == 0 {
		t.Errorf("%d events after one more from another address, want 11", n)
	}

	// what a theft looks like in the log: the account, the reason, the address of the request. Never a token
	thief := s.client()
	want(t, "wrong key", thief.refresh(p), 401, "SESSION-INVALID")
	fresh := c.login("ana@example.com")
	next := c.pair(c.refresh(fresh))
	want(t, "logout", c.logout(next), 204, "")
	time.Sleep(200 * time.Millisecond)
	log := s.log.String()
	for _, line := range []string{
		`"action":"refresh","method":"","result":"SESSION-INVALID","reason":"wrong_device","account_id":"` + id.String() + `","ip":"` + thief.ip + `"`,
		`"action":"refresh","method":"","result":"ok","reason":"","account_id":"` + id.String() + `"`,
		`"action":"logout","method":"","result":"ok","reason":"","account_id":"` + id.String() + `"`,
	} {
		if !strings.Contains(log, line) {
			t.Errorf("no event %s", line)
		}
	}
	for _, tk := range append(tokens, p.access, p.refresh, p.nonce, fresh.access, fresh.refresh, next.access, next.refresh, next.nonce) {
		if strings.Contains(log, tk) {
			t.Fatalf("the log shows a token or a nonce")
		}
	}
	// and the database has the address only as a hash
	c.login("ana@example.com")
	if row := scan[string](s, `SELECT string_agg(x::text, ' ') FROM shinkai_sessions x`); strings.Contains(row, c.ip) || !strings.Contains(row, "Go-http-client") {
		t.Errorf("the session row shows the address, or no browser name: %.300s", row)
	}
	if n := scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE octet_length(last_ip_hash) = 32 AND char_length(user_agent) <= 200`); n != 1 {
		t.Errorf("%d sessions with a hashed address", n)
	}
}

// The device lost its key: the session is dead, and the device is a new one.
func TestLostDeviceKeyOverHTTP(t *testing.T) {
	both(t, func(t *testing.T, s *svc) {
		id := s.person("ana@example.com")
		old := s.client()
		p := old.login("ana@example.com")
		mails := s.mail.total()
		fresh := s.client() // the same phone with a new key: the app was installed again, the refresh token came back from a backup
		want(t, "refresh with the new key", fresh.refresh(p), 401, "SESSION-INVALID")
		if old.works(p) || s.sessions(id) != 0 {
			t.Error("the session lives on without its key")
		}
		n := fresh.login("ana@example.com")
		if !fresh.works(n) || scan[int](s, `SELECT count(*) FROM shinkai_devices WHERE account_id = $1`, id) != 2 {
			t.Error("the login with the new key is not the login of a new device")
		}
		for range 100 {
			if s.mail.total() > mails {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		if got := s.mail.all("ana@example.com"); s.mail.total() != mails+1 || len(s.mail.codes("ana@example.com")) != 0 || len(got) == 0 {
			t.Errorf("%d mails after the login of the new device, want the notice", s.mail.total()-mails)
		}
		// nothing moves a session to another key
		for name, b := range map[string]string{
			"a key in the body":   `{"refresh_token":"` + n.refresh + `","device":{"type":"mobile","key":"` + old.dev.PublicKey() + `"}}`,
			"a key as a field":    `{"refresh_token":"` + n.refresh + `","key":"` + old.dev.PublicKey() + `"}`,
			"a session id":        `{"refresh_token":"` + n.refresh + `","session_id":"` + n.session + `"}`,
			"an account id":       `{"refresh_token":"` + n.refresh + `","account_id":"` + id.String() + `"}`,
			"the token as a list": `{"refresh_token":["` + n.refresh + `"]}`,
		} {
			a := old.send("POST", "/v1/session/refresh", []byte(b), header("Device-Signature", old.dev.SignCall("shinkai/v1/session/refresh", []byte(b))))
			want(t, name, a, 400, "SESSION-VALIDATION")
		}
		if !fresh.works(n) {
			t.Error("a refused body ended the session")
		}
	}, object{"session": object{"max_devices": object{"mobile": 1}}})
}

// The clean-up of the worker: sessions that ran out, known devices that were not used, and the counts of a closed account.
func TestCleanUpOfSessionsAndCounts(t *testing.T) {
	s := newService(t, object{"session": object{"idle_timeout": "48h", "max_devices": object{"mobile": 9}}})
	stay, leave := s.person("ana@example.com"), s.person("gone@example.com")
	c := s.client()
	keep, old, idle, out := c.login("ana@example.com"), s.client().login("ana@example.com"), s.client().login("ana@example.com"), s.client().login("ana@example.com")
	wc := s.client()
	waiting := wc.login("ana@example.com") // the access token ran out, a refresh is still possible
	s.client().login("gone@example.com")
	want(t, "logout", c.logout(out), 204, "")
	if n := scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE id = $1`, out.session); n != 0 {
		t.Error("a logout keeps the row until the clean-up")
	}
	s.exec(`UPDATE shinkai_sessions SET created_at = now() - interval '169 hours', expires_at = now() WHERE id = $1`, old.session)
	s.exec(`UPDATE shinkai_sessions SET refreshed_at = now() - interval '49 hours', expires_at = now() WHERE id = $1`, idle.session)
	s.exec(`UPDATE shinkai_sessions SET expires_at = now() WHERE id = $1`, waiting.session)
	s.exec(`UPDATE shinkai_devices SET last_login_at = now() - interval '91 days' WHERE ctid IN (SELECT ctid FROM shinkai_devices WHERE account_id = $1 LIMIT 2)`, stay)
	for _, kind := range []string{"pin", "device:pin", "mfa_authenticator"} { // blocked for ever, as after 100 wrong tries
		for _, id := range []uuid.UUID{stay, leave} {
			s.exec(`INSERT INTO shinkai_attempts (kind, lookup_hash, tries, banned_until, reset_at, account_id) VALUES ($1, sha256($2::uuid::text::bytea), 100, 'infinity', now(), $2::uuid)`, kind, id)
		}
	}
	s.exec(`INSERT INTO shinkai_attempts (kind, lookup_hash, tries, banned_until, reset_at)
		SELECT 'identifier_password', lookup_hash, 100, 'infinity', now() FROM shinkai_identifiers WHERE account_id = $1
		ON CONFLICT (kind, lookup_hash) DO UPDATE SET tries = 100, banned_until = 'infinity'`, leave)
	s.exec(`UPDATE shinkai_accounts SET status = 'closing', status_until = now() - interval '1 second' WHERE id = $1`, leave)
	s.stop()
	s.start() // the clean-up runs at the start, then every hour
	for range 100 {
		if scan[int](s, `SELECT count(*) FROM shinkai_accounts`) == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond)
	for what, want := range map[string]int{
		`SELECT count(*) FROM shinkai_accounts`: 1,
		`SELECT count(*) FROM shinkai_sessions`: 2,
		`SELECT count(*) FROM shinkai_devices`:  3,
		`SELECT count(*) FROM shinkai_attempts`: 3,
		`SELECT count(*) FROM shinkai_attempts WHERE account_id IS DISTINCT FROM '` + stay.String() + `'`: 0,
	} {
		if got := scan[int](s, what); got != want {
			t.Errorf("%s: %d, want %d", what, got, want)
		}
	}
	if !c.works(keep) || c.works(old) || c.works(idle) {
		t.Error("the wrong sessions were cleaned up")
	}
	want(t, "a session that can still be refreshed is kept", wc.refresh(waiting), 200, "")
}

// The small things of the checklist, against the real service.
func TestSmallThingsFoundOnTheWay(t *testing.T) {
	t.Run("a try that ends as LOGIN-BUSY ends the block it helped to start, and says when to try again", func(t *testing.T) {
		s := newService(t, object{"methods": object{"identifier_password": object{"max_parallel": 1, "max_wait": "100ms", "throttle": object{"tries_per_delay": 5}}}})
		s.person("ana@example.com")
		all := parallel(40, func(int) answer { return s.client().password("ana@example.com", wrongPW) })
		got := tally(all)
		checked := got["401 LOGIN-INVALID"]
		for _, a := range all {
			if a.status == 503 && (a.header.Get("Retry-After") != "1" || a.number("retry_after") != 1) {
				t.Fatalf("LOGIN-BUSY without Retry-After: %v %s", a.header, a.body)
			}
		}
		if got["503 LOGIN-BUSY"] == 0 || checked > 5 {
			t.Fatalf("the test needs busy tries, and never more than 5 checked ones: %v", got)
		}
		for range 50 {
			a := notBusy(func() answer { return s.client().password("ana@example.com", wrongPW) })
			if a.status == 429 {
				break
			}
			want(t, "a wrong password", a, 401, "LOGIN-INVALID")
			checked++
		}
		if checked != 5 {
			t.Errorf("%d wrong passwords were checked before the block, want exactly 5 (at once: %v)", checked, got)
		}
		want(t, "the right password during the block", s.client().password("ana@example.com", password), 429, "LOGIN-RATE-LIMITED")
	})

	t.Run("a warning at start when lock_after is 0 or above 100", func(t *testing.T) {
		for value, warns := range map[int]bool{0: true, 101: true, 100: false, 20: false} {
			s := newService(t, object{"methods": object{"identifier_password": object{"throttle": object{"lock_after": value}}}})
			if got := strings.Contains(s.log.String(), "methods.identifier_password.throttle.lock_after"); got != warns {
				t.Errorf("lock_after %d: warning %v, want %v", value, got, warns)
			}
		}
	})

	t.Run("a suspension ends the sessions for good, also when the account is active again", func(t *testing.T) {
		both(t, func(t *testing.T, s *svc) {
			id := s.person("ana@example.com")
			for name, sql := range map[string][2]string{
				"suspended and activated":   {`UPDATE shinkai_accounts SET status = 'suspended'`, `UPDATE shinkai_accounts SET status = 'active'`},
				"a suspension that ran out": {`UPDATE shinkai_accounts SET status = 'suspended', status_until = now() + interval '1 hour'`, `UPDATE shinkai_accounts SET status_until = now() - interval '1 second'`},
				"deactivated and back":      {`UPDATE shinkai_accounts SET status = 'deactivated'`, `UPDATE shinkai_accounts SET status = 'active', status_until = NULL`},
				"suspended for a moment":    {`UPDATE shinkai_accounts SET status = 'suspended', status_until = now() - interval '1 second'`, `SELECT 1`},
			} {
				c := s.client()
				p := c.login("ana@example.com")
				s.exec(sql[0])
				s.exec(sql[1])
				if st := scan[string](s, `SELECT shinkai_account_status(status, status_until) FROM shinkai_accounts WHERE id = $1`, id); st != "active" {
					t.Fatalf("%s: the account is %s", name, st)
				}
				// the cache of this server may hold the session for session_ttl: the row and the refresh token are gone at once
				if s.sessions(id) != 0 || s.liveSessions(id) != 0 {
					t.Errorf("%s: the session is kept for later", name)
				}
				want(t, name+": refresh", c.refresh(p), 401, "SESSION-INVALID")
				want(t, name+": the access token after the refresh was refused", c.session(p.access), 401, "SESSION-INVALID")
				s.exec(`UPDATE shinkai_accounts SET status = 'active', status_until = NULL`)
				if n := c.login("ana@example.com"); !c.works(n) {
					t.Errorf("%s: no new login", name)
				}
				s.exec(`DELETE FROM shinkai_sessions`)
			}
		})
	})

	t.Run("expires_in never says more than the login has left", func(t *testing.T) {
		s := newService(t, methods("pin", "mfa_authenticator"), confirmLogin, options(option("required", "identifier_password", "pin")))
		s.person("ana@example.com")
		c := s.client()
		a := c.password("ana@example.com", password)
		if a.status != 202 || a.number("expires_in") != 900 {
			t.Fatalf("first step: %v %s", a, a.body)
		}
		s.exec(`UPDATE shinkai_logins SET created_at = now() - interval '58 minutes'`)
		a = c.call("step", a.ticket(), "pin", "pin", pin)
		if n := a.number("expires_in"); a.status != 202 || n < 60 || n > 120 {
			t.Errorf("after 58 minutes: %v, expires_in %d, the login has 2 minutes left", a, n)
		}
		if left := scan[float64](s, `SELECT extract(epoch FROM expires_at - now())::float8 FROM shinkai_logins`); left > float64(a.number("expires_in")) {
			t.Errorf("the ticket lives %v s, the answer says %d", left, a.number("expires_in"))
		}
	})

	t.Run("send again uses the language of the account, also after the first code was refused by the wait", func(t *testing.T) {
		s := newService(t, methods("email_otp"), options(option("", "email_otp")))
		s.create("ana@example.com", shinkai.WithVerified("email"), shinkai.WithLocale("id"))
		want(t, "somebody else asks first", s.client().email("ana@example.com"), 202, "")
		s.mail.code(t, "ana@example.com", 1)
		c := s.client()
		a := c.email("ana@example.com")
		if a.status != 202 || !strings.Contains(string(a.body), `"sent":false`) {
			t.Fatalf("the place was free: %s", a.body)
		}
		s.later(2 * time.Minute)
		b := c.call("challenge", a.ticket(), "email_otp")
		if b.status != 202 || !strings.Contains(string(b.body), `"sent":true`) {
			t.Fatalf("send again: %v %s", b, b.body)
		}
		s.mail.code(t, "ana@example.com", 2)
		for i, m := range s.mail.all("ana@example.com") {
			if !strings.Contains(m, "Gunakan kode") || strings.Contains(m, "Use this code") {
				t.Errorf("mail %d is not in the language of the account", i+1)
			}
		}
	})

	t.Run("before the first proven step only a wrong answer counts against the IP address", func(t *testing.T) {
		s := newService(t, methods("email_otp"), options(option("", "email_otp")), object{"rate_limit": object{"login_failures_per_ip": "4/10m"},
			"methods": object{"email_otp": object{"tries_per_code": 10, "throttle": object{"tries_per_delay": 2}}}})
		for _, e := range []string{"ana@example.com", "budi@example.com"} {
			s.create(e, shinkai.WithVerified("email"))
		}
		c := s.client()
		tk := c.email("ana@example.com").ticket()
		wrong := notCode(s.mail.code(t, "ana@example.com", 1))
		for range 2 {
			want(t, "a wrong code", c.call("step", tk, "email_otp", "code", wrong), 401, "LOGIN-CODE-INVALID")
		}
		for range 6 {
			want(t, "refused by the block of the address", c.call("step", tk, "email_otp", "code", wrong), 429, "LOGIN-RATE-LIMITED")
		}
		tk = c.email("budi@example.com").ticket()
		wrong = notCode(s.mail.code(t, "budi@example.com", 1))
		for range 2 { // failures 3 and 4 of this address: the six 429 before counted nothing
			want(t, "a wrong code for another address", c.call("step", tk, "email_otp", "code", wrong), 401, "LOGIN-CODE-INVALID")
		}
		want(t, "the fifth", c.call("step", tk, "email_otp", "code", wrong), 429, "LOGIN-RATE-LIMITED")
	})
}

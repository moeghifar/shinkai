package shinkai_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/moeghifar/libgo/pkg/xerr"
	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

const agent = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"

// login signs a person in with the password, as a phone or as a browser.
func (r *rig) login(d *device.Device, kind, email string) *shinkai.SignedIn {
	r.t.Helper()
	c := r.first(d, shinkai.LoginInput{Method: "identifier_password", Identifier: email, Password: goodPassword,
		Device: shinkai.Device(d.FirstStep(kind, time.Now()))})
	c.Web, c.UserAgent = kind == "web", agent
	return r.signedIn2(r.sk.Login.Start(context.Background(), c))
}

// refreshCall is a refresh as the device of the session sends it. A phone has the token in the body, a browser the nonce.
func (r *rig) refreshCall(d *device.Device, web bool, value string) shinkai.SignedCall {
	field := "refresh_token"
	if web {
		field = "refresh_nonce"
	}
	b, _ := json.Marshal(map[string]string{field: value})
	return shinkai.SignedCall{IP: r.ip, Body: b, Signature: d.SignCall("shinkai/v1/session/refresh", b), Web: web, UserAgent: agent}
}

func (r *rig) refresh(d *device.Device, token shinkai.Secret) (*shinkai.SignedIn, error) {
	return r.sk.Session.Refresh(context.Background(), r.refreshCall(d, false, string(token)), "")
}

func (r *rig) alive(token shinkai.Secret) bool {
	r.t.Helper()
	_, err := r.sk.Session.Check(context.Background(), string(token))
	if err != nil && !shinkai.IsCode(err, shinkai.CodeSessionInvalid) {
		r.t.Fatal(err)
	}
	return err == nil
}

// events returns those of one action since the mark.
func (r *rig) events(action string, since int) (out []shinkai.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.evs[since:] {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

func (r *rig) mark() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.evs) }

func (r *rig) sql(sql string, args ...any) {
	r.t.Helper()
	if _, err := r.db.Exec(context.Background(), sql, args...); err != nil {
		r.t.Fatal(err)
	}
}

func TestRefresh(t *testing.T) {
	r := newRig(t, `{"session":{"max_devices":{"mobile":3}}}`)
	id := r.account("budi@example.com")
	d := newDevice()
	s := r.login(d, "mobile", "budi@example.com")
	mark := r.mark()

	a, err := r.refresh(d, s.RefreshToken)
	if err != nil {
		t.Fatal(err, r.lastReason())
	}
	if a.SessionID != s.SessionID || a.AccountID != id || a.DeviceType != "mobile" || a.AAL != 1 || !slices.Equal(a.Methods, s.Methods) ||
		a.AccessToken == s.AccessToken || a.RefreshToken == s.RefreshToken || a.RefreshNonce == s.RefreshNonce || len(a.RefreshNonce) != 43 ||
		!a.RefreshUntil.Equal(s.RefreshUntil) || a.ExpiresAt.Before(s.ExpiresAt) || len(a.RecoveryCodes) != 0 {
		t.Fatalf("%+v\nafter %+v", *a, *s)
	}
	if r.alive(s.AccessToken) || !r.alive(a.AccessToken) || r.alive(a.RefreshToken) {
		t.Fatal("the old access token must end with the refresh, and a refresh token is no access token")
	}
	if e := r.events("refresh", mark); len(e) != 1 || e[0].Result != "ok" || e[0].AccountID != id || e[0].IP != r.ip {
		t.Fatalf("%+v", e)
	}

	// the answer was lost: the old token works again for retry_window, and the lost pair is dead
	b, err := r.refresh(d, s.RefreshToken)
	if err != nil || r.alive(a.AccessToken) || !r.alive(b.AccessToken) {
		t.Fatal("repeat of a lost answer:", err)
	}
	_, err = r.refresh(d, a.RefreshToken)
	want(t, err, shinkai.CodeSessionInvalid)
	r.sql(`UPDATE shinkai_sessions SET refreshed_at = refreshed_at - interval '61 seconds'`)
	_, err = r.refresh(d, s.RefreshToken) // the right key, but too late: refused, and nothing ends
	want(t, err, shinkai.CodeSessionInvalid)
	if !r.alive(b.AccessToken) {
		t.Fatal("an old token with the right key ended the session")
	}

	// what is stored for the list of devices: the browser name, and the address only as a hash
	var ua, row string
	var ip []byte
	if err := r.db.QueryRow(t.Context(), `SELECT user_agent, last_ip_hash, s::text FROM shinkai_sessions s`).Scan(&ua, &ip, &row); err != nil {
		t.Fatal(err)
	}
	if ua != agent || len(ip) != 32 || strings.Contains(row, r.ip) || strings.Contains(row, string(b.RefreshToken)) {
		t.Fatalf("%q %x", ua, ip)
	}

	// bad requests change nothing
	for name, c := range map[string]shinkai.SignedCall{
		"unknown field": func() shinkai.SignedCall {
			body := []byte(`{"refresh_token":"` + string(b.RefreshToken) + `","x":1}`)
			return shinkai.SignedCall{IP: r.ip, Body: body, Signature: d.SignCall("shinkai/v1/session/refresh", body)}
		}(),
		"nonce from a phone": callOf(`{"refresh_token":"`+string(b.RefreshToken)+`","refresh_nonce":"x"}`, d, r.ip),
		"no ip":              func() shinkai.SignedCall { c := r.refreshCall(d, false, string(b.RefreshToken)); c.IP = ""; return c }(),
		"not JSON":           callOf(`refresh_token=x`, d, r.ip),
	} {
		_, err := r.sk.Session.Refresh(t.Context(), c, "")
		if !shinkai.IsCode(err, shinkai.CodeSessionBadInput) {
			t.Error(name, err)
		}
	}
	if !r.alive(b.AccessToken) {
		t.Fatal("a bad request ended the session")
	}

	// unknown tokens: the same answer, and at most 10 events a minute for one address
	mark = r.mark()
	for i := range 25 {
		token := strings.Repeat("A", 42) + string(rune('A'+i%4))
		if i == 0 {
			token = "short"
		}
		_, err := r.refresh(d, shinkai.Secret(token))
		if e := want(t, err, shinkai.CodeSessionInvalid); len(e.Meta) != 0 || e.Err != nil {
			t.Fatalf("%+v", e)
		}
	}
	limited := 0
	for _, e := range r.events("refresh", 0) { // with the two refused ones above
		if e.Reason == "unknown_token" && e.AccountID == uuid.Nil || e.Reason == "ended" {
			limited++
		}
	}
	if n := len(r.events("refresh", mark)); limited != 10 || n != 8 {
		t.Fatalf("%d events for unknown and ended tokens, %d of them for the 25 unknown ones: want 10 and 8", limited, n)
	}

	// a wrong device key: the refresh token alone is useless, and the session is ended
	mark = r.mark()
	thief := newDevice()
	_, err = r.refresh(thief, b.RefreshToken)
	if e := want(t, err, shinkai.CodeSessionInvalid); len(e.Meta) != 0 {
		t.Fatalf("%+v", e)
	}
	if e := r.events("refresh", mark); len(e) != 1 || e[0].Reason != "wrong_device" || e[0].AccountID != id || e[0].Result != shinkai.CodeSessionInvalid {
		t.Fatalf("%+v", e)
	}
	if r.alive(b.AccessToken) || r.sessions() != 0 {
		t.Fatal("the session survived a refresh with a wrong key")
	}
	_, err = r.refresh(d, b.RefreshToken) // also for the owner: log in again
	want(t, err, shinkai.CodeSessionInvalid)

	// the same for a missing signature, a signature for another call, and the token before the current one
	for name, sign := range map[string]func(c *shinkai.SignedCall, old, now *shinkai.SignedIn){
		"none": func(c *shinkai.SignedCall, _, _ *shinkai.SignedIn) { c.Signature = "" },
		"another call": func(c *shinkai.SignedCall, _, _ *shinkai.SignedIn) {
			c.Signature = d.SignCall("shinkai/v1/login/step", c.Body)
		},
		"another body": func(c *shinkai.SignedCall, _, _ *shinkai.SignedIn) {
			c.Signature = d.SignCall("shinkai/v1/session/refresh", []byte(`{}`))
		},
		"old token, wrong key": func(c *shinkai.SignedCall, old, _ *shinkai.SignedIn) {
			r.sql(`UPDATE shinkai_sessions SET refreshed_at = refreshed_at - interval '2 minutes'`)
			*c = r.refreshCall(thief, false, string(old.RefreshToken))
		},
	} {
		s := r.login(d, "mobile", "budi@example.com")
		now, err := r.refresh(d, s.RefreshToken)
		if err != nil {
			t.Fatal(err)
		}
		c := r.refreshCall(d, false, string(now.RefreshToken))
		sign(&c, s, now)
		_, err = r.sk.Session.Refresh(t.Context(), c, "")
		want(t, err, shinkai.CodeSessionInvalid)
		if r.alive(now.AccessToken) {
			t.Error(name, ": the session survived")
		}
	}
}

func callOf(body string, d *device.Device, ip string) shinkai.SignedCall {
	return shinkai.SignedCall{IP: ip, Body: []byte(body), Signature: d.SignCall("shinkai/v1/session/refresh", []byte(body))}
}

// A browser can't read its refresh cookie: it signs the nonce of the newest token.
func TestRefreshWeb(t *testing.T) {
	r := newRig(t, `{"session":{"max_devices":{"web":3}}}`)
	id := r.account("budi@example.com")
	d := newDevice()
	s := r.login(d, "web", "budi@example.com")
	web := func(nonce string, cookie shinkai.Secret) (*shinkai.SignedIn, error) {
		return r.sk.Session.Refresh(t.Context(), r.refreshCall(d, true, nonce), string(cookie))
	}
	a, err := web(s.RefreshNonce, s.RefreshToken)
	if err != nil || a.DeviceType != "web" || a.RefreshNonce == s.RefreshNonce || a.RefreshToken == s.RefreshToken {
		t.Fatal(a, err, r.lastReason())
	}

	// two tabs: tab B still has the old nonce, and the browser already has the new cookie
	mark := r.mark()
	_, err = web(s.RefreshNonce, a.RefreshToken)
	e := want(t, err, shinkai.CodeSessionNonceOld)
	if e.Status != 409 || e.Meta["refresh_nonce"] != a.RefreshNonce || len(e.Meta) != 1 {
		t.Fatalf("%+v", e)
	}
	if !r.alive(a.AccessToken) {
		t.Fatal("a second tab was taken for a thief")
	}
	if ev := r.events("refresh", mark); len(ev) != 1 || ev[0].Result != shinkai.CodeSessionNonceOld || ev[0].AccountID != id {
		t.Fatalf("%+v", ev)
	}
	b, err := web(a.RefreshNonce, a.RefreshToken) // tab B signs the nonce it got
	if err != nil || r.alive(a.AccessToken) || !r.alive(b.AccessToken) {
		t.Fatal(err)
	}
	// a reloaded page knows no nonce at all
	for _, body := range []string{`{}`, `{"refresh_nonce":""}`, `{"refresh_nonce":"x"}`} {
		c := callOf(body, d, r.ip)
		c.Web = true
		_, err = r.sk.Session.Refresh(t.Context(), c, string(b.RefreshToken))
		if e := want(t, err, shinkai.CodeSessionNonceOld); e.Meta["refresh_nonce"] != b.RefreshNonce {
			t.Fatal(body, e.Meta)
		}
	}
	// a recorded request is useless with the next cookie: its nonce is old, and nothing new can be signed
	c, err := web(b.RefreshNonce, b.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = web(b.RefreshNonce, c.RefreshToken)
	want(t, err, shinkai.CodeSessionNonceOld)

	// the token must travel the way of its device type
	_, err = r.refresh(d, c.RefreshToken) // a browser session in the body, like a phone
	want(t, err, shinkai.CodeOriginForbidden)
	bad := r.refreshCall(d, true, c.RefreshNonce)
	bad.Body = []byte(`{"refresh_token":"` + string(c.RefreshToken) + `"}`)
	bad.Signature = d.SignCall("shinkai/v1/session/refresh", bad.Body)
	_, err = r.sk.Session.Refresh(t.Context(), bad, string(c.RefreshToken))
	want(t, err, shinkai.CodeSessionBadInput)
	_, err = web(c.RefreshNonce, "") // no cookie
	want(t, err, shinkai.CodeSessionInvalid)
	if !r.alive(c.AccessToken) {
		t.Fatal("a refused request ended the session")
	}

	// a wrong key is theft also with an old nonce: no nonce is given out
	thief := newDevice()
	_, err = r.sk.Session.Refresh(t.Context(), r.refreshCall(thief, true, ""), string(c.RefreshToken))
	if e := want(t, err, shinkai.CodeSessionInvalid); len(e.Meta) != 0 {
		t.Fatalf("%+v", e)
	}
	if r.alive(c.AccessToken) {
		t.Fatal("the session survived a wrong key")
	}
}

// When a session ends, refresh ends: max_age, idle_timeout, an account change. And the MFA time is not renewed.
func TestRefreshEnds(t *testing.T) {
	r := newRig(t, `{"session":{"idle_timeout":"48h","max_devices":{"mobile":5}},`+mail+`}`)
	id := r.account("budi@example.com")
	d := newDevice()
	s := r.login(d, "mobile", "budi@example.com")
	if want := s.ExpiresAt.Add(47 * time.Hour); !s.RefreshUntil.Equal(want) {
		t.Fatal("refresh_until must be the end of idle_timeout:", s.RefreshUntil, want)
	}

	// AAL2 counts from the login, however often the session is refreshed
	r.sql(`UPDATE shinkai_sessions SET aal = 2, mfa_proved_at = now() - interval '23 hours 59 minutes'`)
	a, err := r.refresh(d, s.RefreshToken)
	if err != nil || a.AAL != 2 {
		t.Fatal(a, err)
	}
	r.sql(`UPDATE shinkai_sessions SET mfa_proved_at = mfa_proved_at - interval '2 minutes'`)
	a, err = r.refresh(d, a.RefreshToken)
	if err != nil || a.AAL != 1 {
		t.Fatal("a refresh renewed the MFA time:", a, err)
	}
	if info, err := r.sk.Session.Check(t.Context(), string(a.AccessToken)); err != nil || info.AAL != 1 {
		t.Fatal(info, err)
	}

	// refresh_until follows the earlier end
	r.sql(`UPDATE shinkai_sessions SET created_at = created_at - interval '150 hours', refreshed_at = refreshed_at - interval '150 hours'`)
	r.sql(`UPDATE shinkai_sessions SET refreshed_at = now() - interval '47 hours'`)
	a, err = r.refresh(d, a.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(a.RefreshUntil); left > 18*time.Hour || left < 17*time.Hour {
		t.Fatal("refresh_until must be login + max_age now:", left)
	}

	for name, c := range map[string][2]string{
		"idle_timeout": {`UPDATE shinkai_sessions SET refreshed_at = now() - interval '49 hours'`, `UPDATE shinkai_sessions SET refreshed_at = now()`},
		"max_age":      {`UPDATE shinkai_sessions SET created_at = created_at - interval '19 hours'`, `UPDATE shinkai_sessions SET created_at = created_at + interval '19 hours'`},
	} {
		mark := r.mark()
		r.sql(c[0])
		_, err = r.refresh(d, a.RefreshToken)
		if e := want(t, err, shinkai.CodeSessionInvalid); len(e.Meta) != 0 {
			t.Fatal(name, e)
		}
		if ev := r.events("refresh", mark); len(ev) != 1 || ev[0].Reason != "ended" || ev[0].AccountID != id {
			t.Fatalf("%s: %+v", name, ev)
		}
		r.sql(c[1])
	}
	if a, err = r.refresh(d, a.RefreshToken); err != nil {
		t.Fatal("the control case fails:", err)
	}

	// every change of the account that ends sessions also ends the refresh
	for name, change := range map[string]func(){
		"suspended and active again": func() {
			r.sql(`UPDATE shinkai_accounts SET status = 'suspended' WHERE id = $1`, id)
			r.sql(`UPDATE shinkai_accounts SET status = 'active' WHERE id = $1`, id)
		},
		"reset of the PIN":    func() { _ = r.sk.Account.ResetPIN(t.Context(), id) },
		"sign out everywhere": func() { _ = r.sk.Session.EndAll(t.Context(), id) },
		"logout":              func() { _ = r.sk.Session.End(t.Context(), string(a.AccessToken)) },
		"session_version":     func() { r.sql(`UPDATE shinkai_accounts SET session_version = session_version + 1`) },
	} {
		s := r.login(d, "mobile", "budi@example.com")
		a = s
		change()
		if _, err := r.refresh(d, s.RefreshToken); !shinkai.IsCode(err, shinkai.CodeSessionInvalid) {
			t.Error(name, err)
		}
		if r.alive(s.AccessToken) {
			t.Error(name, ": the access token still works")
		}
	}
}

// 40 refreshes at once, with and without a logout in the middle.
func TestRefreshRace(t *testing.T) {
	r := newRig(t, `{"session":{"max_devices":{"mobile":5}}}`)
	r.account("budi@example.com")
	d := newDevice()
	for round := range 6 {
		s := r.login(d, "mobile", "budi@example.com")
		out := make([]*shinkai.SignedIn, 40)
		var wg sync.WaitGroup
		for i := range out {
			wg.Go(func() {
				if round%2 == 1 && i == 20 {
					if err := r.sk.Session.End(context.Background(), string(s.RefreshToken)); err != nil {
						t.Error(err)
					}
					return
				}
				res, err := r.refresh(d, s.RefreshToken)
				if err != nil && !shinkai.IsCode(err, shinkai.CodeSessionInvalid) {
					t.Error(err)
				}
				out[i] = res
			})
		}
		wg.Wait()
		pairs := 0
		for _, res := range out {
			if res == nil {
				continue
			}
			if r.alive(res.AccessToken) {
				pairs++
				if _, err := r.refresh(d, res.RefreshToken); err != nil {
					t.Fatal("the access token works, its refresh token doesn't:", err)
				}
			} else if _, err := r.refresh(d, res.RefreshToken); err == nil {
				t.Fatal("a refresh token of a dead pair works")
			}
		}
		if round%2 == 0 && (pairs != 1 || r.sessions() != 1) {
			t.Fatalf("%d working pairs and %d sessions after 40 refreshes at once", pairs, r.sessions())
		}
		if round%2 == 1 && (pairs != 0 || r.sessions() != 0 || r.alive(s.AccessToken)) {
			t.Fatalf("%d working pairs and %d sessions after a logout during 39 refreshes", pairs, r.sessions())
		}
		r.sql(`DELETE FROM shinkai_sessions`)
	}
}

// The device lost its key: the session is dead, and the device counts as new.
func TestLostDeviceKey(t *testing.T) {
	r := newRig(t, `{"session":{"max_devices":{"mobile":1}},`+mail+`}`)
	id := r.account("budi@example.com")
	old := newDevice()
	s := r.login(old, "mobile", "budi@example.com")
	if n := r.mail.count(); n != 0 {
		t.Fatal("a notice for the first login of an account:", n)
	}

	// the refresh token is still there, the key is new: the refresh ends the session
	fresh := newDevice()
	_, err := r.refresh(fresh, s.RefreshToken)
	want(t, err, shinkai.CodeSessionInvalid)
	if r.alive(s.AccessToken) || r.sessions() != 0 {
		t.Fatal("the session lives on without its key")
	}
	// the login with the new key is the login of a new device
	n := r.login(fresh, "mobile", "budi@example.com")
	r.mail.wait(t, "budi@example.com", "new_device", 0)
	var devices int
	if err := r.db.QueryRow(t.Context(), `SELECT count(*) FROM shinkai_devices WHERE account_id = $1`, id).Scan(&devices); err != nil || devices != 2 {
		t.Fatal("known devices:", devices, err)
	}

	// browser data cleared: tokens and key are gone. The next login of this type takes the place of the old session
	again := r.login(newDevice(), "mobile", "budi@example.com")
	if r.alive(n.AccessToken) || !r.alive(again.AccessToken) || r.sessions() != 1 {
		t.Fatal("the old session of this type must end with the new login")
	}
	_, err = r.refresh(fresh, n.RefreshToken)
	want(t, err, shinkai.CodeSessionInvalid)
}

func TestLogoutAndList(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["identifier_password","pin"]}]},"methods":{"pin":{}},"mfa":{"confirm":"login"},
		"session":{"max_devices":{"web":2,"mobile":2}},`+mail+`}`)
	ctx := t.Context()
	id := r.account("budi@example.com")
	other := r.account("ani@example.com")
	in := func(d *device.Device, kind, email string) *shinkai.SignedIn {
		t.Helper()
		c := r.first(d, shinkai.LoginInput{Method: "identifier_password", Identifier: email, Password: goodPassword, Device: shinkai.Device(d.FirstStep(kind, time.Now()))})
		c.Web, c.UserAgent = kind == "web", "app of "+kind+"\x00\r\n"+strings.Repeat("é", 300)
		res, err := r.sk.Login.Start(ctx, c)
		if err != nil {
			t.Fatal(err, r.lastReason())
		}
		step := r.call(d, "step", map[string]string{"ticket": string(res.Missing.Ticket), "method": "pin", "pin": "493027"})
		step.Web, step.UserAgent = c.Web, c.UserAgent
		res, err = r.sk.Login.Step(ctx, step) // the first login sets the PIN, the later ones prove it
		return r.signedIn(res, err, 1, "identifier_password", "pin")
	}
	phone, browser := newDevice(), newDevice()
	a, b, c := in(phone, "mobile", "budi@example.com"), in(browser, "web", "budi@example.com"), in(newDevice(), "mobile", "budi@example.com")
	stranger := in(newDevice(), "mobile", "ani@example.com")

	list, err := r.sk.Session.List(ctx, id, b.SessionID)
	if err != nil || len(list) != 3 {
		t.Fatal(list, err)
	}
	if list[0].SessionID != c.SessionID || list[1].SessionID != b.SessionID || list[2].SessionID != a.SessionID || // the newest login first
		list[0].Current || !list[1].Current || list[2].Current || list[1].DeviceType != "web" || list[2].DeviceType != "mobile" ||
		list[1].UserAgent != "app of web"+strings.Repeat("é", 190) || list[1].CreatedAt.IsZero() || !list[1].RefreshedAt.Equal(list[1].CreatedAt) {
		t.Fatalf("%+v", list)
	}
	list[0].UserAgent = "changed by the app" // must not reach the next caller
	if again, _ := r.sk.Session.List(ctx, id, uuid.Nil); again[0].UserAgent == "changed by the app" || again[1].Current {
		t.Fatal(again)
	}
	if _, err := r.refresh(phone, a.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if list, _ = r.sk.Session.List(ctx, id, uuid.Nil); !list[2].RefreshedAt.After(list[2].CreatedAt) {
		t.Fatal("the list doesn't show the refresh")
	}

	// logout by the access token, by the refresh token, twice, and with nothing
	mark := r.mark()
	for _, token := range []shinkai.Secret{b.AccessToken, c.RefreshToken, b.AccessToken, b.RefreshToken, "", "x", shinkai.Secret(strings.Repeat("A", 43))} {
		if err := r.sk.Session.End(ctx, string(token)); err != nil {
			t.Fatal(err)
		}
	}
	if r.alive(b.AccessToken) || r.alive(c.AccessToken) || !r.alive(stranger.AccessToken) {
		t.Fatal("logout")
	}
	_, err = r.sk.Session.Refresh(ctx, r.refreshCall(browser, true, b.RefreshNonce), string(b.RefreshToken))
	want(t, err, shinkai.CodeSessionInvalid)
	if ev := r.events("logout", mark); len(ev) != 2 || ev[0].AccountID != id || ev[0].Result != "ok" {
		t.Fatalf("%+v", ev)
	}
	if list, _ = r.sk.Session.List(ctx, id, uuid.Nil); len(list) != 1 || list[0].SessionID != a.SessionID {
		t.Fatalf("%+v", list)
	}
	// a logout after a refresh whose answer was lost: the old refresh token still names the session
	d := newDevice()
	s := in(d, "mobile", "budi@example.com")
	if _, err := r.refresh(d, s.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if err := r.sk.Session.End(ctx, string(s.RefreshToken)); err != nil {
		t.Fatal(err)
	}
	if list, _ = r.sk.Session.List(ctx, id, uuid.Nil); len(list) != 1 {
		t.Fatalf("%+v", list)
	}

	// sign out everywhere: sessions, running logins and known devices of this person, and of nobody else
	s = in(d, "mobile", "budi@example.com")
	res, err := r.start(browser, "identifier_password", "budi@example.com", goodPassword)
	ticket := r.missing(res, err, "verify", "pin")
	devices := func() (n int) {
		if err := r.db.QueryRow(ctx, `SELECT count(*) FROM shinkai_devices WHERE account_id = $1`, id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if devices() != 4 {
		t.Fatal("known devices before:", devices())
	}
	if err := r.sk.Session.EndAll(ctx, id); err != nil {
		t.Fatal(err)
	}
	if r.alive(s.AccessToken) || r.alive(a.AccessToken) || !r.alive(stranger.AccessToken) {
		t.Fatal("sign out everywhere")
	}
	_, err = r.refresh(d, s.RefreshToken)
	want(t, err, shinkai.CodeSessionInvalid)
	_, err = r.step(browser, ticket, "pin", "493027")
	want(t, err, shinkai.CodeExpired)
	if list, _ = r.sk.Session.List(ctx, id, uuid.Nil); len(list) != 0 {
		t.Fatalf("%+v", list)
	}
	if list, _ = r.sk.Session.List(ctx, other, stranger.SessionID); len(list) != 1 || !list[0].Current {
		t.Fatalf("%+v", list)
	}
	if devices() != 0 { // a device that was known counts as new
		t.Fatal("known devices after signing out everywhere:", devices())
	}
	in(phone, "mobile", "budi@example.com")
	err = r.sk.Session.EndAll(ctx, uuid.New())
	want(t, err, shinkai.CodeAccountMissing)
	if e := xerr.Flatten(err)[0]; e.Err != nil {
		t.Fatal(e)
	}
}

// expires_in never says more than the login has left: it lasts 1 hour in total.
func TestExpiresInOfALongLogin(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["identifier_password","pin"],"mfa":"required"}]},
		"methods":{"pin":{},"mfa_authenticator":{},"recovery_codes":{}},"mfa":{"confirm":"login"},`+mail+`}`)
	r.account("budi@example.com")
	d := newDevice()
	res, err := r.start(d, "identifier_password", "budi@example.com", goodPassword)
	tk := r.missing(res, err, "setup", "pin")
	if res.Missing.ExpiresIn != 900 {
		t.Fatal(res.Missing.ExpiresIn)
	}
	r.sql(`UPDATE shinkai_logins SET created_at = now() - interval '58 minutes'`)
	res, err = r.step(d, tk, "pin", "493027")
	r.missing(res, err, "setup", "mfa_authenticator")
	if n := res.Missing.ExpiresIn; n < 60 || n > 120 {
		t.Fatalf("expires_in is %d, the login has 2 minutes left", n)
	}
	var left float64
	if err := r.db.QueryRow(t.Context(), `SELECT extract(epoch FROM expires_at - now()) FROM shinkai_logins`).Scan(&left); err != nil || left > float64(res.Missing.ExpiresIn) {
		t.Fatal("the ticket lives longer than the answer says:", left, err)
	}
}

// "Send again" uses the language of the account, also when the first code was refused by the wait.
func TestSendAgainLanguage(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["email_otp"]}]},"methods":{"email_otp":{}},`+mail+`}`)
	r.account("budi@example.com", shinkai.WithLocale("id"))
	if _, err := r.start(newDevice(), "email_otp", "budi@example.com", ""); err != nil { // somebody else takes the place first
		t.Fatal(err)
	}
	if m := r.mail.wait(t, "budi@example.com", "login", 0); m.Locale != "id" {
		t.Fatal("the first code:", m.Locale)
	}
	d := newDevice()
	res, err := r.start(d, "email_otp", "budi@example.com", "")
	tk := r.missing(res, err, "verify", "email_otp")
	if *res.Missing.Sent {
		t.Fatal("the place was free")
	}
	r.sql(`UPDATE shinkai_otp SET resend_at = now() - interval '1 second'`)
	before := r.mail.count()
	ch, err := r.sk.Login.Challenge(t.Context(), r.call(d, "challenge", map[string]string{"ticket": string(tk), "method": "email_otp"}))
	if err != nil || !*ch.Sent {
		t.Fatal(ch, err)
	}
	if m := r.mail.wait(t, "budi@example.com", "login", before); m.Locale != "id" {
		t.Fatalf("send again came in %q, the account has id", m.Locale)
	}
	// what the client asks for still wins
	en := newDevice()
	c := r.first(en, shinkai.LoginInput{Method: "email_otp", Identifier: "budi@example.com", Locale: "en", Device: shinkai.Device(en.FirstStep("mobile", time.Now()))})
	res, err = r.sk.Login.Start(t.Context(), c)
	tk = r.missing(res, err, "verify", "email_otp")
	r.sql(`UPDATE shinkai_otp SET resend_at = now() - interval '1 second'`)
	before = r.mail.count()
	if _, err := r.sk.Login.Challenge(t.Context(), r.call(en, "challenge", map[string]string{"ticket": string(tk), "method": "email_otp"})); err != nil {
		t.Fatal(err)
	}
	if m := r.mail.wait(t, "budi@example.com", "login", before); m.Locale != "en" {
		t.Fatalf("the wish of the client was ignored: %q", m.Locale)
	}
}

// Before the first proven step only a wrong answer is a failure of the IP address, not a 429.
func TestOnlyWrongAnswersCountForTheIP(t *testing.T) {
	r := newRig(t, `{"login":{"options":[{"steps":["email_otp"]}]},"methods":{"email_otp":{"tries_per_code":10,"throttle":{"tries_per_delay":2}}},`+mail+`}`,
		func(s *shinkai.Settings) {
			s.RateLimit.LoginFailuresPerIP = shinkai.Rate{Max: 4, Per: 10 * time.Minute}
		})
	for _, name := range []string{"budi", "ani"} {
		r.account(name + "@example.com")
	}
	code := func(email string) (*device.Device, shinkai.Secret) {
		d := newDevice()
		res, err := r.start(d, "email_otp", email, "")
		return d, r.missing(res, err, "verify", "email_otp")
	}
	d, tk := code("budi@example.com")
	for range 2 { // two wrong answers: two failures, and the address is blocked
		_, err := r.step(d, tk, "email_otp", "000000")
		want(t, err, shinkai.CodeCodeInvalid)
	}
	for range 6 { // refused by the block: nothing was answered, so nothing counts
		_, err := r.step(d, tk, "email_otp", "000000")
		want(t, err, shinkai.CodeRateLimited)
	}
	d, tk = code("ani@example.com")
	for i := range 4 {
		_, err := r.step(d, tk, "email_otp", "000000")
		if i < 2 { // failures 3 and 4 of this address
			want(t, err, shinkai.CodeCodeInvalid)
			continue
		}
		want(t, err, shinkai.CodeRateLimited)
		if e := r.lastReason().(shinkai.Event); e.Reason != "ip_limit" {
			t.Fatalf("%+v", e)
		}
	}
}

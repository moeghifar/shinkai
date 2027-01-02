package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

// dump is every row of every table as text; bytes are in hex.
func (s *svc) dump() string {
	s.t.Helper()
	rows, err := s.db.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'`)
	if err != nil {
		s.t.Fatal(err)
	}
	var names []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		names = append(names, n)
	}
	var b strings.Builder
	for _, n := range names {
		b.WriteString("\n== " + n + "\n" + scan[string](s, `SELECT coalesce(string_agg(t::text, E'\n'), '') FROM `+n+` t`))
	}
	return b.String()
}

// forms are the ways a value could be written down.
func forms(v string) map[string]string {
	m := map[string]string{"raw": v, "lower case": strings.ToLower(v), "hex": hex.EncodeToString([]byte(v))}
	sum := sha256.Sum256([]byte(v))
	m["SHA-256 in hex"], m["SHA-256 in base64"] = hex.EncodeToString(sum[:]), base64.RawStdEncoding.EncodeToString(sum[:])
	for skip := range 3 { // base64 of text around the value, at each of the 3 positions; the edges are cut
		for name, e := range map[string]*base64.Encoding{"base64": base64.RawStdEncoding, "base64url": base64.RawURLEncoding} {
			x := e.EncodeToString([]byte(strings.Repeat("\x00", skip) + v))
			if len(x) > 6 {
				m[fmt.Sprint(name, " ", skip)] = x[(skip*4+2)/3+1 : len(x)-2]
			}
		}
	}
	if raw, err := base64.RawURLEncoding.DecodeString(v); err == nil && len(raw) == 32 {
		m["the bytes of the token in hex"] = hex.EncodeToString(raw)
	}
	return m
}

func search(t *testing.T, where, text string, planted map[string]string) {
	t.Helper()
	low := strings.ToLower(text)
	n := 0
	for name, v := range planted {
		for form, x := range forms(v) {
			if len(x) < 6 {
				continue
			}
			n++
			in := text
			if form == "raw" || form == "lower case" || strings.Contains(form, "hex") {
				in, x = low, strings.ToLower(x)
			}
			if i := strings.Index(in, x); i >= 0 {
				line := in[strings.LastIndexByte(in[:i], '\n')+1:]
				line, _, _ = strings.Cut(line, "\n")
				t.Errorf("FINDING %s contains %s as %s: %.300s", where, name, form, line)
			}
		}
	}
	t.Logf("%s: %d bytes searched for %d forms of %d planted values", where, len(text), n, len(planted))
}

// Control: the search does find each form.
func TestSearchFinds(t *testing.T) {
	const v = "canary.zebra@example.com"
	for _, text := range []string{"x" + v, "X" + strings.ToUpper(v), hex.EncodeToString([]byte("ab" + v)), base64.StdEncoding.EncodeToString([]byte(v)),
		base64.StdEncoding.EncodeToString([]byte("a" + v + "b")), base64.URLEncoding.EncodeToString([]byte("ab" + v + "abc"))} {
		found := false
		for _, x := range forms(v) {
			found = found || strings.Contains(text, x) || strings.Contains(strings.ToLower(text), x)
		}
		if !found {
			t.Errorf("not found in %s", text)
		}
	}
}

// A full run with planted values, all steps right and wrong, then a search of the whole database, the whole log, argv and environment.
func TestNothingReadableAtRest(t *testing.T) {
	const email, person, pw, secretPIN = "canary.zebra@example.com", "Zebulon Quagga", "Canary-Xylophone-7741-Pw", "836194"
	schema := object{"identity": object{"schema": object{"type": "object", "additionalProperties": false, "required": []string{"email"},
		"properties": object{"email": object{"type": "string"}, "name": object{"type": "string"}}}}}
	for _, show := range []bool{false, true} {
		t.Run(fmt.Sprintf("show.log=%v, LOG_LEVEL=debug", show), func(t *testing.T) {
			s := prepare(t, append(allSteps, schema, object{"show": object{"log": show}})...)
			s.start("LOG_LEVEL=debug")
			out, err := s.cli(pw, "account", "create", "--data", fmt.Sprintf(`{"email":%q,"name":%q}`, email, person), "--verified", "email")
			if err != nil {
				t.Fatalf("%v %s", err, out)
			}
			s.log.Write([]byte(out))
			id := strings.TrimSpace(out[strings.LastIndex(strings.TrimSpace(out), "\n")+1:])
			planted := map[string]string{"address": email, "name": person, "password": pw, "PIN": secretPIN, "master key": base64.StdEncoding.EncodeToString(s.master)}
			c := s.client()
			c.typ = "web"
			c.password(email, "Canary-Wrong-Password-0815")
			planted["wrong password"] = "Canary-Wrong-Password-0815"
			c.password("canary.nobody@example.com", "x")
			planted["address without account"] = "canary.nobody@example.com"
			a := c.password(email, pw)
			planted["ticket 1"] = a.ticket()
			c.call("setup", a.ticket(), "pin")
			a = c.call("step", a.ticket(), "pin", "pin", secretPIN)
			planted["ticket 2"] = a.ticket()
			set := c.call("setup", a.ticket(), "mfa_authenticator")
			secret := set.field("secret")
			planted["authenticator secret"] = secret
			c.call("step", a.ticket(), "mfa_authenticator", "code", "000000")
			code := totp(secret, time.Now().Add(-30*time.Second))
			last := c.call("step", a.ticket(), "mfa_authenticator", "code", code)
			want(t, "enrol", last, 200, "")
			for i, r := range recoveryCodes(last) {
				planted[fmt.Sprint("recovery code ", i)] = r
				planted[fmt.Sprint("recovery code without dashes ", i)] = strings.ReplaceAll(r, "-", "")
			}
			ck := cookies(last)
			planted["access token"], planted["refresh token"] = ck["__Host-shinkai"][:43], ck["__Host-shinkai-refresh"][:43]
			c.send("GET", "/v1/session", nil, header("Cookie", "__Host-shinkai="+planted["access token"]))
			c.send("GET", "/v1/session?token="+planted["access token"], nil)
			c.send("GET", "/v1/"+email, nil)
			m := s.client()
			b := m.email(email)
			mail := s.mail.code(t, email, 1)
			planted["code by email"], planted["ticket 3"] = mail, b.ticket()
			m.call("step", b.ticket(), "email_otp", "code", notCode(mail))
			b = m.call("step", b.ticket(), "email_otp", "code", mail)
			b = m.call("step", b.ticket(), "recovery_code", "code", recoveryCodes(last)[0])
			want(t, "second login", b, 200, "")
			planted["mobile access token"], planted["mobile refresh token"] = b.field("access_token"), b.field("refresh_token")
			m.send("POST", "/v1/login", []byte(`{"method":"identifier_password","identifier":"`+email+`","password":"`+pw+`"`))
			m.send("POST", "/v1/login", []byte(`{"`+email+`":1}`))
			n := s.client() // a mail that waits
			n.password(email, pw)
			for i := range 5 {
				if out, err := s.cli(pw, "account", "create", "--data", fmt.Sprintf(`{"email":"%d %s"}`, i, email)); err == nil {
					t.Error("a bad address was accepted")
				} else {
					s.log.Write([]byte(out))
				}
			}
			out, _ = s.cli("", "account", "verify", "--id", id, "--field", email)
			s.log.Write([]byte(out))
			time.Sleep(700 * time.Millisecond)

			for k, v := range planted {
				if len(v) < 6 {
					t.Fatalf("%s is empty: %q", k, v)
				}
			}
			db := s.dump()
			short := map[string]string{} // 6 digits may be there by chance, inside times and hashes: whole words only
			for _, k := range []string{"PIN", "code by email"} {
				short[k] = planted[k]
				delete(planted, k)
			}
			search(t, "database", db, planted)
			search(t, "log", s.log.String(), planted)
			for k, v := range short {
				for where, text := range map[string]string{"database": db, "log": s.log.String()} {
					for _, w := range []string{`"` + v + `"`, " " + v, "=" + v, "," + v + ",", ":" + v} {
						if strings.Contains(text, w) {
							t.Errorf("FINDING %s contains %s", where, k)
						}
					}
				}
			}
			argv, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", s.cmd.Process.Pid))
			if strings.Contains(string(argv), "canary") || strings.Count(string(argv), "\x00") != 2 {
				t.Errorf("argv of the service: %q", argv)
			}
			if show != strings.Contains(s.log.String(), `"reason":"wrong_password"`) {
				t.Errorf("show.log=%v, but the log is different", show)
			}
			if !show && strings.Contains(s.log.String(), `"ip":`) {
				t.Error("the log has an IP although show.log is off")
			}
			for _, form := range []string{"$pbkdf2", "$scrypt$", "$argon2", "$2a$"} {
				if strings.Contains(db, form) {
					t.Errorf("the database has a readable %s hash", form)
				}
			}
			if !strings.Contains(db, "== shinkai_accounts\n(") || !strings.Contains(db, id) {
				t.Error("control: the dump is empty")
			}
		})
	}
}

// Whoever can write to the database copies encrypted values to other places. Nobody may get in by that.
func TestSwappedValues(t *testing.T) {
	s := newService(t, allSteps...)
	const ana, budi = "ana@example.com", "budi@example.com"
	const anaPW, budiPIN = "rahasia panjang milik ana", "580316"
	a, err := s.pkg().Account.Create(ctx, map[string]any{"email": ana}, shinkai.WithVerified("email"), shinkai.WithPassword(anaPW))
	if err != nil {
		t.Fatal(err)
	}
	b := s.person(budi)
	first := s.client()
	x := first.password(ana, anaPW)
	x = first.call("step", x.ticket(), "pin", "pin", pin)
	anaSecret := first.call("setup", x.ticket(), "mfa_authenticator").field("secret")
	x = first.call("step", x.ticket(), "mfa_authenticator", "code", totp(anaSecret, time.Now().Add(-30*time.Second)))
	want(t, "ana", x, 200, "")
	s.client().enrol(budi, budiPIN)

	reset := func() {
		s.exec(`DELETE FROM shinkai_sessions`)
		s.exec(`DELETE FROM shinkai_attempts`)
		s.exec(`DELETE FROM shinkai_devices`)
	}
	reset()
	// ana knows her own password, PIN and authenticator. She puts them into the account of budi.
	toBudi := func(pw, pin string) (answer, answer) {
		c := s.client()
		a := c.password(budi, pw)
		if a.status != 202 {
			return a, answer{}
		}
		return a, c.call("step", a.ticket(), "pin", "pin", pin)
	}
	s.exec(`CREATE TABLE accounts AS TABLE shinkai_accounts`)
	back := func() {
		s.exec(`UPDATE shinkai_accounts a SET password_hash = x.password_hash, pin_hash = x.pin_hash FROM accounts x WHERE a.id = x.id`)
		reset()
	}
	s.exec(`UPDATE shinkai_accounts SET password_hash = (SELECT password_hash FROM shinkai_accounts WHERE id = $1) WHERE id = $2`, a, b)
	r, _ := toBudi(anaPW, pin)
	want(t, "password hash of ana in the account of budi", r, 500, "LOGIN-FAILED")
	back()
	s.exec(`UPDATE shinkai_accounts SET password_hash = pin_hash WHERE id = $1`, b)
	r, _ = toBudi(budiPIN, pin)
	want(t, "PIN hash as password hash", r, 500, "LOGIN-FAILED")
	back()
	s.exec(`UPDATE shinkai_accounts SET pin_hash = (SELECT pin_hash FROM shinkai_accounts WHERE id = $1) WHERE id = $2`, a, b)
	_, r = toBudi(password, pin)
	want(t, "PIN hash of ana in the account of budi", r, 500, "LOGIN-FAILED")
	back()

	mfa := func() answer { // budi's password and PIN are known, ana's authenticator
		c := s.client()
		a := c.password(budi, password)
		a = c.call("step", a.ticket(), "pin", "pin", budiPIN)
		return c.call("step", a.ticket(), "mfa_authenticator", "code", totp(anaSecret, time.Now()))
	}
	want(t, "control: authenticator of ana for budi", mfa(), 401, "MFA-INVALID")
	reset()
	s.exec(`CREATE TABLE f AS TABLE shinkai_factors`)
	s.exec(`UPDATE shinkai_factors SET secret = (SELECT secret FROM f WHERE account_id = $1), counter = 0 WHERE account_id = $2`, a, b)
	want(t, "secret of ana in the row of budi", mfa(), 500, "LOGIN-FAILED")
	reset()
	s.exec(`UPDATE shinkai_factors t SET secret = f.secret FROM f WHERE f.id = t.id`)
	s.exec(`DELETE FROM shinkai_factors WHERE account_id = $1`, b)
	s.exec(`UPDATE shinkai_factors SET account_id = $1, counter = 0 WHERE account_id = $2`, b, a)
	if r := mfa(); r.status == 200 {
		t.Errorf("FINDING the authenticator row of ana, moved to the account of budi, signs in as budi: the secret is bound to the row, not to the account")
	}
	reset()
	s.exec(`DELETE FROM shinkai_factors`)
	s.exec(`INSERT INTO shinkai_factors SELECT * FROM f`)
	s.exec(`UPDATE shinkai_recovery_codes SET account_id = $1 WHERE account_id = $2 AND code_hash NOT IN (SELECT code_hash FROM shinkai_recovery_codes WHERE account_id = $1)`, b, a)
	c := s.client()
	r = c.password(budi, password)
	r = c.call("step", r.ticket(), "pin", "pin", budiPIN)
	r = c.call("step", r.ticket(), "recovery_code", "code", recoveryCodes(x)[0])
	want(t, "recovery codes of ana moved to budi", r, 401, "MFA-INVALID")
	reset()

	// the address in the queue: the code for budi must not go to ana
	s.client().email(ana)
	s.mail.code(t, ana, 1)
	s.exec(`CREATE TABLE q AS TABLE shinkai_otp`)
	c = s.client()
	r = c.email(budi)
	s.mail.code(t, budi, 1)
	s.exec(`UPDATE shinkai_otp SET address = (SELECT address FROM q WHERE account_id = $1), status = 'waiting', next_at = now(), send_tries = 0 WHERE account_id = $2`, a, b)
	time.Sleep(1500 * time.Millisecond)
	if n := len(s.mail.codes(ana)); n != 1 {
		t.Errorf("a code for budi went to ana: %d mails", n)
	}
	if e := scan[string](s, `SELECT status || ' ' || coalesce(last_error, '') FROM shinkai_otp WHERE account_id = $1`, b); e != "failed unreadable" {
		t.Errorf("the swapped address: %s", e)
	}
	// the values of a person
	s.exec(`UPDATE shinkai_identity SET data = (SELECT data FROM shinkai_identity WHERE account_id = $1) WHERE account_id = $2`, a, b)
	s.exec(`UPDATE shinkai_otp SET resend_at = now()`)
	want(t, "values of ana in the row of budi", c.call("challenge", r.ticket(), "email_otp"), 500, "LOGIN-FAILED")
	if n := len(s.mail.codes(ana)); n != 1 {
		t.Errorf("a code for budi went to ana")
	}
	s.noSession("swapped values")

	// keys
	for name, sql := range map[string]string{
		"keys of two purposes swapped": `UPDATE shinkai_keys k SET wrapped = (SELECT wrapped FROM shinkai_keys WHERE purpose = CASE k.purpose WHEN 'otp' THEN 'lookup' WHEN 'lookup' THEN 'otp' ELSE 'encrypt' END)`,
		"purpose changed":              `UPDATE shinkai_keys SET purpose = CASE purpose WHEN 'otp' THEN 'lookup' WHEN 'lookup' THEN 'otp' ELSE purpose END`,
		"a key deleted":                `ALTER TABLE shinkai_keys DISABLE TRIGGER USER; DELETE FROM shinkai_keys WHERE purpose = 'lookup'`,
		"a byte changed":               `UPDATE shinkai_keys SET wrapped = overlay(wrapped placing 'AAAA' from 30 for 4) WHERE purpose = 'otp'`,
	} {
		s.exec(`DROP TABLE IF EXISTS k`)
		s.exec(`CREATE TABLE k AS TABLE shinkai_keys`)
		s.exec(sql)
		if out, err := s.tryServe(); err == nil {
			t.Errorf("%s: the service starts", name)
		} else {
			t.Logf("%s: %s", name, lastLine(out))
		}
		s.exec(`INSERT INTO shinkai_keys SELECT * FROM k ON CONFLICT (id) DO UPDATE SET purpose = excluded.purpose, wrapped = excluded.wrapped`)
	}
}

// Not a defect, but good to know: tokens are plain SHA-256, so whoever can write to the database can make a session.
func TestDatabaseWriterMakesASession(t *testing.T) {
	s := newService(t)
	id := s.person("ana@example.com")
	token := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("own token 123456", 2)))
	s.exec(`INSERT INTO shinkai_sessions (account_id, device_type, slot, id, session_version, device_key, access_hash, expires_at, methods)
		VALUES ($1, 'mobile', 1, $1, 1, decode(repeat('04', 65), 'hex'), sha256($2), now() + interval '1 hour', '{identifier_password}')`, id, []byte(strings.Repeat("own token 123456", 2)))
	t.Logf("NOTE a row written by hand: %v", s.client().session(token))
}

func lastLine(s string) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return l[len(l)-1]
}

// tryServe starts the service and stops it again. err: it refused to start.
func (s *svc) tryServe(env ...string) (string, error) {
	c := exec.Command(service, "serve")
	c.Env, c.Dir = append(s.env[:len(s.env):len(s.env)], env...), filepath.Dir(s.file)
	c.Env = append(c.Env, "APP_PORT="+freePort(s.t))
	out := &syncBuffer{}
	c.Stdout, c.Stderr = out, out
	if err := c.Start(); err != nil {
		return "", err
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	for range 100 {
		select {
		case err := <-done:
			if err == nil {
				err = fmt.Errorf("ended")
			}
			return out.String(), err
		case <-time.After(50 * time.Millisecond):
			if strings.Contains(out.String(), `"listening"`) {
				c.Process.Kill()
				<-done
				return out.String(), nil
			}
		}
	}
	c.Process.Kill()
	<-done
	return out.String(), nil
}

func TestDangerousSettings(t *testing.T) {
	s := prepare(t)
	s.person("ana@example.com")
	if out, err := s.tryServe(); err != nil {
		t.Fatalf("control: %s", out)
	}
	set := func(path string, v any) object {
		keys := strings.Split(path, ".")
		for i := len(keys) - 1; i >= 0; i-- {
			v = object{keys[i]: v}
		}
		return v.(object)
	}
	for name, more := range map[string][]object{
		"min_answer_time 0":              {set("login.min_answer_time", "0s")},
		"min_answer_time 99ms":           {set("login.min_answer_time", "99ms")},
		"weak hash":                      {set("methods.identifier_password.hash", object{"algorithm": "pbkdf2-sha256", "iterations": 1000})},
		"md5":                            {set("methods.identifier_password.hash", object{"algorithm": "md5"})},
		"bcrypt for new passwords":       {set("methods.identifier_password.hash", object{"algorithm": "bcrypt"})},
		"password of 4":                  {set("methods.identifier_password.min_len", 4)},
		"1000 tries":                     {set("methods.identifier_password.throttle.tries_per_delay", 1000)},
		"no delays":                      {set("methods.identifier_password.throttle.delays", []string{})},
		"reset before the block ends":    {set("methods.identifier_password.throttle.reset_after", "1m")},
		"proxy everybody":                {set("trusted_proxies", []string{"0.0.0.0/0"})},
		"proxy everybody, IPv6":          {set("trusted_proxies", []string{"::/0"})},
		"origin wildcard":                {set("trusted_origins", []string{"*"})},
		"origin with wildcard":           {set("trusted_origins", []string{"https://*.example.com"})},
		"origin http":                    {set("trusted_origins", []string{"http://app.example.com"})},
		"origin null":                    {set("trusted_origins", []string{"null"})},
		"mail without encryption":        {set("delivery.email.tls", "none")},
		"mail header injection":          {set("delivery.email.from", "a <a@example.com>\r\nBcc: b@example.com")},
		"line break in the service name": {set("service_name", "Tokoku\r\nBcc: x")},
		"sms without https":              {methods("email_otp"), set("delivery.sms", object{"type": "api", "url": "http://sms.example", "body": object{"to": "{{to}}", "text": "{{text}}"}})},
		"help with parameters":           {set("notices.help", "https://x.example/?a=1")},
		"unknown setting":                {set("login.skip_mfa", true)},
		"other case":                     {set("Show", object{"response": true})},
		"PIN first":                      {methods("pin"), confirmLogin, options(option("", "pin"))},
		"two ways with one first step":   {methods("pin"), confirmLogin, options(option("", "identifier_password"), option("", "identifier_password", "pin"))},
		"MFA required, no method":        {options(option("required", "identifier_password"))},
		"MFA required, no confirmation":  {methods("mfa_authenticator"), options(option("required", "identifier_password"))},
		"MFA off for one option":         {methods("mfa_authenticator"), options(option("off", "identifier_password"))},
		"method without settings":        {options(option("", "email_otp"))},
		"PIN of 4 digits":                {methods("pin"), confirmLogin, options(option("", "identifier_password", "pin")), set("methods.pin.min_length", 4)},
		"code of 4 digits":               {methods("email_otp"), set("methods.email_otp.digits", 4)},
		"session for a year":             {set("session.max_age", "8760h")},
		"0 devices":                      {set("session.max_devices.mobile", 0)},
	} {
		s.configure(more...)
		if out, err := s.tryServe(); err == nil {
			t.Errorf("%s: the service starts", name)
		} else {
			t.Logf("%s: %.200s", name, lastLine(out))
		}
	}
	s.configure(set("trusted_proxies", []string{"0.0.0.0/1", "128.0.0.0/1"}))
	if _, err := s.tryServe(); err == nil {
		t.Log("NOTE trusted_proxies 0.0.0.0/1 and 128.0.0.0/1 together are accepted, and mean everybody")
	}
	s.configure()

	wrong := make([]byte, 32)
	copy(wrong, s.master)
	wrong[0]++
	key := func(b []byte) string { return "SHINKAI_MASTER_KEY=" + base64.StdEncoding.EncodeToString(b) }
	for name, env := range map[string]string{
		"no key": "SHINKAI_MASTER_KEY=", "zero key": key(make([]byte, 32)), "repeated key": key([]byte(strings.Repeat("abcd", 8))), "short key": key(s.master[:31]),
		"wrong key": key(wrong), "text as key": "SHINKAI_MASTER_KEY=geheim",
		"remote database without TLS":      "DB_DSN=postgres://u:planted-secret@192.0.2.1/x",
		"remote database, sslmode=require": "DB_DSN=postgres://u:planted-secret@192.0.2.1/x?sslmode=require",
		"broken DSN":                       "DB_DSN=postgres://u:planted-secret@:x/%zz",
		"bad log level":                    "LOG_LEVEL=trace",
	} {
		out, err := s.tryServe(env)
		if err == nil {
			t.Errorf("%s: the service starts", name)
		}
		if strings.Contains(out, "planted-secret") || strings.Contains(out, "geheim") || strings.Contains(out, strings.TrimPrefix(env, "SHINKAI_MASTER_KEY=")) && strings.HasPrefix(env, "SHINKAI_MASTER_KEY=") && len(env) > 20 {
			t.Errorf("FINDING %s: the message repeats a secret: %s", name, out)
		}
		t.Logf("%s: %.200s", name, lastLine(out))
	}
	if out, err := s.tryServe(key(wrong), "SHINKAI_PREVIOUS_MASTER_KEY="+base64.StdEncoding.EncodeToString(s.master)); err != nil {
		t.Errorf("a new master key with the old one: %s", out)
	}
	if out, err := s.tryServe(); err == nil {
		t.Errorf("the old master key still works after the change: %s", out)
	}
}

func TestShowResponse(t *testing.T) {
	for _, on := range []bool{false, true} {
		s := newService(t, object{"show": object{"response": on}})
		s.person("ana@example.com")
		a, b := s.client().password("ana@example.com", wrongPW), s.client().password("nobody@example.com", wrongPW)
		if leaks := strings.Contains(string(a.body), "wrong_password") && strings.Contains(string(b.body), "unknown_identifier"); leaks != on {
			t.Errorf("show.response=%v: %s %s", on, a.body, b.body)
		}
	}
}

// ---- sessions

func TestPlacesForSessions(t *testing.T) {
	const n = 400
	s := newService(t, object{"session": object{"max_devices": object{"web": 2, "mobile": 3}},
		"methods": object{"identifier_password": object{"max_wait": "10s"}}})
	id := s.person("ana@example.com")
	cs := make([]*client, n)
	for i := range cs { // known devices: each has its own count, so all may try at once
		cs[i] = s.client()
		if i%2 == 0 {
			cs[i].typ = "web"
		}
		key, _ := base64.RawURLEncoding.DecodeString(cs[i].dev.PublicKey())
		sum := sha256.Sum256(key)
		s.exec(`INSERT INTO shinkai_devices (account_id, device_key_hash) VALUES ($1, $2)`, id, sum[:])
	}
	all := parallel(n, func(i int) answer { return cs[i].password("ana@example.com", password) })
	t.Logf("%d logins at once: %v", n, tally(all))
	web, mobile := scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE device_type='web'`), scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE device_type='mobile'`)
	if web != 2 || mobile != 3 || tally(all)["200 "] < 100 {
		t.Errorf("sessions: %d web, %d mobile, want 2 and 3", web, mobile)
	}
	live := 0
	var token string
	var owner *client
	for i, a := range all {
		tk := a.field("access_token")
		if a.status == 200 && cs[i].typ == "web" {
			tk = cookies(a)["__Host-shinkai"][:43]
		}
		if tk != "" && s.client().session(tk).status == 200 {
			live++
			if cs[i].typ == "mobile" {
				token, owner = tk, cs[i]
			}
		}
	}
	if live != 5 {
		t.Errorf("%d of all tokens work, want 5", live)
	}

	check := func(what string, sql string, status int, args ...any) {
		t.Helper()
		s.exec(`CREATE TABLE old AS TABLE shinkai_accounts`)
		s.exec(`CREATE TABLE olds AS TABLE shinkai_sessions`)
		s.exec(sql, args...)
		if a := owner.session(token); a.status != status {
			t.Errorf("%s: %v, want %d", what, a, status)
		}
		s.exec(`UPDATE shinkai_accounts a SET status = o.status, status_until = o.status_until FROM old o WHERE a.id = o.id`)
		s.exec(`UPDATE shinkai_accounts a SET session_version = o.session_version FROM old o WHERE a.id = o.id`) // alone: a new status raises it
		s.exec(`DELETE FROM shinkai_sessions`)
		s.exec(`INSERT INTO shinkai_sessions SELECT * FROM olds`)
		s.exec(`DROP TABLE old, olds`)
	}
	check("control", `SELECT 1`, 200)
	for _, st := range []string{"pending", "deactivated", "suspended"} {
		check(st, `UPDATE shinkai_accounts SET status = $1`, 401, st)
	}
	check("closing", `UPDATE shinkai_accounts SET status = 'closing', status_until = now() + interval '1 day'`, 401)
	check("suspension that is over at once: a new status ends the session for good", `UPDATE shinkai_accounts SET status = 'suspended', status_until = now() - interval '1 second'`, 401)
	check("version up", `UPDATE shinkai_accounts SET session_version = session_version + 1`, 401)
	check("expired", `UPDATE shinkai_sessions SET expires_at = now()`, 401)
	check("signed out", `UPDATE shinkai_sessions SET access_hash = NULL`, 401)
	check("place above the limit", `UPDATE shinkai_sessions SET slot = slot + 3 WHERE device_type = 'mobile'`, 401)
	check("deleted", `DELETE FROM shinkai_sessions`, 401)

	// a lower limit works at once
	s.stop()
	s.configure(object{"session": object{"max_devices": object{"web": 1, "mobile": 1}}})
	s.start()
	live = 0
	for _, a := range all {
		if tk := a.field("access_token"); tk != "" && owner.session(tk).status == 200 {
			live++
		}
	}
	if live != 1 {
		t.Errorf("limit lowered to 1: %d mobile tokens work", live)
	}
	want(t, "login after the limit is lower", owner.password("ana@example.com", password), 200, "")
	if n := scan[int](s, `SELECT count(*) FROM shinkai_sessions WHERE device_type='mobile'`); n != 1 {
		t.Errorf("%d mobile sessions after a login, want 1", n)
	}
}

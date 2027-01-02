package e2e

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/moeghifar/shinkai/examples/client/device"
)

// app is one device of one person: a browser (web) or a phone (mobile).
type app struct {
	c      *C
	s      *server
	kind   string
	ip     string // the address behind the trusted proxy
	dev    *device.Device
	header map[string]string // more headers, or "" to send none
	paths  map[string]string // for a server with its own paths

	ticket, token string // of the newest answers
}

func newApp(c *C, s *server, kind string) *app {
	dev, err := device.New()
	c.must(err)
	n := number.Add(1)
	return &app{c: c, s: s, kind: kind, dev: dev, ip: fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255)}
}

// again is the same device with a new login.
func (a *app) again() *app {
	b := *a
	b.ticket, b.token, b.header = "", "", nil
	return &b
}

type errorDoc struct {
	Errors []struct {
		Status, Code, Title string
		Source              struct{ Pointer string }
		Meta                struct {
			RetryAfter   int    `json:"retry_after"`
			ServerTime   string `json:"server_time"`
			RefreshNonce string `json:"refresh_nonce"`
		}
	}
}

type answer struct {
	status int
	header http.Header
	body   []byte
	took   time.Duration
	err    error

	// what the body can hold
	Ticket    string
	ExpiresIn int `json:"expires_in"`
	Next      struct {
		Action  string
		Methods []string
	}
	Sent         *bool
	ResendAfter  int `json:"resend_after"`
	Secret       string
	AccountID    string `json:"account_id"`
	SessionID    string `json:"session_id"`
	Methods      []string
	AAL          int
	AccessToken  string   `json:"access_token"`
	RefreshToken string   `json:"refresh_token"`
	RefreshNonce string   `json:"refresh_nonce"`
	RefreshUntil string   `json:"refresh_until"`
	ExpiresAt    string   `json:"expires_at"`
	Recovery     []string `json:"recovery_codes"`
	MFASetup     *struct {
		Until time.Time
		Left  int `json:"logins_left"`
	} `json:"mfa_setup"`
	errorDoc
}

func (r *answer) code() string {
	if len(r.Errors) == 0 {
		return ""
	}
	return r.Errors[0].Code
}

func (r *answer) retry() int {
	if len(r.Errors) == 0 {
		return 0
	}
	return r.Errors[0].Meta.RetryAfter
}

// String is short and has no secret.
func (r *answer) String() string {
	switch {
	case r.err != nil:
		return "no answer: " + r.err.Error()
	case r.code() != "":
		return fmt.Sprintf("%d %s", r.status, r.code())
	case r.Next.Action != "":
		return fmt.Sprintf("%d %s %v", r.status, r.Next.Action, r.Next.Methods)
	}
	return fmt.Sprint(r.status)
}

// same is everything a client can see, without what is random by design.
func (r *answer) same() string {
	h := r.header.Clone()
	h.Del("Date")
	h.Del("X-Request-Id")
	var v map[string]any
	_ = json.Unmarshal(r.body, &v)
	if v["ticket"] != nil {
		v["ticket"] = "*"
	}
	if l, _ := v["errors"].([]any); len(l) == 1 {
		delete(l[0].(map[string]any), "id")
	}
	b, _ := json.Marshal(v)
	return fmt.Sprintf("%d %v %s", r.status, h, b)
}

// send makes one request and checks the answer against the contract. path is without /v1.
func (a *app) send(method, path string, body []byte, header map[string]string) *answer {
	at := "/v1" + path
	if a.paths != nil {
		at = a.paths[path]
	}
	req, err := http.NewRequest(method, a.s.url+at, bytes.NewReader(body))
	if err != nil {
		return &answer{err: err}
	}
	h := map[string]string{"X-Forwarded-For": a.ip}
	if method == http.MethodPost {
		h["Content-Type"] = "application/json"
		if path == "/login" { // the first step: this device signs the body as it is sent
			h["Device-Signature"] = a.dev.SignCall("shinkai/v1/login", body)
		}
		if a.kind == "web" {
			h["Origin"] = "https://app.example.com"
			h["Sec-Fetch-Site"] = "cross-site"
		}
	}
	for _, more := range []map[string]string{a.header, header} {
		for k, v := range more {
			h[k] = v
		}
	}
	for k, v := range h {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	start := time.Now()
	res, err := w.http.Do(req)
	if err != nil {
		return &answer{err: err}
	}
	defer res.Body.Close()
	r := &answer{status: res.StatusCode, header: res.Header}
	r.body, r.err = io.ReadAll(res.Body)
	r.took = time.Since(start)
	if r.err != nil {
		return r
	}
	w.contract.answer(method, path, a.kind == "web", r.status, r.header, r.body)
	if len(r.body) > 0 {
		if err := json.Unmarshal(r.body, r); err != nil {
			a.c.Errorf("%s %s: the answer isn't JSON: %v", method, path, err)
		}
	}
	for _, l := range res.Cookies() {
		switch l.Name {
		case "__Host-shinkai":
			r.AccessToken = l.Value
		case "__Host-shinkai-refresh":
			r.RefreshToken = l.Value
		}
	}
	for _, s := range append([]string{r.Ticket, r.AccessToken, r.RefreshToken, r.Secret}, r.Recovery...) {
		if s != "" {
			secret(s)
		}
	}
	if r.Ticket != "" {
		a.ticket = r.Ticket
	}
	if r.status == 200 && r.AccessToken != "" {
		a.token = r.AccessToken
	}
	return r
}

type fields = map[string]any

// firstBody is the body of the first step. send signs it.
func (a *app) firstBody(method, identifier string, more fields) []byte {
	f := fields{"method": method, "identifier": identifier, "device": a.dev.FirstStep(a.kind, time.Now())}
	for k, v := range more {
		f[k] = v
	}
	b, _ := json.Marshal(f)
	return b
}

func (a *app) first(method, identifier string, more fields) *answer {
	b := a.firstBody(method, identifier, more)
	w.contract.request("/login", b)
	return a.send("POST", "/login", b, nil)
}

func (a *app) password(p *person) *answer { return a.passwordAs(p.login(), p.password) }

func (a *app) passwordAs(identifier, password string) *answer {
	return a.first("identifier_password", identifier, fields{"password": password})
}

func (a *app) email(p *person) *answer { return a.first("email_otp", p.email, nil) }

// ticketBody is the body of a call with a ticket. value is the PIN or code.
func ticketBody(call, ticket, method, value string) []byte {
	f := fields{"ticket": ticket, "method": method}
	switch {
	case call == "challenge" && value != "":
		f["channel"] = value
	case call == "step" && method == "pin":
		f["pin"] = value
	case call == "step":
		f["code"] = value
	}
	b, _ := json.Marshal(f)
	return b
}

func (a *app) sign(call string, body []byte) map[string]string {
	return map[string]string{"Device-Signature": a.dev.SignCall("shinkai/v1/login/"+call, body)}
}

func (a *app) call(call, method, value string) *answer {
	b := ticketBody(call, a.ticket, method, value)
	w.contract.request("/login/"+call, b)
	return a.send("POST", "/login/"+call, b, a.sign(call, b))
}

func (a *app) step(method, value string) *answer { return a.call("step", method, value) }
func (a *app) challenge(method string) *answer   { return a.call("challenge", method, "") }
func (a *app) setup(method string) *answer       { return a.call("setup", method, "") }

// session asks who is signed in with this token, by cookie or bearer.
func (a *app) session(token string) *answer {
	h := map[string]string{"Authorization": "Bearer " + token}
	if a.kind == "web" {
		h = map[string]string{"Cookie": "__Host-shinkai=" + token}
	}
	return a.send("GET", "/session", nil, h)
}

// refresh asks for new tokens with the ones of r: a browser by cookie and nonce, a phone in the body.
func (a *app) refresh(r *answer) *answer { return a.refreshWith(r.RefreshToken, r.RefreshNonce) }

func (a *app) refreshBody(token, nonce string) ([]byte, map[string]string) {
	f, h := fields{"refresh_token": token}, map[string]string{}
	if a.kind == "web" {
		f, h = fields{"refresh_nonce": nonce}, map[string]string{"Cookie": "__Host-shinkai-refresh=" + token}
	}
	b, _ := json.Marshal(f)
	h["Device-Signature"] = a.dev.SignCall("shinkai/v1/session/refresh", b)
	return b, h
}

func (a *app) refreshWith(token, nonce string) *answer {
	b, h := a.refreshBody(token, nonce)
	w.contract.request("/session/refresh", b)
	return a.send("POST", "/session/refresh", b, h)
}

// tokens names a session for a logout: a browser sends the cookies it has, a phone one token as bearer.
func (a *app) tokens(access, refresh string) map[string]string {
	h := map[string]string{"Content-Type": ""}
	var l []string
	if access != "" {
		l = append(l, "__Host-shinkai="+access)
	}
	if refresh != "" {
		l = append(l, "__Host-shinkai-refresh="+refresh)
	}
	switch {
	case a.kind == "web":
		h["Cookie"] = strings.Join(l, "; ")
	case refresh != "":
		h["Authorization"] = "Bearer " + refresh
	case access != "":
		h["Authorization"] = "Bearer " + access
	}
	return h
}

func (a *app) logout(access, refresh string) *answer {
	return a.send("POST", "/logout", nil, a.tokens(access, refresh))
}

func (a *app) logoutAll(access string) *answer {
	return a.send("POST", "/logout/all", nil, a.tokens(access, ""))
}

// ---- expectations

func (c *C) want(what string, r *answer, status int, code string) *answer {
	c.Helper()
	if r.err != nil || r.status != status || r.code() != code {
		c.Fatalf("%s: got %v, want %d %s", what, r, status, code)
	}
	return r
}

func (c *C) next(what string, r *answer, action string, methods ...string) *answer {
	c.Helper()
	if r.err != nil || r.status != 202 || r.Next.Action != action || !slices.Equal(r.Next.Methods, methods) {
		c.Fatalf("%s: got %v, want 202 %s %v", what, r, action, methods)
	}
	return r
}

// signedIn proves the login three times: 200, the token works, and the row in the database has the right methods.
func (a *app) signedIn(d *database, p *person, r *answer, aal int, methods ...string) *answer {
	a.c.Helper()
	a.c.want("last step", r, 200, "")
	if r.AccountID != p.id.String() || !slices.Equal(r.Methods, methods) || r.AAL != aal {
		a.c.Fatalf("signed in with %v AAL%d, want %v AAL%d", r.Methods, r.AAL, methods, aal)
	}
	who := a.c.want("GET /session", a.session(r.AccessToken), 200, "")
	if who.AccountID != r.AccountID || who.SessionID != r.SessionID || who.AAL != aal || !slices.Equal(who.Methods, methods) {
		a.c.Fatalf("GET /session says something else than the login")
	}
	if n := d.one(a.c, `SELECT count(*) FROM shinkai_sessions WHERE id=$1 AND account_id=$2 AND methods=$3 AND aal=$4`, r.SessionID, p.id, methods, aal); n != 1 {
		a.c.Fatalf("the session is not in the database")
	}
	return r
}

// parallel sends the same thing n times at once.
func parallel(n int, f func(i int) *answer) []*answer {
	out := make([]*answer, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() { <-start; out[i] = f(i) })
	}
	close(start)
	wg.Wait()
	return out
}

// good counts the accepted ones and shows all kinds of answers, such as "1× 200, 39× 401 LOGIN-EXPIRED".
func good(all []*answer) (n int, first *answer, text string) {
	kinds := map[string]int{}
	for _, r := range all {
		k := r.String()
		if r.err == nil && r.status < 300 {
			n++
			first = r
			k = fmt.Sprint(r.status)
		}
		kinds[k]++
	}
	var l []string
	for k, v := range kinds {
		l = append(l, fmt.Sprintf("%d× %s", v, k))
	}
	slices.Sort(l)
	return n, first, strings.Join(l, ", ")
}

// ---- authenticator app

type authenticator struct {
	secret []byte
	last   int64
}

func newAuthenticator(c *C, text string) *authenticator {
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	c.must(err)
	return &authenticator{secret: b}
}

// code gives a code that was not used yet. The server allows one step back and one ahead, so three work without waiting.
func (t *authenticator) code() string {
	for {
		now := time.Now()
		step, left := now.Unix()/30, 30-now.Unix()%30
		if left <= 4 { // the oldest one could end on its way
			step++
		}
		if n := max(t.last+1, step-1); n <= now.Unix()/30+1 {
			t.last = n
			return secret(t.at(n))
		}
		time.Sleep(time.Second)
	}
}

func (t *authenticator) at(step int64) string {
	m := hmac.New(sha1.New, t.secret)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	s := m.Sum(nil)
	n := binary.BigEndian.Uint32(s[s[19]&15:]) & 0x7fffffff
	return fmt.Sprintf("%06d", n%1_000_000)
}

func wrong(code string) string { // another code of the same form
	return string('0'+(code[0]-'0'+5)%10) + code[1:]
}

// enrol sets a PIN and an authenticator in the first login, where the server asks for them.
func (a *app) enrol(p *person, r *answer) *answer {
	a.c.Helper()
	for r.status == 202 && r.Next.Action == "setup" {
		switch m := r.Next.Methods[0]; m {
		case "pin":
			a.c.want("setup pin", a.setup(m), 204, "")
			p.pin = newPIN()
			r = a.step(m, p.pin)
		default:
			s := a.c.want("setup authenticator", a.setup(m), 202, "")
			p.app = newAuthenticator(a.c, s.Secret)
			r = a.step(m, p.app.code())
			if r.status == 200 {
				p.recovery = r.Recovery
			}
		}
	}
	return a.c.want("end of the first login", r, 200, "")
}

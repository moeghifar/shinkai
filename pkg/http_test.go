package shinkai

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/moeghifar/libgo/pkg/xerr"
	"github.com/moeghifar/libgo/pkg/xttp"
)

const planted = "PLANTED-secret-7f3a"

// The fixture has no login options, so only the login itself says METHOD-OFF: the request passed all outer rules.
const passed = CodeMethodOff

type httpFixture struct {
	s      *Shinkai
	mu     sync.Mutex
	events []Event
	log    bytes.Buffer
}

func (f *httpFixture) lastEvent() Event {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.events) == 0 {
		return Event{}
	}
	return f.events[len(f.events)-1]
}

func newHTTPFixture(change func(*Settings)) *httpFixture {
	set := &Settings{I18n: I18nSettings{Default: "en", Locales: []string{"en", "id"}}, Show: ShowSettings{Log: true}}
	if change != nil {
		change(set)
	}
	f := &httpFixture{}
	f.s = &Shinkai{set: set, log: slog.New(slog.NewTextHandler(&f.log, nil))}
	f.s.Login, f.s.Session = &Login{s: f.s}, &Sessions{s: f.s}
	f.s.limit = newLimiter(DefaultSettings().RateLimit)
	f.s.onEvent = func(_ context.Context, e Event) {
		f.mu.Lock()
		f.events = append(f.events, e)
		f.mu.Unlock()
	}
	return f
}

// serveHTTP runs the app on a real port without any error handler or recover middleware.
func serveHTTP(t *testing.T, app *fiber.App, wrap func(net.Listener) net.Listener) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if wrap != nil {
		l = wrap(l)
	}
	go func() { _ = app.Listener(l, fiber.ListenConfig{DisableStartupMessage: true}) }()
	t.Cleanup(func() { _ = app.Shutdown() })
	return addr
}

type httpAnswer struct {
	status int
	header http.Header
	body   string
}

func (a httpAnswer) code(t *testing.T) string {
	t.Helper()
	var d struct {
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal([]byte(a.body), &d); err != nil || len(d.Errors) != 1 {
		t.Fatalf("not one error: %d %s", a.status, a.body)
	}
	if ct := a.header.Get("Content-Type"); ct != "application/vnd.api+json" {
		t.Errorf("content type %q", ct)
	}
	if d.Errors[0]["status"] != fmt.Sprint(a.status) {
		t.Errorf("status %v in a %d", d.Errors[0]["status"], a.status)
	}
	return d.Errors[0]["code"].(string)
}

func readAnswer(t *testing.T, r *bufio.Reader) httpAnswer {
	t.Helper()
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if strings.Contains(string(b), planted) || strings.Contains(fmt.Sprint(res.Header), planted) {
		t.Errorf("planted text in the answer: %s", b)
	}
	return httpAnswer{res.StatusCode, res.Header, string(b)}
}

// rawHTTP sends exactly these header lines. Every answer must have the safe headers.
func rawHTTP(t *testing.T, addr, request, body string, headers ...string) httpAnswer {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, rawRequest(request, body, headers...))
	a := readAnswer(t, bufio.NewReader(conn))
	for name, want := range answerHeaders {
		if got := a.header.Values(name); len(got) != 1 || got[0] != want {
			t.Errorf("%s: header %s is %q", request, name, got)
		}
	}
	return a
}

func rawRequest(request, body string, headers ...string) string {
	var b strings.Builder
	b.WriteString(request + " HTTP/1.1\r\n")
	host := false
	for _, h := range headers {
		host = host || strings.HasPrefix(strings.ToLower(h), "host:")
		b.WriteString(h + "\r\n")
	}
	if !host {
		b.WriteString("Host: example.com\r\n")
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(body))
	}
	return b.String() + "\r\n" + body
}

const (
	ctJSON    = "Content-Type: application/json"
	webOrigin = "Origin: http://example.com"
)

func firstStep(kind string) string {
	return `{"method":"identifier_password","identifier":"budi@example.com","password":"` + planted + `","device":{"type":"` + kind +
		`","key":"k","signed_at":"t"}}`
}

func TestHTTPRequestRules(t *testing.T) {
	f := newHTTPFixture(nil)
	app := fiber.New()
	app.Post("/login", f.s.LoginHandler())
	app.Post("/step", f.s.StepHandler())
	app.Post("/challenge", f.s.ChallengeHandler())
	app.Post("/setup", f.s.SetupHandler())
	addr := serveHTTP(t, app, nil)

	pad := func(n int) string {
		s := firstStep("mobile")
		return s + strings.Repeat(" ", n-len(s))
	}
	// A ticket that can't exist: LOGIN-EXPIRED comes from the login itself, so the request passed all outer rules.
	const step, send, ticketPassed = `{"ticket":"x","method":"pin","pin":"1"}`, `{"ticket":"x","method":"email_otp"}`, CodeExpired
	padStep := func(n int) string { return step + strings.Repeat(" ", n-len(step)) }
	tests := []struct {
		name, path, body, want string
		headers                []string
	}{
		{"mobile", "/login", firstStep("mobile"), passed, []string{ctJSON}},
		{"charset", "/login", firstStep("mobile"), passed, []string{"content-type: Application/JSON; Charset=UTF-8"}},
		{"other charset", "/login", firstStep("mobile"), CodeValidation, []string{ctJSON + "; charset=latin1"}},
		{"other parameter", "/login", firstStep("mobile"), CodeValidation, []string{ctJSON + "; charset=utf-8; x=1"}},
		{"no type", "/login", firstStep("mobile"), CodeValidation, nil},
		{"text", "/login", firstStep("mobile"), CodeValidation, []string{"Content-Type: text/plain"}},
		{"two in one line", "/login", firstStep("mobile"), CodeValidation, []string{"Content-Type: text/plain, application/json"}},
		{"json suffix", "/login", firstStep("mobile"), CodeValidation, []string{"Content-Type: application/json-patch+json"}},
		{"form", "/login", firstStep("mobile"), CodeValidation, []string{"Content-Type: application/x-www-form-urlencoded"}},
		{"encoding", "/login", firstStep("mobile"), CodeValidation, []string{ctJSON, "Content-Encoding: gzip"}},
		{"empty encoding", "/login", firstStep("mobile"), CodeValidation, []string{ctJSON, "Content-Encoding:"}},
		{"no body", "/login", "", CodeValidation, []string{ctJSON, "Content-Length: 0"}},
		{"unknown field", "/login", `{"x":"` + planted + `"}`, CodeValidation, []string{ctJSON}},
		{"device type", "/login", firstStep(planted), CodeValidation, []string{ctJSON}},
		{"8 KiB", "/login", pad(maxBody), passed, []string{ctJSON}},
		{"8 KiB+1", "/login", pad(maxBody + 1), CodeValidation, []string{ctJSON}},
		{"challenge 8 KiB+1", "/challenge", pad(maxBody + 1), CodeValidation, []string{ctJSON}},
		{"setup 8 KiB+1", "/setup", pad(maxBody + 1), CodeValidation, []string{ctJSON}},
		{"step 16 KiB", "/step", padStep(maxStepBody), ticketPassed, []string{ctJSON}},
		{"step 16 KiB+1", "/step", padStep(maxStepBody + 1), CodeValidation, []string{ctJSON}},
		{"signature twice", "/step", step, CodeValidation, []string{ctJSON, "Device-Signature: a", "device-signature: a"}},
		{"signature twice, one empty", "/step", step, CodeValidation, []string{ctJSON, "Device-Signature: a", "Device-Signature:"}},
		{"challenge", "/challenge", send, ticketPassed, []string{ctJSON, "Device-Signature: a"}},
		{"setup", "/setup", send, ticketPassed, []string{ctJSON, "Device-Signature: a"}},

		{"web", "/login", firstStep("web"), passed, []string{ctJSON, webOrigin, "Sec-Fetch-Site: same-origin"}},
		{"web without origin", "/login", firstStep("web"), CodeOriginForbidden, []string{ctJSON}},
		{"mobile with origin", "/login", firstStep("mobile"), CodeOriginForbidden, []string{ctJSON, webOrigin}},
		{"mobile with fetch site", "/login", firstStep("mobile"), CodeOriginForbidden, []string{ctJSON, "Sec-Fetch-Site: none"}},
		{"empty origin", "/login", firstStep("mobile"), CodeOriginForbidden, []string{ctJSON, "Origin:"}},
		{"origin twice", "/login", firstStep("web"), CodeOriginForbidden, []string{ctJSON, webOrigin, webOrigin}},
		{"ticket from another website", "/step", step, CodeOriginForbidden, []string{ctJSON, "Origin: http://evil.test"}},
		{"ticket from a hidden page", "/step", step, CodeOriginForbidden, []string{ctJSON, "Sec-Fetch-Site: cross-site"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := rawHTTP(t, addr, "POST "+tt.path, tt.body, tt.headers...)
			if got := a.code(t); got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
			if tt.want != passed && tt.want != ticketPassed {
				e := f.lastEvent()
				if e.Result != tt.want || e.IP != "127.0.0.1" || e.Reason == "" || e.Action == "" {
					t.Errorf("event %+v", e)
				}
			}
		})
	}
	chunked := rawHTTP(t, addr, "POST /login", "", ctJSON, "Transfer-Encoding: chunked\r\nHost: example.com\r\n\r\n"+
		fmt.Sprintf("%x\r\n%s\r\n0\r\n", maxBody+1, pad(maxBody+1)))
	if chunked.code(t) != CodeValidation {
		t.Error("a chunked body escapes the limit")
	}
	if strings.Contains(f.log.String(), planted) || strings.Contains(fmt.Sprint(f.events), planted) {
		t.Error("planted text in the log or an event")
	}
}

func TestHTTPStreamedBody(t *testing.T) {
	f := newHTTPFixture(nil)
	app := fiber.New(fiber.Config{StreamRequestBody: true, BodyLimit: 1024})
	app.Post("/login", f.s.LoginHandler())
	addr := serveHTTP(t, app, nil)
	ok := firstStep("mobile")
	if c := rawHTTP(t, addr, "POST /login", ok+strings.Repeat(" ", maxBody-len(ok)), ctJSON).code(t); c != passed {
		t.Error(c)
	}
	big := fmt.Sprintf("%x\r\n%s\r\n0\r\n", maxBody+1, ok+strings.Repeat(" ", maxBody+1-len(ok)))
	if c := rawHTTP(t, addr, "POST /login", "", ctJSON, "Transfer-Encoding: chunked\r\nHost: example.com\r\n\r\n"+big).code(t); c != CodeValidation {
		t.Error(c)
	}
}

func TestHTTPOrigin(t *testing.T) {
	const proxy = "127.0.0.1"
	tests := []struct {
		name, origin, host string
		trusted, proxies   []string
		public             string
		headers            []string
		want               bool
	}{
		{name: "own", origin: "http://example.com", want: true},
		{name: "own default port", origin: "http://example.com:80", want: true},
		{name: "host default port", origin: "http://example.com", host: "example.com:80", want: true},
		{name: "own port", origin: "http://example.com:8080", host: "example.com:8080", want: true},
		{name: "upper case", origin: "HTTP://EXAMPLE.com", want: true},
		{name: "IPv6", origin: "http://[::1]", host: "[::1]:80", want: true},
		{name: "null", origin: "null"},
		{name: "other scheme", origin: "https://example.com"},
		{name: "port of the other scheme", origin: "http://example.com:443"},
		{name: "other port", origin: "http://example.com:8080"},
		{name: "subdomain", origin: "http://a.example.com"},
		{name: "parent", origin: "http://example.com", host: "a.example.com"},
		{name: "suffix trick", origin: "http://example.com.evil.test"},
		{name: "prefix trick", origin: "http://evilexample.com"},
		{name: "trailing dot", origin: "http://example.com."},
		{name: "user", origin: "http://example.com@evil.test"},
		{name: "user on own host", origin: "http://x@example.com"},
		{name: "path", origin: "http://example.com/"},
		{name: "query", origin: "http://example.com?"},
		{name: "fragment", origin: "http://example.com#"},
		{name: "two", origin: "http://example.com http://evil.test"},
		{name: "list", origin: "http://example.com, http://evil.test"},
		{name: "scheme only", origin: "http://"},
		{name: "strange host", origin: "http://a@b", proxies: []string{proxy}, headers: []string{"X-Forwarded-Host: a@b"}},
		{name: "extension", origin: "chrome-extension://example.com", trusted: []string{"chrome-extension://example.com"}},
		{name: "trusted", origin: "https://app.example.org", trusted: []string{"https://App.example.org:443"}, want: true},
		{name: "trusted, http", origin: "http://app.example.org", trusted: []string{"https://app.example.org"}},
		{name: "star isn't a rule", origin: "http://evil.test", trusted: []string{"*", "null", ""}},
		{name: "null isn't a rule", origin: "null", trusted: []string{"*", "null", ""}},

		{name: "forwarded without trust", origin: "https://example.com", headers: []string{"X-Forwarded-Proto: https"}},
		{name: "forwarded host without trust", origin: "http://evil.test", headers: []string{"X-Forwarded-Host: evil.test"}},
		{name: "forwarded by another peer", origin: "https://example.com", proxies: []string{"10.0.0.0/8"}, headers: []string{"X-Forwarded-Proto: https"}},
		{name: "forwarded", origin: "https://example.com", host: "inner:9000", proxies: []string{proxy},
			headers: []string{"X-Forwarded-Proto: https", "X-Forwarded-Host: example.com"}, want: true},
		{name: "forwarded, only proto", origin: "https://example.com", proxies: []string{"127.0.0.0/8"}, headers: []string{"X-Forwarded-Proto: https"}, want: true},
		{name: "forwarded, http page", origin: "http://example.com", proxies: []string{proxy}, headers: []string{"X-Forwarded-Proto: https"}},
		{name: "nearest proxy wins", origin: "http://evil.test", proxies: []string{proxy}, headers: []string{"X-Forwarded-Host: evil.test, example.com"}},
		{name: "nearest proxy wins, lines", origin: "http://evil.test", proxies: []string{proxy}, headers: []string{"X-Forwarded-Host: evil.test", "X-Forwarded-Host: example.com"}},
		{name: "forwarded garbage", origin: "http://example.com", proxies: []string{proxy}, headers: []string{"X-Forwarded-Proto: gopher"}},

		{name: "public origin", origin: "https://id.example.com", public: "https://id.example.com", want: true},
		{name: "public origin, the host of the request counts no more", origin: "http://example.com", public: "https://id.example.com"},
		{name: "public origin, a forwarded host counts no more", origin: "http://evil.test", public: "https://id.example.com",
			proxies: []string{proxy}, headers: []string{"X-Forwarded-Host: evil.test"}},
		{name: "public origin, trusted still counts", origin: "https://app.example.org", public: "https://id.example.com",
			trusted: []string{"https://app.example.org"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHTTPFixture(func(s *Settings) {
				s.TrustedOrigins, s.TrustedProxies, s.PublicOrigin = tt.trusted, tt.proxies, tt.public
			})
			app := fiber.New()
			app.Post("/", f.s.LoginHandler())
			addr := serveHTTP(t, app, nil)
			h := append([]string{ctJSON, "Origin: " + tt.origin}, tt.headers...)
			if tt.host != "" {
				h = append(h, "Host: "+tt.host)
			}
			got := rawHTTP(t, addr, "POST /", firstStep("web"), h...).code(t)
			if want := map[bool]string{true: passed, false: CodeOriginForbidden}[tt.want]; got != want {
				t.Fatalf("got %s, want %s", got, want)
			}
		})
	}
}

func TestHTTPOriginTLS(t *testing.T) {
	src := httptest.NewUnstartedServer(nil)
	src.StartTLS()
	defer src.Close()
	f := newHTTPFixture(nil)
	app := fiber.New()
	app.Post("/", f.s.LoginHandler())
	addr := serveHTTP(t, app, func(l net.Listener) net.Listener {
		return tls.NewListener(l, &tls.Config{Certificates: src.TLS.Certificates})
	})
	for origin, want := range map[string]string{"https://" + addr: passed, "http://" + addr: CodeOriginForbidden} {
		req, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/", strings.NewReader(firstStep("web")))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		res, err := src.Client().Transport.RoundTrip(req)
		if err != nil { // the test certificate is valid for 127.0.0.1
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if !strings.Contains(string(b), want) {
			t.Errorf("%s: %s", origin, b)
		}
	}
}

func TestHTTPClientIP(t *testing.T) {
	const lo = "127.0.0.1"
	tests := []struct {
		name    string
		proxies []string
		xff     []string
		want    string
	}{
		{"direct", nil, nil, lo},
		{"spoofed without a proxy", nil, []string{"1.2.3.4"}, lo},
		{"spoofed, others are trusted", []string{"10.0.0.0/8"}, []string{"1.2.3.4"}, lo},
		{"one proxy", []string{lo}, []string{"1.2.3.4"}, "1.2.3.4"},
		{"spoofed through a proxy", []string{lo}, []string{"9.9.9.9, 1.2.3.4"}, "1.2.3.4"},
		{"two proxies", []string{lo, "10.0.0.0/8"}, []string{"9.9.9.9, 1.2.3.4, 10.0.0.7"}, "1.2.3.4"},
		{"lines are joined", []string{lo, "10.0.0.0/8"}, []string{"9.9.9.9", "1.2.3.4", "10.0.0.7"}, "1.2.3.4"},
		{"trusted address behind an unknown one", []string{lo, "10.0.0.0/8"}, []string{"10.0.0.7, 1.2.3.4"}, "1.2.3.4"},
		{"garbage", []string{lo, "10.0.0.0/8"}, []string{"1.2.3.4, " + planted + ", 10.0.0.7"}, "10.0.0.7"},
		{"garbage last", []string{lo}, []string{"1.2.3.4, unknown"}, lo},
		{"empty part", []string{lo}, []string{"1.2.3.4,"}, lo},
		{"only proxies", []string{lo, "10.0.0.0/8"}, []string{"10.0.0.8, 10.0.0.7"}, "10.0.0.8"},
		{"mapped", []string{"::ffff:127.0.0.1"}, []string{"::ffff:1.2.3.4"}, "1.2.3.4"},
		{"zone", []string{lo}, []string{"fe80::1%eth0"}, "fe80::1"},
		{"port", []string{lo}, []string{"[2001:db8::1]:4711"}, "2001:db8::1"},
		{"bad setting", []string{"nonsense", "0.0.0.0/99"}, []string{"1.2.3.4"}, lo},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHTTPFixture(func(s *Settings) { s.TrustedProxies = tt.proxies })
			g := f.s.guard()
			app := fiber.New()
			app.Get("/", g.handle("session", CodeFailed, func(c fiber.Ctx) error { return c.SendString(g.clientIP(c)) }))
			var h []string
			for _, x := range tt.xff {
				h = append(h, "x-forwarded-FOR: "+x)
			}
			if got := rawHTTP(t, serveHTTP(t, app, nil), "GET /", "", h...).body; got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

// Fiber uses its buffers again: what a call keeps must not change with the next request on the connection.
func TestHTTPSignedCallIsACopy(t *testing.T) {
	f := newHTTPFixture(func(s *Settings) { s.TrustedProxies = []string{"127.0.0.1"} })
	g := f.s.guard()
	var calls []SignedCall
	app := fiber.New()
	app.Post("/", g.handle("step", CodeFailed, func(c fiber.Ctx) error {
		call, err := g.readCall(c, "step", maxStepBody)
		calls = append(calls, call)
		return err
	}))
	conn, err := net.Dial("tcp", serveHTTP(t, app, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	r := bufio.NewReader(conn)
	for _, x := range []string{"a", "b"} {
		_, _ = io.WriteString(conn, rawRequest("POST /", `{"ticket":"`+x+`" }`, ctJSON, "Device-Signature: sig-"+x, "X-Forwarded-For: 2001:db8::"+x, webOrigin))
		readAnswer(t, r)
	}
	for i, x := range []string{"a", "b"} {
		c := calls[i]
		if string(c.Body) != `{"ticket":"`+x+`" }` || c.Signature != "sig-"+x || c.IP != "2001:db8::"+x || !c.Web {
			t.Errorf("call %s: %+v %s", x, c, c.Body)
		}
	}
}

func TestHTTPWriteLogin(t *testing.T) {
	jakarta := time.FixedZone("WIB", 7*3600)
	id := uuid.MustParse("01a2bd04-0d9a-7e51-9bf4-1aa32cf62ba7")
	signed := func(kind string, change ...func(*SignedIn)) *LoginResult {
		in := &SignedIn{SessionID: id, AccountID: id, DeviceType: kind, Methods: []string{MethodPassword}, AAL: 1, RefreshNonce: "n",
			ExpiresAt: time.Now().In(jakarta).Add(time.Hour), RefreshUntil: time.Now().Add(7 * 24 * time.Hour), AccessToken: "acc", RefreshToken: "ref"}
		for _, c := range change {
			c(in)
		}
		return &LoginResult{SignedIn: in}
	}
	sent := false
	missing := &Missing{Ticket: "tick", ExpiresIn: 900, Next: Next{"verify", []string{MethodPIN}}, Sent: &sent, ResendAfter: 41}
	tests := []struct {
		name   string
		res    *LoginResult
		web    bool
		status int
	}{
		{"web", signed("web"), true, 200},
		{"mobile", signed("mobile"), false, 200},
		{"missing", &LoginResult{Missing: missing}, true, 202},
		{"nil", nil, true, 500},
		{"empty", &LoginResult{}, true, 500},
		{"both", &LoginResult{Missing: missing, SignedIn: signed("web").SignedIn}, true, 500},
		{"mobile login from a web page", signed("mobile"), true, 500},
		{"web login without origin", signed("web"), false, 500},
		{"unknown type", signed("tv"), false, 500},
		{"no token", signed("web", func(s *SignedIn) { s.AccessToken = "" }), true, 500},
		{"already over", signed("web", func(s *SignedIn) { s.ExpiresAt = time.Now().Add(-time.Hour) }), true, 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newHTTPFixture(nil).s.guard()
			app := fiber.New()
			app.Post("/", g.handle("login", CodeFailed, func(c fiber.Ctx) error { return writeLogin(c, tt.res, tt.web) }))
			a := rawHTTP(t, serveHTTP(t, app, nil), "POST /", "")
			if a.status != tt.status {
				t.Fatalf("%d %s", a.status, a.body)
			}
			cookies := a.header.Values("Set-Cookie")
			for i := range cookies { // a second can pass before the answer
				cookies[i] = strings.NewReplacer("=604799;", "=604800;", "=3599;", "=3600;").Replace(cookies[i])
			}
			switch {
			case tt.status == 500:
				if a.code(t) != CodeFailed || len(cookies) != 0 || strings.Contains(a.body, "acc") {
					t.Errorf("%v %s", cookies, a.body)
				}
				return
			case tt.status == 202:
				if want := `{"ticket":"tick","expires_in":900,"next":{"action":"verify","methods":["pin"]},"sent":false,"resend_after":41}`; a.body != want || len(cookies) != 0 {
					t.Errorf("%v %s", cookies, a.body)
				}
			case tt.web:
				age := "3600"
				if tt.name == "already over" {
					age = "1" // never without an end
				}
				want := []string{"__Host-shinkai=acc; Max-Age=" + age + "; Path=/; HttpOnly; Secure; SameSite=Lax",
					"__Host-shinkai-refresh=ref; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Strict"}
				if len(cookies) != 2 || cookies[0] != want[0] || cookies[1] != want[1] {
					t.Errorf("cookies %q", cookies)
				}
				if strings.Contains(a.body, "_token") || strings.Contains(a.body, "acc\"") || strings.Contains(a.body, "ref\"") {
					t.Errorf("token in the body: %s", a.body)
				}
				if tt.res.SignedIn.AccessToken != "acc" {
					t.Error("the result of the caller was changed")
				}
			default:
				if len(cookies) != 0 || !strings.Contains(a.body, `"access_token":"acc"`) || !strings.Contains(a.body, `"refresh_token":"ref"`) {
					t.Errorf("%v %s", cookies, a.body)
				}
			}
			if ct := a.header.Get("Content-Type"); ct != "application/json" {
				t.Errorf("content type %s", ct)
			}
			if strings.Contains(a.body, "+07:00") {
				t.Errorf("time not in UTC: %s", a.body)
			}
		})
	}
}

func TestHTTPSmallAnswers(t *testing.T) {
	g := newHTTPFixture(nil).s.guard()
	app := fiber.New()
	add := func(path string, f func(fiber.Ctx) error) { app.Get(path, g.handle("x", CodeFailed, f)) }
	add("/options", func(c fiber.Ctx) error { return writeOptions(c, Options{FirstSteps: []string{"email_otp"}}) })
	add("/pin", func(c fiber.Ctx) error { return writeSetup(c, nil) })
	add("/totp", func(c fiber.Ctx) error { return writeSetup(c, &SetupResult{"S", "otpauth://x"}) })
	addr := serveHTTP(t, app, nil)
	for path, want := range map[string]string{
		"/options": `200 {"first_steps":["email_otp"],"identifiers":[],"phone_channels":[]}`,
		"/pin":     `204 `,
		"/totp":    `202 {"secret":"S","otpauth_url":"otpauth://x"}`,
	} {
		if a := rawHTTP(t, addr, "GET "+path, ""); fmt.Sprint(a.status, " ", a.body) != want {
			t.Errorf("%s: %d %s", path, a.status, a.body)
		}
	}
}

func TestHTTPErrors(t *testing.T) {
	cause := errors.New(planted)
	var typedNil *xerr.Error
	bad := wait(CodeRateLimited, 5)
	bad.Meta["x"] = func() {}
	tests := []struct {
		name, body, retry string
		status            int
		call              func() error
	}{
		{"wait", `"meta":{"retry_after":120}`, "120", 429, func() error { return wait(CodePINRateLimited, 120) }},
		{"wait without end", `"code":"PIN-RATE-LIMITED"`, "", 429, func() error { return wait(CodePINRateLimited, 0) }},
		{"source", `"source":{"pointer":"/password"}`, "", 400, func() error { return invalid("/password", cause) }},
		{"wrapped", `"code":"LOGIN-EXPIRED"`, "", 401, func() error { return fmt.Errorf("%s: %w", planted, fail(CodeExpired, cause)) }},
		{"meta", `"meta":{"server_time":"2026-12-29T03:00:00Z"}`, "", 400, func() error {
			e := invalid("/device/signed_at", nil)
			e.Meta = map[string]any{"server_time": "2026-12-29T03:00:00Z"}
			return e
		}},
		{"plain error", `"code":"LOGIN-FAILED"`, "", 500, func() error { return cause }},
		{"foreign code", `"code":"LOGIN-FAILED"`, "", 500, func() error {
			return &xerr.Error{Status: 418, Code: "DB-1", Title: planted, Detail: planted, Meta: map[string]any{"x": planted}}
		}},
		{"changed title", `"title":"Not signed in"`, "", 401, func() error {
			e := fail(CodeSessionInvalid, cause)
			e.Title, e.Detail, e.Status = planted, planted, 200
			return e
		}},
		{"fiber error", `"code":"LOGIN-FAILED"`, "", 500, func() error { return fiber.NewError(404, planted) }},
		{"typed nil", `"code":"LOGIN-FAILED"`, "", 500, func() error { return typedNil }},
		{"unusable meta", `"code":"LOGIN-FAILED"`, "", 500, func() error { return bad }},
		{"panic", `"code":"LOGIN-FAILED"`, "", 500, func() error { panic(planted) }},
		{"panic with an error", `"code":"LOGIN-FAILED"`, "", 500, func() error { panic(cause) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHTTPFixture(nil)
			g := f.s.guard()
			app := fiber.New()
			app.Get("/", g.handle("step", CodeFailed, func(fiber.Ctx) error { return tt.call() }))
			a := rawHTTP(t, serveHTTP(t, app, nil), "GET /", "")
			a.code(t)
			if a.status != tt.status || !strings.Contains(a.body, tt.body) || a.header.Get("Retry-After") != tt.retry && tt.name != "unusable meta" {
				t.Errorf("%d %q %s", a.status, a.header.Get("Retry-After"), a.body)
			}
			if strings.Contains(tt.name, "panic") {
				if e := f.lastEvent(); e.Action != "step" || e.Result != CodeFailed || e.Reason != "panic" {
					t.Errorf("event %+v", e)
				}
			}
			if strings.Contains(f.log.String(), planted) || strings.Contains(fmt.Sprint(f.events), planted) {
				t.Errorf("planted text in the log: %s", f.log.String())
			}
		})
	}
}

func TestHTTPSession(t *testing.T) {
	const cookie, bearer = "Cookie: __Host-shinkai=good", "Authorization: Bearer good"
	account := uuid.MustParse("01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe")
	check := func(_ context.Context, token string) (*SessionInfo, error) {
		info := &SessionInfo{AccountID: account, DeviceType: "web", Methods: []string{MethodPassword}, AAL: 1,
			ExpiresAt: time.Date(2026, 12, 29, 11, 0, 0, 0, time.FixedZone("", 7*3600))}
		switch token {
		case "good":
			return info, nil
		case "strong":
			info.AAL = 2
			return info, nil
		case "db":
			return info, errors.New(planted)
		case "nil":
			return nil, nil
		case "panic":
			panic(planted)
		}
		return nil, fail(CodeSessionInvalid, nil)
	}
	f := newHTTPFixture(nil)
	app := fiber.New()
	page := func(c fiber.Ctx) error {
		info, ok := SessionFrom(c)
		if !ok {
			return c.SendString("nobody")
		}
		protect(c) // the helper checks every answer; a real page sets its own headers
		return c.SendString("page of " + info.AccountID.String())
	}
	app.Get("/session", f.s.sessionHandler(check))
	app.All("/page", f.s.requireSession(check), page)
	app.All("/aal2", f.s.requireSession(check, WithAAL(2)), page)
	addr := serveHTTP(t, app, nil)

	tests := []struct {
		name, request string
		headers       []string
		want          string // error code, "" = in
	}{
		{"cookie", "GET /session", []string{cookie}, ""},
		{"bearer", "GET /session", []string{bearer}, ""},
		{"bearer, lower case", "GET /session", []string{"authorization: bearer good"}, ""},
		{"nothing", "GET /session", nil, CodeSessionInvalid},
		{"both", "GET /session", []string{cookie, bearer}, CodeSessionInvalid},
		{"cookie twice", "GET /session", []string{cookie + "; __Host-shinkai=good"}, CodeSessionInvalid},
		{"cookie in two lines", "GET /session", []string{cookie, "cookie: __Host-shinkai=other"}, CodeSessionInvalid},
		{"authorization twice", "GET /session", []string{bearer, bearer}, CodeSessionInvalid},
		{"basic", "GET /session", []string{"Authorization: Basic good"}, CodeSessionInvalid},
		{"basic of a test site", "GET /session", []string{cookie, "Authorization: Basic eDp5"}, ""},
		{"empty bearer and cookie", "GET /session", []string{cookie, "Authorization: Bearer"}, CodeSessionInvalid},
		{"refresh cookie", "GET /session", []string{"Cookie: __Host-shinkai-refresh=good"}, CodeSessionInvalid},
		{"cookie in other letters", "GET /session", []string{"Cookie: __host-shinkai=good"}, CodeSessionInvalid},
		{"wrong", "GET /session", []string{"Authorization: Bearer x"}, CodeSessionInvalid},
		{"database", "GET /session", []string{"Authorization: Bearer db"}, CodeSessionFailed},
		{"no result", "GET /session", []string{"Authorization: Bearer nil"}, CodeSessionFailed},
		{"panic", "GET /session", []string{"Authorization: Bearer panic"}, CodeSessionFailed},

		{"page", "GET /page", []string{cookie}, ""},
		{"page, database", "GET /page", []string{"Authorization: Bearer db"}, CodeSessionFailed},
		{"page, no result", "GET /page", []string{"Authorization: Bearer nil"}, CodeSessionFailed},
		{"page, panic", "GET /page", []string{"Authorization: Bearer panic"}, CodeSessionFailed},
		{"page, nobody", "GET /page", nil, CodeSessionInvalid},
		{"get from elsewhere", "GET /page", []string{cookie, "Origin: http://evil.test"}, ""},
		{"options", "OPTIONS /page", []string{cookie}, ""},
		{"post, own page", "POST /page", []string{cookie, webOrigin}, ""},
		{"post without origin", "POST /page", []string{cookie}, CodeOriginForbidden},
		{"post from elsewhere", "POST /page", []string{cookie, "Origin: http://evil.test"}, CodeOriginForbidden},
		{"delete from elsewhere", "DELETE /page", []string{cookie, "Origin: null"}, CodeOriginForbidden},
		{"post with bearer", "POST /page", []string{bearer}, ""},
		{"aal1", "GET /aal2", []string{cookie}, CodeMFARequired},
		{"aal2", "GET /aal2", []string{"Cookie: __Host-shinkai=strong"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := rawHTTP(t, addr, tt.request, "", tt.headers...)
			if tt.want != "" {
				if got := a.code(t); got != tt.want {
					t.Fatalf("got %s, want %s", got, tt.want)
				}
				return
			}
			if a.status != 200 || !strings.Contains(a.body, account.String()) {
				t.Fatalf("%d %s", a.status, a.body)
			}
			if strings.HasSuffix(tt.request, "/session") && !strings.Contains(a.body, `"expires_at":"2026-12-29T04:00:00Z"`) {
				t.Errorf("%s", a.body)
			}
		})
	}
	if strings.Contains(f.log.String(), planted) {
		t.Error("planted text in the log")
	}
}

type endStore struct {
	*readStore
	ended []string
	fail  error
}

func (s *endStore) EndSession(_ context.Context, h []byte) (uuid.UUID, error) {
	if s.fail != nil {
		return uuid.Nil, s.fail
	}
	s.ended = append(s.ended, fmt.Sprintf("%x", h[:2]))
	if len(s.ended) > 1 {
		return uuid.Nil, ErrNoRow
	}
	return uuid.Max, nil
}

func TestHTTPLogout(t *testing.T) {
	good, _ := newToken()
	other, _ := newToken()
	cookie, refresh, bearer := "Cookie: __Host-shinkai="+string(good), "Cookie: __Host-shinkai-refresh="+string(other), "Authorization: Bearer "+string(good)
	cleared := []string{"__Host-shinkai=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax", "__Host-shinkai-refresh=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict"}
	tests := []struct {
		name, request string
		headers       []string
		status        int
		code          string
		asked         int // tokens that reached the database
		clears        bool
	}{
		{"web", "POST /logout", []string{cookie, webOrigin}, 204, "", 1, true},
		{"web, both cookies", "POST /logout", []string{cookie + "; __Host-shinkai-refresh=" + string(other), webOrigin}, 204, "", 2, true},
		{"web, only the refresh cookie", "POST /logout", []string{refresh, webOrigin}, 204, "", 1, true},
		{"web, no cookie", "POST /logout", []string{webOrigin}, 204, "", 0, true},
		{"web, a token that can't be one", "POST /logout", []string{"Cookie: __Host-shinkai=x", webOrigin}, 204, "", 0, true},
		{"mobile", "POST /logout", []string{bearer}, 204, "", 1, false},
		{"mobile, nothing", "POST /logout", nil, 204, "", 0, false},
		{"mobile, two Authorization lines", "POST /logout", []string{bearer, bearer}, 204, "", 0, false},
		{"mobile, Basic", "POST /logout", []string{"Authorization: Basic " + string(good)}, 204, "", 0, false},
		{"token in the address", "POST /logout?token=" + string(good) + "&access_token=" + string(good), nil, 204, "", 0, false},
		{"token in a body", "POST /logout", []string{ctJSON, "X-Body: " + string(good)}, 204, "", 0, false},
		{"cookie without origin", "POST /logout", []string{cookie}, 403, CodeOriginForbidden, 0, false},
		{"refresh cookie without origin", "POST /logout", []string{refresh}, 403, CodeOriginForbidden, 0, false},
		{"another website", "POST /logout", []string{cookie, "Origin: http://evil.test"}, 403, CodeOriginForbidden, 0, false},
		{"another website, no cookie", "POST /logout", []string{"Origin: http://evil.test"}, 403, CodeOriginForbidden, 0, false},
		{"a hidden page", "POST /logout", []string{cookie, "Sec-Fetch-Site: cross-site"}, 403, CodeOriginForbidden, 0, false},
		{"origin null", "POST /logout", []string{cookie, "Origin: null"}, 403, CodeOriginForbidden, 0, false},
		{"bearer from another website", "POST /logout", []string{bearer, "Origin: http://evil.test"}, 403, CodeOriginForbidden, 0, false},
		{"everywhere, cookie without origin", "POST /all", []string{cookie}, 403, CodeOriginForbidden, 0, false},
		{"everywhere, another website", "POST /all", []string{cookie, "Origin: http://evil.test"}, 403, CodeOriginForbidden, 0, false},
		{"everywhere, nobody", "POST /all", []string{webOrigin}, 401, CodeSessionInvalid, 0, false},
		{"everywhere, cookie and bearer", "POST /all", []string{cookie, bearer, webOrigin}, 401, CodeSessionInvalid, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHTTPFixture(nil)
			st := &endStore{readStore: &readStore{on: func(context.Context, int32) error { return ErrNoRow }}}
			f.s.store = newReads(st, CacheSettings{})
			app := fiber.New()
			app.Post("/logout", f.s.LogoutHandler())
			app.Post("/all", f.s.LogoutAllHandler())
			a := rawHTTP(t, serveHTTP(t, app, nil), tt.request, "", tt.headers...)
			if a.status != tt.status || tt.code != "" && a.code(t) != tt.code || tt.code == "" && a.body != "" {
				t.Fatalf("%d %s", a.status, a.body)
			}
			if got := a.header.Values("Set-Cookie"); tt.clears != (len(got) == 2 && got[0] == cleared[0] && got[1] == cleared[1]) || !tt.clears && len(got) != 0 {
				t.Errorf("cookies %q", got)
			}
			if len(st.ended) != tt.asked {
				t.Errorf("%d tokens reached the database, want %d", len(st.ended), tt.asked)
			}
			if strings.Contains(f.log.String(), string(good)) || strings.Contains(fmt.Sprint(f.events), string(good)) {
				t.Error("a token in the log or an event")
			}
		})
	}

	// a database failure keeps the cookies, and too many requests are refused before the database is asked
	f := newHTTPFixture(nil)
	st := &endStore{readStore: &readStore{}, fail: errors.New(planted)}
	f.s.store = newReads(st, CacheSettings{})
	f.s.limit = newLimiter(RateLimitSettings{RefreshPerIP: Rate{3, time.Minute}})
	app := fiber.New()
	app.Post("/logout", f.s.LogoutHandler())
	app.Post("/all", f.s.LogoutAllHandler())
	app.Post("/refresh", f.s.RefreshHandler())
	addr := serveHTTP(t, app, nil)
	a := rawHTTP(t, addr, "POST /logout", "", cookie, webOrigin)
	if a.status != 500 || a.code(t) != CodeSessionFailed || len(a.header.Values("Set-Cookie")) != 0 {
		t.Errorf("database failure: %d %s %q", a.status, a.body, a.header.Values("Set-Cookie"))
	}
	if e := f.lastEvent(); e.Action != "logout" || e.Result != CodeSessionFailed {
		t.Errorf("event %+v", e)
	}
	rawHTTP(t, addr, "POST /logout", "")
	rawHTTP(t, addr, "POST /refresh", "{}", ctJSON)
	for _, path := range []string{"/logout", "/all", "/refresh"} { // one limit for the three
		a := rawHTTP(t, addr, "POST "+path, "{}", ctJSON, cookie, webOrigin)
		if a.status != 429 || a.code(t) != CodeSessionLimited || a.header.Get("Retry-After") == "" || len(a.header.Values("Set-Cookie")) != 0 {
			t.Errorf("%s: %d %s", path, a.status, a.body)
		}
	}
}

func TestHTTPRefresh(t *testing.T) {
	token, _ := newToken()
	cookie := "Cookie: __Host-shinkai-refresh=" + string(token)
	body := `{"refresh_nonce":"` + refreshNonce(token) + `"}`
	phone := `{"refresh_token":"` + string(token) + `"}`
	pad := func(n int) string { return phone + strings.Repeat(" ", n-len(phone)) }
	tests := []struct {
		name, body string
		headers    []string
		status     int
		code       string
		asked      int32 // looked for in the database
	}{
		{"web", body, []string{ctJSON, cookie, webOrigin}, 401, CodeSessionInvalid, 1},
		{"mobile", phone, []string{ctJSON}, 401, CodeSessionInvalid, 1},
		{"web without a cookie", body, []string{ctJSON, webOrigin}, 401, CodeSessionInvalid, 0},
		{"web with two cookies", body, []string{ctJSON, cookie + "; __Host-shinkai-refresh=" + string(token), webOrigin}, 401, CodeSessionInvalid, 0},
		{"web with the access cookie", body, []string{ctJSON, "Cookie: __Host-shinkai=" + string(token), webOrigin}, 401, CodeSessionInvalid, 0},
		{"web, token as bearer", `{}`, []string{ctJSON, "Authorization: Bearer " + string(token), webOrigin}, 401, CodeSessionInvalid, 0},
		{"mobile, token as bearer", `{}`, []string{ctJSON, "Authorization: Bearer " + string(token)}, 401, CodeSessionInvalid, 0},
		{"mobile, token in a cookie", `{}`, []string{ctJSON, cookie}, 401, CodeSessionInvalid, 0},
		{"web, token in the body", phone, []string{ctJSON, cookie, webOrigin}, 400, CodeSessionBadInput, 0},
		{"mobile with a nonce", `{"refresh_nonce":"x","refresh_token":"` + string(token) + `"}`, []string{ctJSON}, 400, CodeSessionBadInput, 0},
		{"unknown field", `{"refresh_token":"` + string(token) + `","device":{}}`, []string{ctJSON}, 400, CodeSessionBadInput, 0},
		{"field twice", `{"refresh_token":"x","refresh_token":"` + string(token) + `"}`, []string{ctJSON}, 400, CodeSessionBadInput, 0},
		{"other spelling", `{"Refresh_Token":"` + string(token) + `"}`, []string{ctJSON}, 400, CodeSessionBadInput, 0},
		{"no body", "", []string{ctJSON, "Content-Length: 0"}, 400, CodeSessionBadInput, 0},
		{"text", phone, []string{"Content-Type: text/plain"}, 400, CodeSessionBadInput, 0},
		{"form", "refresh_token=" + string(token), []string{"Content-Type: application/x-www-form-urlencoded"}, 400, CodeSessionBadInput, 0},
		{"8 KiB", pad(maxBody), []string{ctJSON}, 401, CodeSessionInvalid, 1},
		{"8 KiB+1", pad(maxBody + 1), []string{ctJSON}, 400, CodeSessionBadInput, 0},
		{"signature twice", phone, []string{ctJSON, "Device-Signature: a", "device-signature: a"}, 400, CodeSessionBadInput, 0},
		{"web without origin", body, []string{ctJSON, cookie}, 400, CodeSessionBadInput, 0}, // no browser: the cookie is not read
		{"cookie without origin", `{}`, []string{ctJSON, cookie}, 401, CodeSessionInvalid, 0},
		{"another website", body, []string{ctJSON, cookie, "Origin: http://evil.test"}, 403, CodeOriginForbidden, 0},
		{"a hidden page", body, []string{ctJSON, cookie, "Sec-Fetch-Site: cross-site"}, 403, CodeOriginForbidden, 0},
		{"mobile from a web page", phone, []string{ctJSON, "Origin: http://evil.test"}, 403, CodeOriginForbidden, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newHTTPFixture(nil)
			st := &readStore{on: func(context.Context, int32) error { return ErrNoRow }}
			f.s.store = newReads(st, CacheSettings{})
			app := fiber.New()
			app.Post("/refresh", f.s.RefreshHandler())
			a := rawHTTP(t, serveHTTP(t, app, nil), "POST /refresh?refresh_token="+string(token), tt.body, tt.headers...)
			if a.status != tt.status || a.code(t) != tt.code || len(a.header.Values("Set-Cookie")) != 0 {
				t.Fatalf("%d %s %q", a.status, a.body, a.header.Values("Set-Cookie"))
			}
			if st.n.Load() != tt.asked {
				t.Errorf("%d queries, want %d", st.n.Load(), tt.asked)
			}
			if e := f.lastEvent(); e.Action != "refresh" || e.Result != tt.code || e.IP != "127.0.0.1" || e.Reason == "" {
				t.Errorf("event %+v", e)
			}
			if strings.Contains(f.log.String(), string(token)) || strings.Contains(fmt.Sprint(f.events), string(token)) || strings.Contains(a.body, string(token)) {
				t.Error("the token in the log, an event or the answer")
			}
		})
	}
}

// A token that names no session gives an event, but a flood of them gives only a few. No token gives none.
func TestHTTPUnknownTokenEvents(t *testing.T) {
	f := newHTTPFixture(nil)
	st := &endStore{readStore: &readStore{on: func(context.Context, int32) error { return ErrNoRow }}}
	st.ended = []string{"the next one finds nothing"}
	f.s.store = newReads(st, CacheSettings{})
	app := fiber.New()
	app.Get("/session", f.s.SessionHandler())
	app.Post("/logout", f.s.LogoutHandler())
	addr := serveHTTP(t, app, nil)
	count := func() (n int) {
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, e := range f.events {
			if e.Reason == "unknown_token" && e.Result == CodeSessionInvalid && e.IP == "127.0.0.1" && e.AccountID == uuid.Nil {
				n++
			}
		}
		return n
	}
	for range 5 {
		rawHTTP(t, addr, "GET /session", "")
		rawHTTP(t, addr, "POST /logout", "")
	}
	if count() != 0 {
		t.Fatal("an event for a visitor who isn't signed in")
	}
	for i := range 40 {
		token, _ := newToken()
		if i%2 == 0 {
			if a := rawHTTP(t, addr, "GET /session", "", "Authorization: Bearer "+string(token)); a.code(t) != CodeSessionInvalid {
				t.Fatal(a.body)
			}
		} else if a := rawHTTP(t, addr, "POST /logout", "", "Authorization: Bearer "+string(token)); a.status != 204 {
			t.Fatal(a.status)
		}
	}
	if n := count(); n != 10 {
		t.Fatalf("%d events for 40 unknown tokens from one address, want 10", n)
	}
}

func TestHTTPLanguage(t *testing.T) {
	f := newHTTPFixture(func(s *Settings) {
		s.I18n.Locales = []string{"en", "id", "fr"}
		s.Messages = map[string]map[string]string{"id": {CodeInvalid: "Teks sendiri"}, "fr": {CodeInvalid: "Texte"}, "en": {CodeExpired: "Own text"}}
	})
	g := f.s.guard()
	app := fiber.New()
	app.Get("/:code", g.handle("login", CodeFailed, func(c fiber.Ctx) error { return fail(c.Params("code"), nil) }))
	addr := serveHTTP(t, app, nil)
	for _, tt := range []struct{ accept, code, want string }{
		{"", CodeInvalid, "Login or password is incorrect"},
		{"id", CodeInvalid, "Teks sendiri"},
		{"id-ID,id;q=0.9,en;q=0.8", CodePINInvalid, "PIN salah"},
		{"en;q=0.5, id", CodePINInvalid, "PIN salah"},
		{"ja", CodePINInvalid, "The PIN is wrong"},
		{"fr-CA", CodeInvalid, "Texte"},
		{"fr", CodeExpired, "Own text"},
		{"fr", CodePINInvalid, "The PIN is wrong"},
		{"en-GB", CodeExpired, "Own text"},
		{";;;q=x" + planted, CodePINInvalid, "The PIN is wrong"},
	} {
		if a := rawHTTP(t, addr, "GET /"+tt.code, "", "Accept-Language: "+tt.accept); !strings.Contains(a.body, `"title":"`+tt.want+`"`) {
			t.Errorf("%q: %s, want %s", tt.accept, a.body, tt.want)
		}
	}
}

func TestErrorTitlesComplete(t *testing.T) {
	for l, titles := range errorTitles {
		for code := range errorTable {
			if titles[code] == "" {
				t.Errorf("%s has no text in %s", code, l)
			}
		}
		if len(titles) != len(errorTable) {
			t.Errorf("%s has texts for unknown codes", l)
		}
	}
}

func TestMount(t *testing.T) {
	f := newHTTPFixture(nil)
	off := false
	api := xttp.New(xttp.Config{Info: xttp.Info{Title: "x", Version: "1"}, AccessLog: &off, Logger: f.s.log})
	f.s.Mount(api.Group("/v1"))
	addr := serveHTTP(t, api.App(), nil)
	for _, p := range []string{"POST /v1/login", "POST /v1/login/challenge", "POST /v1/login/step", "POST /v1/login/setup"} {
		body, want := "{}", CodeValidation
		if p == "POST /v1/login" {
			body, want = firstStep("mobile"), passed
		}
		a := rawHTTP(t, addr, p, body, ctJSON)
		if a.code(t) != want || !strings.Contains(a.body, `"id":"`) {
			t.Errorf("%s: %s", p, a.body)
		}
	}
	if a := rawHTTP(t, addr, "GET /v1/login/options", ""); a.status != 200 {
		t.Error(a)
	}
	if a := rawHTTP(t, addr, "GET /v1/session", ""); a.code(t) != CodeSessionInvalid {
		t.Error(a)
	}
	if a := rawHTTP(t, addr, "POST /v1/session/refresh", "{}", ctJSON); a.code(t) != CodeSessionInvalid {
		t.Error(a)
	}
	if a := rawHTTP(t, addr, "POST /v1/logout", ""); a.status != 204 || a.body != "" {
		t.Error(a)
	}
	if a := rawHTTP(t, addr, "POST /v1/logout/all", ""); a.code(t) != CodeSessionInvalid {
		t.Error(a)
	}
	doc := string(api.JSON())
	for _, want := range []string{`"/v1/login/step"`, `"NextStep"`, `"SignedIn"`, `"Device-Signature"`, `"409"`, `"loginSetup"`,
		`"/v1/session/refresh"`, `"refreshSession"`, `"RefreshRequest"`, `"/v1/logout"`, `"/v1/logout/all"`, `"logoutAll"`} {
		if !strings.Contains(doc, want) {
			t.Errorf("no %s in the document", want)
		}
	}
	if strings.Contains(doc, `"IP"`) {
		t.Error("the IP is in the document")
	}
}

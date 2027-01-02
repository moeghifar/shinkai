package security

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOrigins(t *testing.T) {
	s := newService(t, object{"trusted_origins": []string{"https://app.example.com"}}, object{"session": object{"max_devices": object{"web": 100, "mobile": 100}}})
	s.person("ana@example.com")
	host := strings.TrimPrefix(s.base, "http://")
	origin := func(v ...string) change {
		return func(r *http.Request) {
			r.Header.Del("Origin")
			for _, o := range v {
				r.Header.Add("Origin", o)
			}
		}
	}
	_, port, _ := strings.Cut(host, ":")
	ok := map[string]change{
		"own":                origin("http://" + host),
		"trusted":            origin("https://app.example.com"),
		"trusted, with port": origin("https://app.example.com:443"),
	}
	foreign := map[string]change{
		"none":                     origin(),
		"null":                     origin("null"),
		"empty":                    origin(""),
		"foreign":                  origin("https://evil.example"),
		"subdomain":                origin("https://x.app.example.com"),
		"parent domain":            origin("https://example.com"),
		"trusted as prefix":        origin("https://app.example.com.evil.example"),
		"trusted as suffix":        origin("https://evilapp.example.com"),
		"trusted in the user part": origin("https://app.example.com@evil.example"),
		"trusted, http":            origin("http://app.example.com"),
		"trusted, other port":      origin("https://app.example.com:8443"),
		"trusted, path":            origin("https://app.example.com/"),
		"trusted, query":           origin("https://app.example.com?x"),
		"trusted, dot at the end":  origin("https://app.example.com."),
		"two, one trusted":         origin("https://app.example.com", "https://evil.example"),
		"two, both trusted":        origin("https://app.example.com", "https://app.example.com"),
		"list in one line":         origin("https://app.example.com https://evil.example"),
		"comma list":               origin("https://app.example.com,https://evil.example"),
		"own host, other port":     origin("http://127.0.0.1:1"),
		"localhost, not 127.0.0.1": origin("http://localhost:" + port),
		"own host, https":          origin("https://" + host),
		"wildcard":                 origin("*"),
		"file":                     origin("file://"),
		"forwarded host, not trusted": func(r *http.Request) {
			r.Header.Set("Origin", "https://evil.example")
			r.Header.Set("X-Original-Host", "evil.example")
			r.Header.Set("Forwarded", "host=evil.example;proto=https")
		},
	}
	n := 0
	try := func(typ string, f change) answer {
		if n++; n%5 == 0 {
			s.exec(`DELETE FROM shinkai_attempts`)
		}
		c := s.client()
		c.typ = typ
		return c.password("ana@example.com", password, f)
	}
	for name, f := range ok {
		want(t, "web, origin "+name, try("web", f), 200, "")
		want(t, "mobile, origin "+name, try("mobile", f), 403, "ORIGIN-FORBIDDEN")
	}
	for name, f := range foreign {
		want(t, "web, origin "+name, try("web", f), 403, "ORIGIN-FORBIDDEN")
		if name != "none" {
			want(t, "mobile, origin "+name, try("mobile", f), 403, "ORIGIN-FORBIDDEN")
		}
	}
	want(t, "mobile, no origin", try("mobile", origin()), 200, "")
	for _, v := range []string{"cross-site", "same-origin", "none", ""} {
		want(t, "mobile, Sec-Fetch-Site "+v, try("mobile", header("Sec-Fetch-Site", v)), 403, "ORIGIN-FORBIDDEN")
	}
	if n := scan[int](s, `SELECT count(*) FROM shinkai_sessions`); n != len(ok)+1 {
		t.Errorf("%d sessions, want %d", n, len(ok)+1)
	}

	// preflight
	for o, allowed := range map[string]bool{"https://app.example.com": true, "https://evil.example": false, "null": false,
		"https://app.example.com.evil.example": false, "http://app.example.com": false} {
		for _, path := range []string{"/v1/login", "/v1/login/step", "/v1/session"} {
			a := s.client().send("OPTIONS", path, nil, header("Origin", o), header("Access-Control-Request-Method", "POST"), header("Access-Control-Request-Headers", "content-type,device-signature"))
			got := a.header.Get("Access-Control-Allow-Origin")
			if (got == o) != allowed || got == "*" || !allowed && a.header.Get("Access-Control-Allow-Credentials") == "true" && got != "" {
				t.Errorf("preflight from %s to %s: %v", o, path, a.header)
			}
		}
	}
	plain := newService(t)
	a := plain.client().send("OPTIONS", "/v1/login", nil, header("Origin", "https://evil.example"), header("Access-Control-Request-Method", "POST"))
	if a.header.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("CORS without trusted_origins: %v", a.header)
	}
}

func cookies(a answer) map[string]string {
	m := map[string]string{}
	for _, c := range a.header["Set-Cookie"] {
		name, rest, _ := strings.Cut(c, "=")
		m[name] = rest
	}
	return m
}

// The session check, without and with the session cache.
func TestCookiesAndTokens(t *testing.T) {
	both(t, cookiesAndTokens, object{"session": object{"max_devices": object{"web": 100, "mobile": 100}}})
}

func cookiesAndTokens(t *testing.T, s *svc) {
	s.person("ana@example.com")
	w := s.client()
	w.typ = "web"
	planted := "__Host-shinkai=" + strings.Repeat("A", 43) + "; __Host-shinkai-refresh=" + strings.Repeat("B", 43)
	a := w.password("ana@example.com", password, header("Cookie", planted))
	want(t, "web login", a, 200, "")
	form := regexp.MustCompile(`^[A-Za-z0-9_-]{43}; Max-Age=\d+; Path=/; HttpOnly; Secure; SameSite=(Lax|Strict)$`)
	cs := cookies(a)
	if len(cs) != 2 || !form.MatchString(cs["__Host-shinkai"]) || !form.MatchString(cs["__Host-shinkai-refresh"]) ||
		!strings.HasSuffix(cs["__Host-shinkai"], "Lax") || !strings.HasSuffix(cs["__Host-shinkai-refresh"], "Strict") {
		t.Errorf("cookies: %v", cs)
	}
	if strings.Contains(a.header.Get("Set-Cookie"), "AAAAAA") {
		t.Error("the planted token was kept: session fixation")
	}
	if strings.Contains(string(a.body), "token") {
		t.Errorf("a web answer has a token in the body: %s", a.body)
	}
	access, refresh := cs["__Host-shinkai"][:43], cs["__Host-shinkai-refresh"][:43]
	m := s.client()
	b := m.password("ana@example.com", password)
	if len(b.header["Set-Cookie"]) > 0 {
		t.Error("a mobile answer sets cookies")
	}
	bearer, mobileRefresh := b.field("access_token"), b.field("refresh_token")
	get := func(with ...change) answer { return m.send("GET", "/v1/session", nil, with...) }
	auth := func(v string) change { return header("Authorization", v) }
	cookie := func(v string) change { return header("Cookie", v) }
	want(t, "cookie", get(cookie("__Host-shinkai="+access)), 200, "")
	want(t, "bearer", get(auth("Bearer "+bearer)), 200, "")
	if h := get(cookie("__Host-shinkai=" + access)).header; h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers: %v", h)
	}
	for name, a := range map[string]answer{
		"planted token":             get(cookie("__Host-shinkai=" + strings.Repeat("A", 43))),
		"both kinds":                get(cookie("__Host-shinkai="+access), auth("Bearer "+bearer)),
		"both kinds, the same":      get(cookie("__Host-shinkai="+access), auth("Bearer "+access)),
		"both, bad bearer":          get(cookie("__Host-shinkai="+access), auth("Bearer x")),
		"two cookies":               get(cookie("__Host-shinkai=" + access + "; __Host-shinkai=" + access)),
		"two Authorization":         get(func(r *http.Request) { r.Header["Authorization"] = []string{"Bearer " + bearer, "Bearer " + bearer} }),
		"refresh token as access":   get(auth("Bearer " + mobileRefresh)),
		"refresh cookie as access":  get(cookie("__Host-shinkai=" + refresh)),
		"refresh cookie alone":      get(cookie("__Host-shinkai-refresh=" + refresh)),
		"access in refresh cookie":  get(cookie("__Host-shinkai-refresh=" + access)),
		"cookie without the prefix": get(cookie("shinkai=" + access)),
		"token in the query":        m.send("GET", "/v1/session?access_token="+bearer, nil),
		"token as Basic":            get(auth("Basic " + bearer)),
		"token without a scheme":    get(auth(bearer)),
		"token twice in a line":     get(auth("Bearer " + bearer + " " + bearer)),
		"token with padding":        get(auth("Bearer " + bearer + "=")),
		"token cut":                 get(auth("Bearer " + bearer[:42])),
		"empty":                     get(auth("Bearer ")),
		"hash of a token":           get(auth("Bearer " + scan[string](s, `SELECT translate(rtrim(encode(access_hash, 'base64'), '='), '+/', '-_') FROM shinkai_sessions LIMIT 1`))),
	} {
		want(t, name, a, 401, "SESSION-INVALID")
	}
}

// With trusted_proxies only the address that the proxy saw counts; without it nothing in the request does.
func TestForwardedHeaders(t *testing.T) {
	limited := func(s *svc, f func(i int, r *http.Request)) int {
		got := parallel(130, func(i int) answer {
			c := s.client()
			return c.password(fmt.Sprintf("n%d@example.com", i), wrongPW, func(r *http.Request) { r.Header.Del("X-Forwarded-For"); f(i, r) })
		})
		return tally(got)["429 LOGIN-RATE-LIMITED"]
	}
	fake := func(i int) string { return fmt.Sprintf("192.0.2.%d", i%250+1) }
	spoof := map[string]func(i int, r *http.Request){
		"X-Forwarded-For": func(i int, r *http.Request) { r.Header.Set("X-Forwarded-For", fake(i)) },
		"other headers": func(i int, r *http.Request) {
			for _, h := range []string{"X-Real-IP", "Forwarded", "True-Client-IP", "CF-Connecting-IP", "X-Client-IP", "X-Cluster-Client-IP"} {
				r.Header.Set(h, "for="+fake(i))
			}
		},
	}
	// Each case is a subtest, so its service ends with it: all at once need more connections than PostgreSQL has by default.
	for name, f := range spoof {
		t.Run("no trusted proxy, "+name, func(t *testing.T) {
			s := newService(t, object{"trusted_proxies": []string{}})
			if n := limited(s, f); n < 30 {
				t.Errorf("no trusted proxy, %s: only %d of 130 were limited, so a header changed the IP", name, n)
			}
			a := s.client()
			a.typ = "web"
			got := a.password("x@example.com", wrongPW, header("Origin", "https://evil.example"), header("X-Forwarded-Host", "evil.example"), header("X-Forwarded-Proto", "https"))
			want(t, "no trusted proxy, forwarded host", got, 403, "ORIGIN-FORBIDDEN")
		})
	}
	proxy := map[string]func(i int, r *http.Request){
		"made-up entries before the real one": func(i int, r *http.Request) { r.Header.Set("X-Forwarded-For", fake(i)+", 10.0.0.9, 198.51.100.7") },
		"in two lines":                        func(i int, r *http.Request) { r.Header["X-Forwarded-For"] = []string{fake(i), "198.51.100.7"} },
		"trusted address made up": func(i int, r *http.Request) {
			r.Header.Set("X-Forwarded-For", fake(i)+", 127.0.0.1x, 127.0.0.1")
		},
		"one IPv6 /64": func(i int, r *http.Request) { r.Header.Set("X-Forwarded-For", fmt.Sprintf("2001:db8::%x", i+1)) },
		"mapped IPv4": func(i int, r *http.Request) {
			r.Header.Set("X-Forwarded-For", []string{"198.51.100.7", "::ffff:198.51.100.7"}[i%2])
		},
		"ports": func(i int, r *http.Request) { r.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.7:%d", i+1000)) },
	}
	for name, f := range proxy {
		t.Run("behind a proxy, "+name, func(t *testing.T) {
			if n := limited(newService(t), f); n < 30 {
				t.Errorf("behind a proxy, %s: only %d of 130 were limited", name, n)
			}
		})
	}
	if n := limited(newService(t), func(i int, r *http.Request) { r.Header.Set("X-Forwarded-For", fake(i)) }); n != 0 {
		t.Errorf("control: 130 different clients behind the proxy, %d were limited", n)
	}
}

// raw sends bytes and returns every status line that comes back.
func (s *svc) raw(data string) (status []string, all string) {
	c, err := net.Dial("tcp", strings.TrimPrefix(s.base, "http://"))
	if err != nil {
		s.t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	io.WriteString(c, data)
	b, _ := io.ReadAll(c)
	return regexp.MustCompile(`HTTP/1\.1 (\d{3})`).FindAllString(string(b), -1), string(b)
}

// Two readings of one request: a second, hidden request must never be answered, and nothing may be signed in.
func TestSmuggling(t *testing.T) {
	s := newService(t)
	s.person("ana@example.com")
	hidden := "GET /v1/login/options HTTP/1.1\r\nHost: x\r\n\r\n"
	body := func() string { return string(s.client().firstBody("identifier_password", "ana@example.com", password)) }
	var b string // the body in use: head carries its signature
	head := func(lines ...string) string {
		return "POST /v1/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nDevice-Signature: " + firstSig([]byte(b)) +
			"\r\nX-Forwarded-For: " + nextIP() + "\r\n" + strings.Join(lines, "\r\n") + "\r\n\r\n"
	}
	chunk := func(b string) string { return fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(b), b) }
	b = body()
	st, _ := s.raw(head(fmt.Sprintf("Content-Length: %d", len(b))) + b)
	if !slices.Equal(st, []string{"HTTP/1.1 200"}) {
		t.Fatalf("control: %v", st)
	}
	b = body()
	st, _ = s.raw(head("Transfer-Encoding: chunked") + chunk(b))
	t.Logf("chunked body alone: %v", st)
	s.exec(`DELETE FROM shinkai_sessions`)
	b = body()
	L := len(b)
	for name, data := range map[string]string{
		"two lengths, second longer":     head(fmt.Sprintf("Content-Length: %d", L), fmt.Sprintf("Content-Length: %d", L+len(hidden))) + b + hidden,
		"two lengths, first longer":      head(fmt.Sprintf("Content-Length: %d", L+len(hidden)), fmt.Sprintf("Content-Length: %d", L)) + b + hidden,
		"two lengths, the same":          head(fmt.Sprintf("Content-Length: %d", L), fmt.Sprintf("Content-Length: %d", L)) + b,
		"list of lengths":                head(fmt.Sprintf("Content-Length: %d, %d", L, L)) + b,
		"length with plus":               head(fmt.Sprintf("Content-Length: +%d", L)) + b,
		"length in hex":                  head(fmt.Sprintf("Content-Length: 0x%x", L)) + b,
		"negative length":                head("Content-Length: -1") + b,
		"huge length":                    head("Content-Length: 99999999999999999999") + b,
		"length and chunked":             head("Content-Length: 5", "Transfer-Encoding: chunked") + chunk(b) + hidden,
		"chunked and length":             head("Transfer-Encoding: chunked", fmt.Sprintf("Content-Length: %d", len(chunk(b))+len(hidden))) + chunk(b) + hidden,
		"chunked with a trick":           head("Transfer-Encoding: xchunked", fmt.Sprintf("Content-Length: %d", L)) + b,
		"chunked, space before colon":    head("Transfer-Encoding : chunked", fmt.Sprintf("Content-Length: %d", L)) + b,
		"chunked twice":                  head("Transfer-Encoding: chunked", "Transfer-Encoding: identity") + chunk(b),
		"folded header":                  head("X-A: 1\r\n Content-Length: 0", fmt.Sprintf("Content-Length: %d", L)) + b,
		"bare line feeds":                strings.ReplaceAll(head(fmt.Sprintf("Content-Length: %d", L)), "\r\n", "\n") + b,
		"bare CR in a header":            head("X-A: 1\rContent-Length: 0", fmt.Sprintf("Content-Length: %d", L)) + b,
		"zero byte in a header":          head("X-A: 1\x002", fmt.Sprintf("Content-Length: %d", L)) + b,
		"space in the name":              head("Content Length: 0", fmt.Sprintf("Content-Length: %d", L)) + b,
		"no host":                        strings.Replace(head(fmt.Sprintf("Content-Length: %d", L)), "Host: x\r\n", "", 1) + b,
		"two hosts":                      head("Host: evil.example", fmt.Sprintf("Content-Length: %d", L)) + b,
		"chunk size with junk":           head("Transfer-Encoding: chunked") + fmt.Sprintf("%x;a=\"\r\n\"\r\n%s\r\n0\r\n\r\n", L, b),
		"chunk size overflow":            head("Transfer-Encoding: chunked") + "fffffffffffffffff\r\n" + b,
		"chunk size without CR":          head("Transfer-Encoding: chunked") + fmt.Sprintf("%x\n%s\n0\n\n", L, b),
		"HTTP/1.0 with chunked":          strings.Replace(head("Transfer-Encoding: chunked"), "HTTP/1.1", "HTTP/1.0", 1) + chunk(b),
		"absolute address of other host": strings.Replace(head(fmt.Sprintf("Content-Length: %d", L)), "POST /v1/login", "POST http://evil.example/v1/login", 1) + b,
	} {
		s.exec(`DELETE FROM shinkai_attempts`)
		st, all := s.raw(data)
		in := scan[int](s, `SELECT count(*) FROM shinkai_sessions`)
		s.exec(`DELETE FROM shinkai_sessions`)
		t.Logf("%-32s %v signed in: %d", name, st, in)
		if strings.Contains(all, "first_steps") {
			t.Errorf("FINDING %s: the hidden request was answered", name)
		}
	}
}

func TestVerbsHeadersCompression(t *testing.T) {
	s := newService(t)
	s.person("ana@example.com")
	b := s.client().firstBody("identifier_password", "ana@example.com", password)
	for _, m := range []string{"GET", "HEAD", "PUT", "PATCH", "DELETE", "TRACE", "PROPFIND", "post"} {
		if a := s.client().send(m, "/v1/login", b); a.status != 405 && a.status != 501 && a.status != 404 {
			t.Errorf("%s /v1/login: %v", m, a)
		}
	}
	a := s.client().send("POST", "/v1/login", b, header("X-HTTP-Method-Override", "GET"))
	t.Logf("method override is ignored: %v", a)
	s.exec(`DELETE FROM shinkai_sessions`)
	s.exec(`DELETE FROM shinkai_attempts`)
	for _, p := range []string{"/docs", "/openapi.json", "/openapi.yaml", "/metrics", "/debug/pprof/", "/debug/vars", "/v1/", "/v1/login/", "/V1/login", "/v1//login", "/v1/login%2f", "/v1/account", "/.env", "/../../etc/passwd"} {
		a := s.client().send("GET", p, nil)
		if a.status < 400 {
			t.Errorf("GET %s: %v", p, a)
		}
	}
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(b)
	w.Close()
	want(t, "gzip body", s.client().send("POST", "/v1/login", z.Bytes(), header("Content-Encoding", "gzip")), 400, "LOGIN-VALIDATION")
	want(t, "identity", s.client().send("POST", "/v1/login", b, header("Content-Encoding", "identity")), 400, "LOGIN-VALIDATION")
	z.Reset()
	w = gzip.NewWriter(&z)
	w.Write(bytes.Repeat([]byte(" "), 200<<20))
	w.Close()
	start := time.Now()
	a = s.client().send("POST", "/v1/login", z.Bytes()[:min(z.Len(), 16<<10)], header("Content-Encoding", "gzip"))
	if a.status != 400 || time.Since(start) > time.Second {
		t.Errorf("gzip bomb: %v after %v", a, time.Since(start))
	}
	for name, n := range map[string]int{"7 KiB of cookies": 7 << 10, "9 KiB of cookies": 9 << 10, "1 MiB of cookies": 1 << 20} {
		st, _ := s.raw("GET /v1/login/options HTTP/1.1\r\nHost: x\r\nCookie: a=" + strings.Repeat("x", n) + "\r\n\r\n")
		t.Logf("%s: %v", name, st)
		if n > 8<<10 && slices.Contains(st, "HTTP/1.1 200") {
			t.Errorf("%s were read", name)
		}
	}
	many := strings.Repeat("a: b\r\n", 1300)
	st, _ := s.raw("GET /v1/login/options HTTP/1.1\r\nHost: x\r\n" + many + "\r\n")
	t.Logf("1300 headers: %v", st)
	// raw: the server may close the connection before it has read all of it
	st, _ = s.raw("POST /v1/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1048576\r\n\r\n" + strings.Repeat(" ", 1<<20))
	t.Logf("1 MiB body: %v", st)
	if slices.ContainsFunc(st, func(l string) bool { return strings.HasPrefix(l, "HTTP/1.1 2") }) {
		t.Errorf("1 MiB body was accepted: %v", st)
	}
	want(t, "alive afterwards", s.client().password("ana@example.com", password), 200, "")
}

// One client keeps 1500 connections open and sends a byte now and then. Others must not notice.
func TestSlowRequests(t *testing.T) {
	s := newService(t)
	s.person("ana@example.com")
	quick := s.client().password("ana@example.com", password).took
	n := 300
	if full {
		n = 1500
	}
	conns := make([]net.Conn, 0, n)
	addr := strings.TrimPrefix(s.base, "http://")
	b := s.client().firstBody("identifier_password", "ana@example.com", password)
	for i := range n {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
		defer c.Close()
		if i%2 == 0 {
			fmt.Fprint(c, "POST /v1/login HTTP/1.1\r\nHost: x\r\nX-")
		} else {
			fmt.Fprintf(c, "POST /v1/login HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(b), b[:20])
		}
		conns = append(conns, c)
	}
	start := time.Now()
	closed := make([]time.Duration, 2)
	parallel(2, func(i int) bool { // one of each kind sends a byte every second
		c := conns[i]
		go func() { r := bufio.NewReader(c); io.Copy(io.Discard, r); closed[i] = time.Since(start) }()
		for range 25 {
			time.Sleep(time.Second)
			if _, err := c.Write([]byte("a")); err != nil {
				break
			}
			if i == 0 {
				if a := s.client().password("ana@example.com", password); a.status != 200 || a.took > quick+500*time.Millisecond {
					t.Errorf("a normal login during %d slow connections: %v after %v (before %v)", n, a, a.took, quick)
				}
			}
		}
		return true
	})
	t.Logf("slow head closed after %v, slow body after %v; a normal login took %v before", closed[0], closed[1], quick)
	for i, d := range closed {
		if d == 0 || d > 20*time.Second {
			t.Errorf("slow connection %d was not closed: %v", i, d)
		}
	}
}

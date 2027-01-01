package shinkai

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func msgTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	s.StartTLS()
	defer s.Close()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s.TLS.Certificates[0], pool
}

// msgMailServer answers one connection. bad maps the start of a command to an answer.
type msgMailServer struct {
	cert     tls.Certificate
	direct   bool // TLS from the first byte
	noTLS    bool
	silent   bool
	bad      map[string]string
	commands []string
	body     string
	clear    []string // seen without encryption
}

func (f *msgMailServer) start(t *testing.T) (port int, done chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done = make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		conf := &tls.Config{Certificates: []tls.Certificate{f.cert}}
		secure := f.direct
		if f.direct {
			c = tls.Server(c, conf)
		}
		if f.silent {
			io.Copy(io.Discard, c)
			return
		}
		r := bufio.NewReader(c)
		say := func(s string) { fmt.Fprint(c, s+"\r\n") }
		say("220 mail.test")
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			f.commands = append(f.commands, line)
			if !secure {
				f.clear = append(f.clear, line)
			}
			answer := ""
			for start, a := range f.bad {
				if strings.HasPrefix(line, start) {
					answer = a
				}
			}
			switch {
			case answer != "":
				say(answer)
			case strings.HasPrefix(line, "EHLO"):
				if !secure && !f.noTLS {
					say("250-mail.test\r\n250-STARTTLS\r\n250 AUTH PLAIN")
				} else {
					say("250-mail.test\r\n250 AUTH PLAIN")
				}
			case line == "STARTTLS":
				say("220 go")
				c = tls.Server(c, conf)
				r, secure = bufio.NewReader(c), true
			case strings.HasPrefix(line, "AUTH"):
				say("235 ok")
			case line == "DATA":
				say("354 go")
				for {
					s, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if s == ".\r\n" {
						break
					}
					f.body += strings.TrimPrefix(s, ".") // undo the dot stuffing
				}
				if a := f.bad["."]; a != "" {
					say(a)
				} else {
					say("250 ok")
				}
			case line == "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return port0(l), done
}

func port0(l net.Listener) int { return l.Addr().(*net.TCPAddr).Port }

func msgEmailSettings(port int, mode string) EmailSettings {
	return EmailSettings{From: "Toko Kopi é <no-reply@shop.example>", Type: "smtp", Host: "127.0.0.1", Port: port, TLS: mode,
		UserEnv: "MAIL_USER", PasswordEnv: "MAIL_PASSWORD", ConnectTimeout: Duration(time.Second), SendTimeout: Duration(2 * time.Second)}
}

func msgEnv(name string) string {
	return map[string]string{"MAIL_USER": "mailer", "MAIL_PASSWORD": "mail-canary-password", "API_KEY": "api-canary-key", "BROKEN": "a\r\nX-Evil: 1"}[name]
}

func TestMsgSMTP(t *testing.T) {
	cert, pool := msgTestCert(t)
	msg := Message{ID: "id1", To: msgAddress, Subject: "Kode é", Text: "code 918273\n.\nend", HTML: "<p>918273 é</p>", Code: "918273"}
	repeat := " <" + msgAddress + "> 918273"
	for _, x := range []struct {
		name      string
		mode      string
		server    msgMailServer
		noRoots   bool
		kind      string // "" = sent
		permanent bool
	}{
		{name: "starttls", mode: "starttls"},
		{name: "tls", mode: "tls", server: msgMailServer{direct: true}},
		{name: "no STARTTLS", mode: "starttls", server: msgMailServer{noTLS: true}, kind: "tls"},
		{name: "STARTTLS refused", mode: "starttls", server: msgMailServer{bad: map[string]string{"STARTTLS": "454 no"}}, kind: "refused"},
		{name: "unknown certificate", mode: "starttls", noRoots: true, kind: "tls"},
		{name: "unknown certificate, tls", mode: "tls", server: msgMailServer{direct: true}, noRoots: true, kind: "tls"},
		{name: "login refused", mode: "tls", server: msgMailServer{direct: true, bad: map[string]string{"AUTH": "535 bad mail-canary-password"}}, kind: "refused"},
		{name: "receiver later", mode: "tls", server: msgMailServer{direct: true, bad: map[string]string{"RCPT": "451 later" + repeat}}, kind: "refused"},
		{name: "receiver never", mode: "tls", server: msgMailServer{direct: true, bad: map[string]string{"RCPT": "550 unknown" + repeat}}, kind: "refused", permanent: true},
		{name: "mail later", mode: "tls", server: msgMailServer{direct: true, bad: map[string]string{".": "452 full" + repeat}}, kind: "refused"},
		{name: "mail never", mode: "tls", server: msgMailServer{direct: true, bad: map[string]string{".": "554 spam" + repeat}}, kind: "refused", permanent: true},
		{name: "silent server", mode: "starttls", server: msgMailServer{silent: true}, kind: "timeout"},
	} {
		t.Run(x.name, func(t *testing.T) {
			f := x.server
			f.cert = cert
			port, done := f.start(t)
			set := msgEmailSettings(port, x.mode)
			if f.silent {
				set.SendTimeout = Duration(100 * time.Millisecond)
			}
			s, err := newSMTPSender(set, msgEnv)
			if err != nil {
				t.Fatal(err)
			}
			if !x.noRoots {
				s.roots = pool
			}
			begin := time.Now()
			err = s.Send(t.Context(), msg)
			<-done
			for _, line := range f.clear {
				if !strings.HasPrefix(line, "EHLO") && line != "STARTTLS" && line != "QUIT" && line != "" && line[0] >= ' ' && line[0] <= '~' {
					t.Errorf("sent in clear: %q", line)
				}
			}
			if x.kind != "" {
				se, ok := errors.AsType[*sendError](err)
				_, permanent := errors.AsType[Permanent](err)
				if !ok || se.kind != x.kind || permanent != x.permanent {
					t.Fatalf("got %v, permanent %v", err, permanent)
				}
				if s := err.Error(); strings.Contains(s, "canary") || strings.Contains(s, "918273") {
					t.Errorf("the error leaks: %s", s)
				}
				if time.Since(begin) > time.Second {
					t.Error("send_timeout was ignored")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			checkMail(t, &f)
		})
	}
}

func checkMail(t *testing.T, f *msgMailServer) {
	t.Helper()
	var receivers []string
	auth := ""
	for _, c := range f.commands {
		if strings.HasPrefix(c, "RCPT") {
			receivers = append(receivers, c)
		}
		if a, ok := strings.CutPrefix(c, "AUTH PLAIN "); ok {
			b, _ := base64.StdEncoding.DecodeString(a)
			auth = string(b)
		}
	}
	if len(receivers) != 1 || receivers[0] != "RCPT TO:<"+msgAddress+">" || auth != "\x00mailer\x00mail-canary-password" {
		t.Errorf("receivers %q", receivers)
	}
	m, err := mail.ReadMessage(strings.NewReader(f.body))
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	from, err := mail.ParseAddress(m.Header.Get("From"))
	if err != nil || subject != "Kode é" || from.Name != "Toko Kopi é" || m.Header.Get("Message-ID") != "<id1@shop.example>" ||
		m.Header.Get("Auto-Submitted") != "auto-generated" {
		t.Errorf("headers: %v", m.Header)
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	parts := multipart.NewReader(m.Body, params["boundary"])
	for _, want := range []string{"code 918273\n.\nend", "<p>918273 é</p>"} {
		p, err := parts.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		if got := strings.ReplaceAll(string(b), "\r\n", "\n"); got != want {
			t.Errorf("part %q, want %q", got, want)
		}
	}
}

func TestMsgSMTPInjection(t *testing.T) {
	var connections atomic.Int32
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			c.Close()
		}
	}()
	s, err := newSMTPSender(msgEmailSettings(port0(l), "tls"), msgEnv)
	if err != nil {
		t.Fatal(err)
	}
	ok := Message{ID: "1", To: "a@example.com", Subject: "s"}
	for _, change := range []func(*Message){
		func(m *Message) { m.To = "" },
		func(m *Message) { m.To = "a@example.com\r\nBcc: b@example.com" },
		func(m *Message) { m.To = "a@example.com\n" },
		func(m *Message) { m.To = "a@example.com, b@example.com" },
		func(m *Message) { m.To = "a@example.com> <b@example.com" },
		func(m *Message) { m.To = "A <a@example.com>" },
		func(m *Message) { m.To = "a@example.com (x)" },
		func(m *Message) { m.To = `"a b"@example.com` },
		func(m *Message) { m.Subject = "s\r\nBcc: b@example.com" },
		func(m *Message) { m.Subject = "s\rx" },
		func(m *Message) { m.ID = "1\nX: y" },
	} {
		m := ok
		change(&m)
		if _, permanent := errors.AsType[Permanent](s.Send(t.Context(), m)); !permanent {
			t.Errorf("accepted: %+v", m)
		}
	}
	if connections.Load() != 0 {
		t.Error("a bad message reached the server")
	}
	if s.Send(t.Context(), ok); connections.Load() == 0 {
		t.Error("the good message must reach the server, otherwise this test shows nothing")
	}
}

func TestMsgSendersFrom(t *testing.T) {
	api := func() *APISettings {
		return &APISettings{Type: "api", URL: "https://api.example.com/send", Headers: map[string]string{"Authorization": "Bearer ${API_KEY}"},
			Body: map[string]any{"to": "{{to}}", "text": "{{text}}"}, SendTimeout: Duration(time.Second)}
	}
	email := func() *EmailSettings { e := msgEmailSettings(587, "starttls"); return &e }
	for _, x := range []struct {
		name  string
		email func(*EmailSettings)
		api   func(*APISettings)
		want  string
	}{
		{name: "good"},
		{name: "no encryption", email: func(e *EmailSettings) { e.TLS = "none" }, want: "encryption"},
		{name: "from with a line break", email: func(e *EmailSettings) { e.From = "A <a@example.com>\r\nBcc: b@example.com" }, want: "from"},
		{name: "two from", email: func(e *EmailSettings) { e.From = "a@example.com, b@example.com" }, want: "from"},
		{name: "missing password", email: func(e *EmailSettings) { e.PasswordEnv = "NOT_SET" }, want: "NOT_SET"},
		{name: "user without password", email: func(e *EmailSettings) { e.PasswordEnv = "" }, want: "password_env"},
		{name: "no timeout", email: func(e *EmailSettings) { e.SendTimeout = 0 }, want: "send_timeout"},
		{name: "http", api: func(a *APISettings) { a.URL = "http://api.example.com" }, want: "https"},
		{name: "user in the url", api: func(a *APISettings) { a.URL = "https://api-canary-key@api.example.com" }, want: "https"},
		{name: "missing key", api: func(a *APISettings) { a.Headers["X-Key"] = "${NOT_SET}" }, want: "NOT_SET"},
		{name: "broken variable", api: func(a *APISettings) { a.Headers["X-Key"] = "${API_KEY" }, want: "X-Key"},
		{name: "key with a line break", api: func(a *APISettings) { a.Headers["X-Key"] = "${BROKEN}" }, want: "X-Key"},
		{name: "header name", api: func(a *APISettings) { a.Headers["X Key:"] = "a" }, want: "header name"},
		{name: "unknown placeholder", api: func(a *APISettings) { a.Body["x"] = []any{"{{password}}"} }, want: "{{password}}"},
		{name: "no receiver", api: func(a *APISettings) { delete(a.Body, "to") }, want: "{{to}}"},
	} {
		d := DeliverySettings{Email: email(), SMS: api()}
		if x.email != nil {
			x.email(d.Email)
		}
		if x.api != nil {
			x.api(d.SMS)
		}
		s, err := SendersFrom(d, msgEnv)
		if x.want == "" {
			if err != nil || s.Email == nil || s.SMS == nil || s.WhatsApp != nil {
				t.Errorf("%s: %v %v", x.name, s, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), x.want) || strings.Contains(err.Error(), "canary") || s != (Senders{}) {
			t.Errorf("%s: %v", x.name, err)
		}
	}
}

func TestMsgAPI(t *testing.T) {
	var stolen atomic.Bool
	var got map[string]any
	var header http.Header
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) {
		header = r.Header
		json.NewDecoder(r.Body).Decode(&got)
	})
	mux.HandleFunc("/stolen", func(http.ResponseWriter, *http.Request) { stolen.Store(true) })
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/stolen", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/status/{code}", func(w http.ResponseWriter, r *http.Request) {
		var code int
		fmt.Sscan(r.PathValue("code"), &code)
		w.WriteHeader(code)
		io.Copy(w, r.Body) // providers like to repeat the request
	})
	mux.HandleFunc("/huge", func(w http.ResponseWriter, r *http.Request) {
		for b := make([]byte, 1<<20); r.Context().Err() == nil; {
			if _, err := w.Write(b); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/slow", func(_ http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	evil := `918273","to":"+620000`
	msg := Message{ID: "id1", To: "+6281234567890", Text: evil + " {{to}}", Locale: "id", Code: "918273"}
	send := func(path string, timeout time.Duration, trust bool) error {
		a, err := newAPISender(APISettings{Type: "api", URL: srv.URL + path, Headers: map[string]string{"Authorization": "Bearer ${API_KEY}"},
			Body:        map[string]any{"to": "{{to}}", "template": "login_{{locale}}", "params": []any{"{{code}}", 7.0, map[string]any{"t": "{{text}}"}}},
			SendTimeout: Duration(timeout)}, msgEnv)
		if err != nil {
			t.Fatal(err)
		}
		if trust {
			a.client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: pool}
		}
		return a.Send(t.Context(), msg)
	}

	if err := send("/ok", time.Second, true); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	want, _ := json.Marshal(map[string]any{"to": msg.To, "template": "login_id", "params": []any{"918273", 7, map[string]any{"t": evil + " {{to}}"}}})
	if string(b) != string(want) {
		t.Errorf("body %s, want %s", b, want)
	}
	if header.Get("Authorization") != "Bearer api-canary-key" || header.Get("Idempotency-Key") != "id1" || header.Get("Content-Type") != "application/json" {
		t.Error("headers are wrong")
	}
	for _, x := range []struct {
		path      string
		kind      string
		permanent bool
	}{
		{"/redirect", "refused", true},
		{"/status/400", "refused", true},
		{"/status/401", "refused", true},
		{"/status/408", "refused", false},
		{"/status/429", "refused", false},
		{"/status/500", "refused", false},
		{"/status/503", "refused", false},
		{"/slow", "timeout", false},
	} {
		timeout := 2 * time.Second
		if x.path == "/slow" {
			timeout = 100 * time.Millisecond
		}
		err := send(x.path, timeout, true)
		se, ok := errors.AsType[*sendError](err)
		_, permanent := errors.AsType[Permanent](err)
		if !ok || se.kind != x.kind || permanent != x.permanent {
			t.Errorf("%s: %v, permanent %v", x.path, err, permanent)
			continue
		}
		if s := err.Error(); strings.Contains(s, "canary") || strings.Contains(s, "918273") || strings.Contains(s, msg.To) {
			t.Errorf("%s leaks: %s", x.path, s)
		}
	}
	if stolen.Load() {
		t.Error("a redirect was followed")
	}
	if err := send("/ok", time.Second, false); err == nil || err.(*sendError).kind != "tls" {
		t.Errorf("unknown certificate: %v", err)
	}
	begin := time.Now()
	if err := send("/huge", 5*time.Second, true); err != nil || time.Since(begin) > 2*time.Second {
		t.Errorf("a huge answer must not be read to the end: %v after %s", err, time.Since(begin))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a, _ := newAPISender(APISettings{Type: "api", URL: srv.URL, Body: map[string]any{"a": "{{to}}{{code}}"}, SendTimeout: Duration(time.Second)}, msgEnv)
	if a.Send(ctx, msg) == nil {
		t.Error("a cancelled context must fail")
	}
}

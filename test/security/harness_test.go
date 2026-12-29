// Package security attacks the real service over HTTP: it builds the binary, runs `db up` and `serve` on an own
// database, and looks into that database for the proof. Everything stays on 127.0.0.1, all data is made up.
//
//	SHINKAI_TEST_DSN=postgres://… go test ./test/security            every attack that is fast and exact
//	SHINKAI_SECURITY_FULL=1 …                                         also statistics of answer times and floods, 15 minutes
//	SHINKAI_SECURITY_RACE=1 …                                         the service is built with the race detector
//
// A failure that starts with FINDING is a defect of the product that was open when the test was written.
package security

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

const (
	password = "kopi hitam tanpa gula"
	wrongPW  = "teh manis pakai gula"
	pin      = "493027"
)

var (
	service string // the built service
	counter atomic.Int64
	ctx     = context.Background()
	full    = os.Getenv("SHINKAI_SECURITY_FULL") != ""
)

func TestMain(m *testing.M) {
	if os.Getenv("SHINKAI_TEST_DSN") == "" {
		fmt.Println("SHINKAI_TEST_DSN is not set: skipped")
		return
	}
	dir, err := os.MkdirTemp("", "shinkai-security")
	if err != nil {
		panic(err)
	}
	if err := build(dir); err != nil {
		panic(err)
	}
	slog.SetDefault(slog.New(slog.DiscardHandler)) // of the package used in this process
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// build makes the real binary. The only difference: it listens on 127.0.0.1, because the service has no setting for that.
func build(dir string) error {
	serve, err := filepath.Abs("../../cmd/serve.go")
	if err != nil {
		return err
	}
	src, err := os.ReadFile(serve)
	if err != nil {
		return err
	}
	const all, local = `fmt.Sprintf(":%d"`, `fmt.Sprintf("127.0.0.1:%d"`
	if bytes.Count(src, []byte(all)) != 1 {
		return fmt.Errorf("cmd/serve.go: the listen address was not found")
	}
	patched, overlay := filepath.Join(dir, "serve.go"), filepath.Join(dir, "overlay.json")
	os.WriteFile(patched, bytes.Replace(src, []byte(all), []byte(local), 1), 0o600)
	b, _ := json.Marshal(map[string]any{"Replace": map[string]string{serve: patched}})
	os.WriteFile(overlay, b, 0o600)
	service = filepath.Join(dir, "shinkai")
	args := []string{"build", "-overlay", overlay, "-o", service}
	if os.Getenv("SHINKAI_SECURITY_RACE") != "" { // the service itself with the race detector
		args = append(args, "-race")
	}
	out, err := exec.Command("go", append(args, "../..")...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("build: %w\n%s", err, out)
	}
	return nil
}

type object = map[string]any

// svc is one running service with its own database.
type svc struct {
	t      testing.TB
	base   string
	dsn    string
	db     *pgxpool.Pool
	log    *syncBuffer
	env    []string
	file   string
	mail   *mailbox
	cmd    *exec.Cmd
	master []byte
	http   *http.Client
	api    *shinkai.Shinkai // the package in this process, on the same database: imports, ResetMFA
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// settings are the smallest that make tests fast; more is laid over them. A null removes.
func settings(mailPort int, more ...object) object {
	s := object{
		"service_name":    "Tokoku",
		"login":           object{"min_answer_time": "100ms", "options": []any{object{"steps": []string{"identifier_password"}}}},
		"trusted_proxies": []string{"127.0.0.1"},
		"delivery": object{"email": object{"from": "Tokoku <no-reply@example.com>", "host": "localhost", "port": mailPort,
			"tls": "tls"}, "queue": object{"max_per_minute": 100000}},
	}
	for _, m := range more {
		merge(s, m)
	}
	return s
}

func merge(dst, src object) {
	for k, v := range src {
		if m, ok := v.(object); ok {
			if d, ok := dst[k].(object); ok {
				merge(d, m)
				continue
			}
		}
		if v == nil {
			delete(dst, k)
			continue
		}
		dst[k] = v
	}
}

func option(mfa string, steps ...string) object {
	o := object{"steps": steps}
	if mfa != "" {
		o["mfa"] = mfa
	}
	return o
}

func options(o ...object) object { return object{"login": object{"options": o}} }

// methods with their defaults.
func methods(names ...string) object {
	m := object{}
	for _, n := range names {
		m[n] = object{}
	}
	return object{"methods": m}
}

var confirmLogin = object{"mfa": object{"confirm": "login"}}

func newService(t testing.TB, more ...object) *svc {
	t.Helper()
	s := prepare(t, more...)
	s.start()
	return s
}

// prepare makes database, tables, config and mail server, but doesn't start.
func prepare(t testing.TB, more ...object) *svc {
	t.Helper()
	u, err := url.Parse(os.Getenv("SHINKAI_TEST_DSN"))
	if err != nil {
		t.Fatal("SHINKAI_TEST_DSN must be a URL")
	}
	admin, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("%s_%d_%d", strings.Trim(u.Path, "/"), os.Getpid(), counter.Add(1))
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	s := &svc{t: t, dsn: u.String(), log: &syncBuffer{}, master: make([]byte, 32), mail: newMailbox(t)}
	rand.Read(s.master)
	pc, _ := pgxpool.ParseConfig(s.dsn)
	pc.MaxConns = 6
	if s.db, err = pgxpool.NewWithConfig(ctx, pc); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.stop()
		s.db.Close()
		a, err := pgxpool.New(ctx, os.Getenv("SHINKAI_TEST_DSN"))
		if err == nil {
			a.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
			a.Close()
		}
	})
	s.file = filepath.Join(t.TempDir(), "shinkai.json")
	s.configure(more...)
	s.env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "DB_DSN=" + s.dsn, "DB_MAX_POOL=20", "SHINKAI_CONFIG=" + s.file,
		"SHINKAI_MASTER_KEY=" + base64.StdEncoding.EncodeToString(s.master), "SSL_CERT_FILE=" + s.mail.ca}
	if out, err := s.cli("", "db", "up"); err != nil {
		t.Fatalf("db up: %v %s", err, out)
	}
	s.http = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConns: 500, MaxIdleConnsPerHost: 500, DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return s
}

func (s *svc) configure(more ...object) {
	b, _ := json.Marshal(settings(s.mail.port, more...))
	if err := os.WriteFile(s.file, b, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *svc) cli(password string, args ...string) (string, error) {
	c := exec.Command(service, args...)
	c.Env, c.Dir = s.env[:len(s.env):len(s.env)], filepath.Dir(s.file)
	if password != "" {
		c.Env = append(c.Env, "SHINKAI_PASSWORD="+password)
	}
	out, err := c.CombinedOutput()
	return string(out), err
}

func freePort(t testing.TB) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

func (s *svc) start(env ...string) {
	s.t.Helper()
	port := freePort(s.t)
	s.base = "http://127.0.0.1:" + port
	s.cmd = exec.Command(service, "serve")
	s.cmd.Env, s.cmd.Dir = append(append(s.env[:len(s.env):len(s.env)], "APP_PORT="+port), env...), filepath.Dir(s.file)
	s.cmd.Stdout, s.cmd.Stderr = s.log, s.log
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	for range 200 {
		if r, err := s.http.Get(s.base + "/readyz"); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	s.t.Fatalf("the service did not start:\n%s", s.log)
}

func (s *svc) stop() {
	if s.cmd != nil && s.cmd.Process != nil {
		s.cmd.Process.Kill()
		s.cmd.Wait()
		s.cmd = nil
		if strings.Contains(s.log.String(), "DATA RACE") || strings.Contains(s.log.String(), "panicked") {
			s.t.Errorf("a data race or a crash in the service:\n%s", s.log)
		}
	}
}

func (s *svc) exec(sql string, args ...any) int64 {
	s.t.Helper()
	tag, err := s.db.Exec(ctx, sql, args...)
	if err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
	return tag.RowsAffected()
}

func scan[T any](s *svc, sql string, args ...any) (v T) {
	s.t.Helper()
	if err := s.db.QueryRow(ctx, sql, args...).Scan(&v); err != nil {
		s.t.Fatalf("%s: %v", sql, err)
	}
	return v
}

// liveSessions are those that Session.Check would accept.
func (s *svc) liveSessions(account any) int {
	return scan[int](s, `SELECT count(*) FROM shinkai_sessions s JOIN shinkai_accounts a ON a.id = s.account_id
		WHERE s.session_version = a.session_version AND s.access_hash IS NOT NULL AND s.expires_at > now()
		AND shinkai_account_status(a.status, a.status_until) = 'active' AND ($1::uuid IS NULL OR a.id = $1)`, account)
}

// later moves the counts and sending places d into the past, as if d had passed.
func (s *svc) later(d time.Duration) {
	s.t.Helper()
	s.exec(`UPDATE shinkai_attempts SET banned_until = banned_until - $1::interval, updated_at = updated_at - $1::interval`, d)
	s.exec(`UPDATE shinkai_otp SET resend_at = resend_at - $1::interval, day_start = day_start - $1::interval, next_at = next_at - $1::interval`, d)
}

func (s *svc) pkg() *shinkai.Shinkai {
	s.t.Helper()
	if s.api == nil {
		b, _ := os.ReadFile(s.file)
		set, err := shinkai.ParseSettings(b)
		if err != nil {
			s.t.Fatal(err)
		}
		set.Delivery.Email = nil
		none := shinkai.Senders{Email: noSender{}}
		if s.api, err = shinkai.New(ctx, shinkai.Config{Store: shinkai.PGX(s.db), MasterKey: s.master, Settings: set, Senders: none}); err != nil {
			s.t.Fatal(err)
		}
	}
	return s.api
}

type noSender struct{}

func (noSender) Send(context.Context, shinkai.Message) error { return nil }

func (s *svc) create(email string, opts ...shinkai.AccountOption) uuid.UUID {
	s.t.Helper()
	id, err := s.pkg().Account.Create(ctx, map[string]any{"email": email}, opts...)
	if err != nil {
		s.t.Fatal(err)
	}
	return id
}

// person is a normal account: verified, with the password.
func (s *svc) person(email string) uuid.UUID {
	return s.create(email, shinkai.WithVerified("email"), shinkai.WithPassword(password))
}

// client is one device behind one IP.
type client struct {
	s   *svc
	dev *device.Device
	typ string
	ip  string
}

var ips atomic.Uint32

func nextIP() string {
	n := ips.Add(1)
	return fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255)
}

func (s *svc) client() *client {
	d, err := device.New()
	if err != nil {
		s.t.Fatal(err)
	}
	return &client{s, d, "mobile", nextIP()}
}

type answer struct {
	status int
	header http.Header
	body   []byte
	took   time.Duration
}

func (a answer) code() string {
	var d struct{ Errors []struct{ Code string } }
	if json.Unmarshal(a.body, &d) != nil || len(d.Errors) == 0 {
		return ""
	}
	return d.Errors[0].Code
}

func (a answer) String() string { return fmt.Sprintf("%d %s", a.status, a.code()) }

func (a answer) field(name string) string {
	var m map[string]any
	json.Unmarshal(a.body, &m)
	v, _ := m[name].(string)
	return v
}

func (a answer) ticket() string { return a.field("ticket") }

func (a answer) number(name string) int {
	var m map[string]any
	json.Unmarshal(a.body, &m)
	if e, ok := m["errors"].([]any); ok {
		m, _ = e[0].(map[string]any)["meta"].(map[string]any)
	}
	v, _ := m[name].(float64)
	return int(v)
}

type change func(*http.Request)

func header(k, v string) change { return func(r *http.Request) { r.Header.Set(k, v) } }

func (c *client) send(method, path string, body []byte, with ...change) answer {
	c.s.t.Helper()
	req, err := http.NewRequest(method, c.s.base+path, bytes.NewReader(body))
	if err != nil {
		c.s.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Forwarded-For", c.ip)
	if c.typ == "web" {
		req.Header.Set("Origin", c.s.base)
	}
	for _, f := range with {
		f(req)
	}
	start := time.Now()
	res, err := c.s.http.Do(req)
	if err != nil {
		c.s.t.Errorf("%s %s: %v", method, path, err)
		return answer{}
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return answer{res.StatusCode, res.Header, b, time.Since(start)}
}

func (c *client) firstBody(method, identifier, pw string) []byte {
	m := object{"method": method, "identifier": identifier, "device": c.dev.FirstStep(c.typ, method, identifier, time.Now())}
	if pw != "" {
		m["password"] = pw
	}
	b, _ := json.Marshal(m)
	return b
}

func (c *client) password(identifier, pw string, with ...change) answer {
	c.s.t.Helper()
	return c.send("POST", "/v1/login", c.firstBody("identifier_password", identifier, pw), with...)
}

func (c *client) email(identifier string) answer {
	c.s.t.Helper()
	return c.send("POST", "/v1/login", c.firstBody("email_otp", identifier, ""))
}

// signed sends exactly this body with the signature of this device for this call.
func (c *client) signed(call string, body []byte, with ...change) answer {
	c.s.t.Helper()
	return c.send("POST", "/v1/login/"+call, body, append([]change{header("Device-Signature", c.dev.TicketCall("shinkai/v1/login/"+call, body))}, with...)...)
}

func (c *client) call(call, ticket, method string, kv ...string) answer {
	c.s.t.Helper()
	m := map[string]string{"ticket": ticket, "method": method}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	return c.signed(call, b)
}

func (c *client) session(token string) answer {
	return c.send("GET", "/v1/session", nil, header("Authorization", "Bearer "+token))
}

func want(t testing.TB, what string, a answer, status int, code string) {
	t.Helper()
	if a.status != status || a.code() != code {
		t.Errorf("%s: got %v, want %d %s", what, a, status, code)
	}
}

// parallel runs f n times, started together.
func parallel[T any](n int, f func(i int) T) []T {
	out, gate := make([]T, n), make(chan struct{})
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { <-gate; out[i] = f(i) })
	}
	close(gate)
	wg.Wait()
	return out
}

func tally(all []answer) map[string]int {
	m := map[string]int{}
	for _, a := range all {
		m[a.String()]++
	}
	return m
}

func totp(secret string, at time.Time) string {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(secret)
	if err != nil {
		panic(err)
	}
	m := hmac.New(sha1.New, key)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(at.Unix()/30)))
	sum := m.Sum(nil)
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[sum[19]&15:])&0x7fffffff%1e6)
}

func recoveryCodes(a answer) []string {
	var r struct {
		Codes []string `json:"recovery_codes"`
	}
	json.Unmarshal(a.body, &r)
	return r.Codes
}

// enrol does the first login with password, new PIN (if pin isn't "") and new authenticator.
func (c *client) enrol(email, pin string) (secret string, last answer) {
	c.s.t.Helper()
	a := c.password(email, password)
	if pin != "" {
		want(c.s.t, "setup pin", c.call("setup", a.ticket(), "pin"), 204, "")
		a = c.call("step", a.ticket(), "pin", "pin", pin)
	}
	set := c.call("setup", a.ticket(), "mfa_authenticator")
	secret = set.field("secret")
	if secret == "" {
		c.s.t.Fatalf("setup authenticator: %v %s", set, set.body)
	}
	last = c.call("step", a.ticket(), "mfa_authenticator", "code", totp(secret, time.Now().Add(-30*time.Second)))
	if last.status != 200 {
		c.s.t.Fatalf("enrol: %v", last)
	}
	return secret, last
}

// mailbox is a mail server with TLS that keeps every mail.
type mailbox struct {
	port int
	ca   string
	mu   sync.Mutex
	got  map[string][]string
}

func newMailbox(t testing.TB) *mailbox {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	m := &mailbox{ca: filepath.Join(t.TempDir(), "ca.pem"), got: map[string][]string{}}
	os.WriteFile(m.ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	m.port = l.Addr().(*net.TCPAddr).Port
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m
}

func (m *mailbox) serve(c net.Conn) {
	defer c.Close()
	r, to := bufio.NewReader(c), ""
	fmt.Fprint(c, "220 test\r\n")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch up := strings.ToUpper(line); {
		case strings.HasPrefix(up, "RCPT TO:"):
			to = strings.Trim(strings.TrimSpace(line[8:]), "<>")
			fmt.Fprint(c, "250 ok\r\n")
		case strings.HasPrefix(up, "DATA"):
			fmt.Fprint(c, "354 go\r\n")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			m.mu.Lock()
			m.got[to] = append(m.got[to], b.String())
			m.mu.Unlock()
			fmt.Fprint(c, "250 ok\r\n")
		case strings.HasPrefix(up, "QUIT"):
			fmt.Fprint(c, "221 bye\r\n")
			return
		default:
			fmt.Fprint(c, "250 ok\r\n")
		}
	}
}

func (m *mailbox) all(to string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.got[to]...)
}

func (m *mailbox) total() (n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for v := range maps.Values(m.got) {
		n += len(v)
	}
	return n
}

var codeRE = regexp.MustCompile(`\b\d{6}\b`)

// codes reads the codes from the text parts. A notice has none.
func (m *mailbox) codes(to string) (codes []string) {
	for _, mail := range m.all(to) {
		_, text, _ := strings.Cut(mail, "text/plain; charset=utf-8\r\n\r\n")
		text, _, _ = strings.Cut(text, "\r\n--")
		if c := codeRE.FindString(text); c != "" {
			codes = append(codes, c)
		}
	}
	return codes
}

// code waits for the n-th code, from 1.
func (m *mailbox) code(t testing.TB, to string, n int) string {
	t.Helper()
	for range 200 {
		if c := m.codes(to); len(c) >= n {
			return c[n-1]
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("no code %d", n)
	return ""
}

// notCode is a code that is surely wrong.
func notCode(code string) string {
	if code[0] == '0' {
		return "1" + code[1:]
	}
	return "0" + code[1:]
}

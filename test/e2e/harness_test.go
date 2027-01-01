package e2e

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

// world is what all tests share.
type world struct {
	dir, repo, bin string
	dsn            string
	admin          *pgxpool.Pool
	cert           tls.Certificate
	inbox          *inbox
	smtpPort       int
	apiURL         string
	contract       *contract
	http           *http.Client
	logs           struct {
		sync.Mutex
		all []*output
	}
}

var w world

func TestMain(m *testing.M) {
	if w.dsn = os.Getenv("SHINKAI_TEST_DSN"); w.dsn == "" {
		fmt.Println("skipped: SHINKAI_TEST_DSN is not set")
		return
	}
	flag.Parse()
	flag.Set("test.parallel", "32") // most cases only wait
	code, err := 1, setup()
	if err == nil {
		code = m.Run()
	} else {
		fmt.Fprintln(os.Stderr, "setup:", err)
	}
	if w.admin != nil {
		w.admin.Close()
	}
	os.RemoveAll(w.dir)
	os.Exit(code)
}

func setup() (err error) {
	ctx := context.Background()
	if w.dir, err = os.MkdirTemp("", "shinkai-e2e-"); err != nil {
		return err
	}
	if w.repo, err = filepath.Abs("../.."); err != nil {
		return err
	}
	w.bin = filepath.Join(w.dir, "shinkai")
	if err := build(w.bin, "."); err != nil {
		return err
	}
	pc, err := pgxpool.ParseConfig(w.dsn)
	if err != nil {
		return errors.New("SHINKAI_TEST_DSN can't be read")
	}
	pc.MaxConns = 2
	if w.admin, err = pgxpool.NewWithConfig(ctx, pc); err != nil {
		return err
	}
	if w.contract, err = loadContract(filepath.Join(w.repo, ".docs/openapi.yaml")); err != nil {
		return err
	}
	if w.cert, err = newCert(filepath.Join(w.dir, "ca.pem")); err != nil {
		return err
	}
	w.inbox = &inbox{refused: map[string]bool{}, tries: map[string]int{}}
	l, err := serveSMTP(w.inbox, &w.cert)
	if err != nil {
		return err
	}
	w.smtpPort = l.Addr().(*net.TCPAddr).Port
	w.apiURL = serveAPI(w.inbox, w.cert).URL
	w.http = &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 300},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	secret(smtpPassword)
	secret(apiKey)
	go watchConnections()
	return nil
}

func build(out, pkg string, flags ...string) error {
	c := exec.Command("go", append(append([]string{"build", "-o", out}, flags...), pkg)...)
	c.Dir = w.repo
	if b, err := c.CombinedOutput(); err != nil {
		return fmt.Errorf("go build %s: %w\n%s", pkg, err, b)
	}
	return nil
}

var peak atomic.Int64

// watchConnections notes how many database connections the run needs.
func watchConnections() {
	for range time.Tick(200 * time.Millisecond) {
		var n int64
		if w.admin.QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname LIKE current_database() || '\_%'`).Scan(&n) != nil {
			return
		}
		peak.Store(max(peak.Load(), n))
	}
}

// ---- one case of the report

type C struct {
	*testing.T
	mu    sync.Mutex
	fails []string
	proof []string
	took  time.Duration // if the work was done somewhere else
}

func (c *C) note(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fails = append(c.fails, s)
}

func (c *C) Errorf(format string, a ...any) {
	c.Helper()
	c.note(fmt.Sprintf(format, a...))
	c.T.Errorf(format, a...)
}

func (c *C) Fatalf(format string, a ...any) {
	c.Helper()
	c.note(fmt.Sprintf(format, a...))
	c.T.Fatalf(format, a...)
}

// proved is the text in the column "proof".
func (c *C) proved(format string, a ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.proof = append(c.proof, fmt.Sprintf(format, a...))
}

func (c *C) must(err error) {
	c.Helper()
	if err != nil {
		c.Fatalf("%v", err)
	}
}

type row struct {
	group, name, refs string
	result, proof     string
	took              time.Duration
	at                int
}

var results struct {
	sync.Mutex
	rows []row
}

// check is one case. refs are the numbers of the acceptance tests in .docs that it proves, such as "login 3".
func check(t *testing.T, name, refs string, f func(c *C)) {
	t.Helper()
	t.Run(name, func(t *testing.T) {
		t.Parallel()
		checkNow(t, name, refs, f)
	})
}

func checkNow(t *testing.T, name, refs string, f func(c *C)) {
	c, start := &C{T: t}, time.Now()
	group, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(t.Name(), "TestE2E/"), "all/"), "/")
	defer func() {
		r := row{group: strings.ReplaceAll(group, "_", " "), name: name, refs: refs, result: "pass", proof: strings.Join(c.proof, "; "), took: max(c.took, time.Since(start))}
		if t.Skipped() {
			r.result = "skip"
		}
		if t.Failed() {
			r.result, r.proof = "**FAIL**", strings.Join(c.fails, "; ")
		}
		results.Lock()
		defer results.Unlock()
		r.at = len(results.rows)
		results.rows = append(results.rows, r)
	}()
	f(c)
}

// ---- secrets that no log and no database may ever show

var secrets struct {
	sync.Mutex
	m map[string]bool
}

func secret(s string) string {
	secrets.Lock()
	defer secrets.Unlock()
	if secrets.m == nil {
		secrets.m = map[string]bool{}
	}
	secrets.m[s] = true
	return s
}

// ---- databases

type database struct {
	name, dsn, key string
	pool           *pgxpool.Pool
	accounts       func() (*shinkai.Accounts, error)
}

func randomKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func emptyDB(t *testing.T, name string) *database {
	t.Helper()
	var n [3]byte
	rand.Read(n[:])
	u, err := url.Parse(w.dsn)
	if err != nil {
		t.Fatal("SHINKAI_TEST_DSN must be a URL")
	}
	d := &database{name: strings.TrimPrefix(u.Path, "/") + "_" + name + "_" + hex.EncodeToString(n[:]), key: secret(randomKey())}
	if _, err := w.admin.Exec(context.Background(), "CREATE DATABASE "+d.name); err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + d.name
	q := u.Query() // give idle connections back soon: there are many servers
	q.Set("pool_max_conn_idle_time", "3s")
	q.Set("pool_health_check_period", "1s")
	u.RawQuery = q.Encode()
	d.dsn = u.String()
	pc, err := pgxpool.ParseConfig(d.dsn)
	if err != nil {
		t.Fatal(err)
	}
	pc.MaxConns = 2
	if d.pool, err = pgxpool.NewWithConfig(context.Background(), pc); err != nil {
		t.Fatal(err)
	}
	d.accounts = sync.OnceValues(func() (*shinkai.Accounts, error) {
		set, err := shinkai.ParseSettings(settings(""))
		if err != nil {
			return nil, err
		}
		send, err := shinkai.SendersFrom(set.Delivery, func(string) string { return "x" })
		if err != nil {
			return nil, err
		}
		key, _ := base64.StdEncoding.DecodeString(d.key)
		sk, err := shinkai.New(context.Background(), shinkai.Config{Store: shinkai.PGX(d.pool), MasterKey: key, Settings: set, Senders: send, Logger: slog.New(slog.DiscardHandler)})
		if err != nil {
			return nil, err
		}
		return sk.Account, nil
	})
	t.Cleanup(func() {
		scanDatabase(t, d)
		d.pool.Close()
		if _, err := w.admin.Exec(context.Background(), "DROP DATABASE "+d.name+" WITH (FORCE)"); err != nil {
			t.Error(err)
		}
	})
	return d
}

// newDB is a fresh database with the tables, made by `shinkai db up`.
func newDB(t *testing.T, name string) *database {
	t.Helper()
	d := emptyDB(t, name)
	if out, err := d.cli("", "db", "up"); err != nil {
		t.Fatalf("db up: %v\n%s", err, out)
	}
	return d
}

func (d *database) one(c *C, sql string, args ...any) (n int) {
	c.Helper()
	if err := d.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		c.Fatalf("sql proof: %v", err)
	}
	return n
}

func (d *database) text(c *C, sql string, args ...any) (s string) {
	c.Helper()
	if err := d.pool.QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		c.Fatalf("sql proof: %v", err)
	}
	return s
}

// arrange changes the database where this version has no call for it yet, such as a suspension.
func (d *database) arrange(c *C, sql string, args ...any) {
	c.Helper()
	tag, err := d.pool.Exec(context.Background(), sql, args...)
	if err != nil || tag.RowsAffected() == 0 {
		c.Fatalf("arrange: %v, %d rows", err, tag.RowsAffected())
	}
}

const (
	sqlSuspend     = `UPDATE shinkai_accounts SET status='suspended', session_version=session_version+1, login_version=login_version+1 WHERE id=$1`
	sqlNewPassword = `UPDATE shinkai_accounts SET session_version=session_version+1, login_version=login_version+1 WHERE id=$1` // what every new password also does
	sqlSessions    = `SELECT count(*) FROM shinkai_sessions WHERE account_id=$1`
	sqlLogins      = `SELECT count(*) FROM shinkai_logins WHERE account_id=$1`
)

func (d *database) sessions(c *C, p *person) int { return d.one(c, sqlSessions, p.id) }

// ---- the command line

func (d *database) env(conf string) []string {
	return append(os.Environ(), "DB_DSN="+d.dsn, "SHINKAI_MASTER_KEY="+d.key, "SHINKAI_CONFIG="+conf, "DB_MAX_POOL=1",
		"SHINKAI_SMTP_USER="+smtpUser, "SHINKAI_SMTP_PASSWORD="+smtpPassword, "SHINKAI_API_KEY="+apiKey,
		"SSL_CERT_FILE="+filepath.Join(w.dir, "ca.pem"), "SSL_CERT_DIR="+w.dir)
}

var cliPlaces = make(chan struct{}, 8)

// cli runs `shinkai args` with the identity of settings(""). stdin is the password.
func (d *database) cli(stdin string, args ...string) (string, error) {
	cliPlaces <- struct{}{}
	defer func() { <-cliPlaces }()
	conf := filepath.Join(w.dir, "cli.json")
	cliConf.Do(func() { os.WriteFile(conf, settings(""), 0o600) })
	cmd := exec.Command(w.bin, args...)
	cmd.Dir, cmd.Env = w.dir, d.env(conf)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin + "\n")
	}
	var out bytes.Buffer
	log := newOutput()
	cmd.Stdout, cmd.Stderr = &out, log
	err := cmd.Run()
	if err != nil {
		return out.String() + log.String(), err
	}
	return strings.TrimSpace(out.String()), nil
}

var cliConf sync.Once

// ---- people

type person struct {
	id                     uuid.UUID
	email, phone, username string
	password, pin          string
	app                    *authenticator
	recovery               []string
}

var number atomic.Int64

func digits(n int) string {
	var b [8]byte
	rand.Read(b[:])
	return fmt.Sprintf("%020d", binary.BigEndian.Uint64(b[:]))[20-n:]
}

// newPIN avoids the forms that are too easy.
func newPIN() string {
	d := digits(3)
	return secret("4" + d[:1] + "93" + d[1:2] + string('0'+(d[2]-'0'+5)%10))
}

// create adds a person with the command line. verified says which of email, phone and username exist and are proven;
// a leading "-" means: exists, but isn't proven.
func (d *database) create(c *C, verified ...string) *person {
	c.Helper()
	if verified == nil {
		verified = []string{"email"}
	}
	n := number.Add(1)
	p := &person{password: secret(fmt.Sprintf("sandi panjang %d %s", n, digits(12)))}
	data, proven := map[string]string{}, []string{}
	for _, v := range verified {
		f, no := strings.CutPrefix(v, "-")
		switch f {
		case "email":
			p.email = secret(fmt.Sprintf("orang%d.%s@example.com", n, digits(8)))
			data[f] = p.email
		case "phone":
			p.phone = secret(fmt.Sprintf("+62811%s", digits(8)))
			data[f] = p.phone
		case "username":
			p.username = fmt.Sprintf("orang%d_%s", n, digits(6))
			data[f] = secret(p.username)
		}
		if !no {
			proven = append(proven, f)
		}
	}
	b, _ := json.Marshal(data)
	args := []string{"account", "create", "--data", string(b)}
	if len(proven) > 0 {
		args = append(args, "--verified", strings.Join(proven, ","))
	}
	out, err := d.cli(p.password, args...)
	if err != nil {
		c.Fatalf("account create: %v: %s", err, out)
	}
	if p.id, err = uuid.Parse(out); err != nil {
		c.Fatalf("account create printed no id: %q", out)
	}
	return p
}

// login is what the person types as identifier.
func (p *person) login() string {
	for _, s := range []string{p.email, p.phone, p.username} {
		if s != "" {
			return s
		}
	}
	return ""
}

func stranger() *person {
	return &person{email: secret("tamu" + digits(12) + "@example.com"), phone: secret("+62812" + digits(8)), password: secret("sandi yang salah " + digits(12))}
}

// ---- the service

type output struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func newOutput() *output {
	o := &output{}
	w.logs.Lock()
	defer w.logs.Unlock()
	w.logs.all = append(w.logs.all, o)
	return o
}

func (o *output) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.Write(p)
}

func (o *output) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.b.String()
}

type server struct {
	url    string
	cmd    *exec.Cmd
	log    *output
	exited chan struct{}
	err    error
	once   sync.Once
}

var ports struct {
	sync.Mutex
	last int
}

// freePort never gives the same port twice in a run. It stays below the range for outgoing connections.
func freePort() int {
	ports.Lock()
	defer ports.Unlock()
	if ports.last == 0 {
		ports.last = 20000 + os.Getpid()%10000
	}
	for {
		ports.last++
		if l, err := net.Listen("tcp", fmt.Sprintf(":%d", ports.last)); err == nil {
			l.Close()
			return ports.last
		}
	}
}

const serverPool = 2 // CI has 100 connections; it also shows if a request needs two at once

// serve starts `shinkai serve` with this config, on top of settings(""). env can change the environment.
func (d *database) serve(t *testing.T, conf string, env ...string) *server {
	t.Helper()
	return d.start(t, w.bin, []string{"serve"}, conf, "/readyz", env...)
}

func (d *database) start(t *testing.T, bin string, args []string, conf, ready string, env ...string) *server {
	t.Helper()
	var s *server
	for range 3 { // another program can take the port first
		if s = d.launch(t, bin, args, conf, env...); s.wait(ready) {
			t.Cleanup(func() { s.stop(syscall.SIGTERM) })
			return s
		}
		s.stop(syscall.SIGKILL)
		if !strings.Contains(s.log.String(), "address already in use") {
			break
		}
	}
	t.Fatalf("the service did not start:\n%s", s.log)
	return nil
}

func (d *database) launch(t *testing.T, bin string, args []string, conf string, env ...string) *server {
	t.Helper()
	port := freePort()
	file := filepath.Join(w.dir, fmt.Sprintf("conf-%d.json", number.Add(1)))
	if err := os.WriteFile(file, settings(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &server{url: fmt.Sprintf("http://127.0.0.1:%d", port), log: newOutput(), exited: make(chan struct{})}
	s.cmd = exec.Command(bin, args...)
	s.cmd.Dir = w.dir
	s.cmd.Env = append(append(d.env(file), fmt.Sprintf("APP_PORT=%d", port), fmt.Sprintf("DB_MAX_POOL=%d", serverPool)), env...)
	s.cmd.Stdout, s.cmd.Stderr = s.log, s.log
	if err := s.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { s.err = s.cmd.Wait(); close(s.exited) }()
	return s
}

func (s *server) wait(path string) bool {
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(15 * time.Millisecond) {
		select {
		case <-s.exited:
			return false
		default:
		}
		if s.status(path) == 200 {
			time.Sleep(20 * time.Millisecond) // another program on this port could have answered
			select {
			case <-s.exited:
				return false
			default:
				return true
			}
		}
	}
	return false
}

func (s *server) status(path string) int {
	res, err := w.http.Get(s.url + path)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	io.Copy(io.Discard, res.Body)
	return res.StatusCode
}

// stop ends the process and waits for it.
func (s *server) stop(sig os.Signal) error {
	s.once.Do(func() {
		s.cmd.Process.Signal(sig)
		select {
		case <-s.exited:
		case <-time.After(20 * time.Second):
			s.cmd.Process.Kill()
			<-s.exited
			s.err = errors.New("did not stop in time")
		}
	})
	return s.err
}

// refused starts the service and expects that it ends by itself with an error. It returns what it printed.
func (d *database) refused(c *C, conf string, env ...string) string {
	c.Helper()
	s := d.launch(c.T, w.bin, []string{"serve"}, conf, env...)
	select {
	case <-s.exited:
	case <-time.After(20 * time.Second):
		s.stop(syscall.SIGKILL)
		c.Errorf("the service started, it should refuse")
		return ""
	}
	s.stop(syscall.SIGTERM)
	if s.err == nil {
		c.Errorf("the service ended without an error")
	}
	return s.log.String()
}

// ---- settings

const baseSettings = `{
  "service_name": "Tokoku",
  "identity": {
    "identifiers": [{"field":"email","type":"email"},{"field":"phone","type":"phone","country":"62"},{"field":"username","type":"username"}],
    "schema": {"type":"object","additionalProperties":false,"properties":{"email":{"type":"string"},"phone":{"type":"string"},
      "username":{"type":"string","pattern":"^[a-z][a-z0-9._-]{2,31}$"}}}
  },
  "login": {"options": [{"steps":["identifier_password"]}], "min_answer_time": "100ms"},
  "methods": {
    "identifier_password": {"throttle": {"tries_per_delay": 100}, "max_wait": "10s"},
    "email_otp": {"throttle": {"tries_per_delay": 100}},
    "phone_otp": {"throttle": {"tries_per_delay": 100}, "per_day": 30},
    "pin": {"throttle": {"delays": ["1s","1s","1s"]}},
    "mfa_authenticator": {"skew_steps": {"back": 1, "ahead": 1}, "throttle": {"tries_per_delay": 100}},
    "recovery_codes": {"throttle": {"tries_per_delay": 100}}
  },
  "mfa": {"methods": ["mfa_authenticator"], "confirm": "login"},
  "rate_limit": {"login_per_ip":"100000/1m","login_failures_per_ip":"100000/10m","login_per_ip_and_identifier":"100000/1m","codes_per_ip":"100000/1m"},
  "delivery": {
    "email": {"from":"Tokoku <no-reply@example.com>","host":"localhost","port":SMTP,"user_env":"SHINKAI_SMTP_USER","password_env":"SHINKAI_SMTP_PASSWORD"},
    "sms": {"url":"API/sms","headers":{"Authorization":"Bearer ${SHINKAI_API_KEY}"},"body":{"to":"{{to}}","text":"{{text}}"}},
    "whatsapp": {"url":"API/whatsapp","headers":{"Authorization":"Bearer ${SHINKAI_API_KEY}"},"body":{"to":"{{to}}","code":"{{code}}","locale":"{{locale}}"}},
    "queue": {"max_per_minute": 100000}
  },
  "notices": {"help": "https://app.example.com/help"},
  "trusted_origins": ["https://app.example.com"],
  "trusted_proxies": ["127.0.0.1"]
}`

// settings puts a change on top of baseSettings: null removes, objects are joined, everything else replaces.
func settings(change string) []byte {
	r := strings.NewReplacer("SMTP,", fmt.Sprintf("%d,", w.smtpPort), "API/", w.apiURL+"/")
	var base, top map[string]any
	if err := json.Unmarshal([]byte(r.Replace(baseSettings)), &base); err != nil {
		panic(err)
	}
	if change != "" {
		if err := json.Unmarshal([]byte(r.Replace(change)), &top); err != nil {
			panic(fmt.Sprintf("%v in %s", err, change))
		}
	}
	join(base, top)
	b, _ := json.Marshal(base)
	return b
}

func join(base, top map[string]any) {
	for k, v := range top {
		a, ok1 := base[k].(map[string]any)
		b, ok2 := v.(map[string]any)
		switch {
		case v == nil:
			delete(base, k)
		case ok1 && ok2:
			join(a, b)
		default:
			base[k] = v
		}
	}
}

// ---- after the run

// scanDatabase is a copy of the whole database as a thief sees it: no secret of this run may be readable.
func scanDatabase(t *testing.T, d *database) {
	ctx := context.Background()
	rows, err := d.pool.Query(ctx, `SELECT tablename::text FROM pg_tables WHERE schemaname='public'`)
	if err != nil {
		t.Error(err)
		return
	}
	var tables []string
	for rows.Next() {
		var n string
		rows.Scan(&n)
		tables = append(tables, n)
	}
	rows.Close()
	for _, n := range tables {
		rows, err := d.pool.Query(ctx, `SELECT x::text FROM `+n+` x`)
		if err != nil {
			t.Error(err)
			return
		}
		var all strings.Builder
		count := 0
		for rows.Next() {
			var s string
			rows.Scan(&s)
			all.WriteString(s + "\n")
			count++
		}
		rows.Close()
		scanned.Lock()
		scanned.rows += count
		scanned.found = append(scanned.found, leaks("table "+n, all.String())...)
		if strings.Contains(all.String(), "pbkdf2") {
			scanned.found = append(scanned.found, "table "+n+": a password hash that isn't encrypted")
		}
		scanned.Unlock()
	}
}

var scanned struct {
	sync.Mutex
	rows  int
	found []string
}

// clock is a time of day: its microseconds have six digits too.
var clock = regexp.MustCompile(`\d\d:\d\d:\d\d\.\d+`)

var word = regexp.MustCompile(`[A-Za-z0-9_-]+`)

// leaks looks for every secret: as text, as hex, and as the bytes behind base64url. Six digits must stand alone.
func leaks(where, text string) (out []string) {
	words := map[string]bool{}
	for _, x := range word.FindAllString(clock.ReplaceAllString(text, ""), -1) {
		words[x] = true
	}
	secrets.Lock()
	defer secrets.Unlock()
	for s := range secrets.m {
		found := false
		if len(s) < 10 {
			found = words[s]
		} else {
			found = strings.Contains(text, s) || strings.Contains(text, hex.EncodeToString([]byte(s)))
			if b, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(b) == 32 {
				found = found || strings.Contains(text, hex.EncodeToString(b))
			}
		}
		if found {
			out = append(out, fmt.Sprintf("%s shows a secret of %d characters (%s)", where, len(s), secretKind(s)))
		}
	}
	return out
}

func secretKind(s string) string {
	switch {
	case strings.Contains(s, "@"):
		return "email"
	case strings.HasPrefix(s, "+62"):
		return "phone"
	case strings.HasPrefix(s, "sandi"):
		return "password"
	case len(s) == 6:
		return "code or PIN"
	case len(s) == 43:
		return "ticket or token"
	}
	return "other"
}

func writeReport(file string, took time.Duration) error {
	results.Lock()
	defer results.Unlock()
	var b strings.Builder
	count := map[string]int{}
	for _, r := range results.rows {
		count[r.result]++
	}
	fmt.Fprintf(&b, "# End-to-end test: result\n\nMade by the test run (`go test ./test/e2e`), %s, %.0f seconds.\n\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"), took.Seconds())
	fmt.Fprintf(&b, "**%d cases: %d pass, %d fail, %d skip.** %d answers and %d request bodies checked against openapi.yaml. At most %d database connections at once.\n",
		len(results.rows), count["pass"], count["**FAIL**"], count["skip"], w.contract.answers, w.contract.requests, peak.Load())
	cell := func(s string) string { return strings.Join(strings.Fields(strings.ReplaceAll(s, "|", "\\|")), " ") }

	b.WriteString("\n## Acceptance tests of the spec\n\n| Test | Asks for | Where | Notes |\n|---|---|---|---|\n")
	for _, a := range acceptance {
		var here []string
		bad := false
		for _, r := range results.rows {
			if slices.Contains(strings.Split(r.refs, ", "), a.ref) {
				here = append(here, r.name)
				bad = bad || r.result != "pass"
			}
		}
		where := "**not tested**"
		if len(here) > 0 {
			if where = fmt.Sprintf("here, %d cases", len(here)); len(here) == 1 {
				where = "here: " + here[0]
			}
			if bad {
				where += " (**a case fails**)"
			}
		}
		if a.elsewhere != "" {
			if len(here) == 0 {
				where = "elsewhere"
			}
			where += "; " + a.elsewhere
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", a.ref, cell(a.asks), cell(where), cell(a.note))
	}

	groups := map[string][]row{}
	for _, r := range results.rows {
		groups[r.group] = append(groups[r.group], r)
	}
	order := func(a, b string) int {
		return cmp.Or(cmp.Compare(len(strings.Fields(a)[0]), len(strings.Fields(b)[0])), strings.Compare(a, b))
	}
	for _, g := range slices.SortedFunc(maps.Keys(groups), order) {
		fmt.Fprintf(&b, "\n## %s\n\n| Case | Result | Proof | Time |\n|---|---|---|---|\n", g)
		rows := groups[g]
		slices.SortStableFunc(rows, func(a, b row) int { return strings.Compare(a.name, b.name) })
		for _, r := range rows {
			fmt.Fprintf(&b, "| %s | %s | %s | %.1f s |\n", cell(r.name), r.result, cell(r.proof), r.took.Seconds())
		}
	}
	answers, codes := w.contract.unused()
	fmt.Fprintf(&b, "\n## Parts of the contract that this run never saw\n\n- answers: %s\n- error codes: %s\n", strings.Join(answers, ", "), strings.Join(codes, ", "))
	return os.WriteFile(file, []byte(b.String()), 0o644)
}

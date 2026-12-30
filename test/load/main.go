// Command load measures the standalone service over HTTP, with its real binary and a real PostgreSQL:
//
//	go run ./test/load -dsn postgres://user:password@127.0.0.1:5432/db [-json file] [-md file]
//
// It works only in its own schema shinkai_load, which it DROPS and makes again. Linux only: it reads /proc.
// It ends with status 1 if an answer was not the expected one, or if the sessions in the database are not exactly the
// 200 answers. Client and server share one machine, so read the CPU columns too, not only the rates.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

const (
	schema     = "shinkai_load"
	password   = "correct horse battery 42"
	newPIN     = "493027"
	withPW     = 2000 // accounts that can log in with a password
	devicesPer = 100  // known devices of each of them; one login each, so every 200 is one more session row
	pinPeople  = 128  // the first accounts, for password + PIN
	serverApp  = "shinkai-load-server"
)

var (
	dsn      = flag.String("dsn", "", "PostgreSQL; only the schema "+schema+" is touched")
	jsonFile = flag.String("json", "", "write the results as JSON")
	mdFile   = flag.String("md", "", "write the results as Markdown")
	accounts = flag.Int("accounts", 100_000, "accounts to seed, each with a session")
	ips      = flag.Int("ips", 1_000_000, "different IPs in the flood")
	secs     = flag.Duration("d", 5*time.Second, "length of one measurement")
	soak     = flag.Duration("soak", 0, "also run the soak for this long, such as 10m")
	only     = flag.String("run", "", "regexp: only these scenarios")
	bin      = flag.String("bin", "", "measure this binary instead of building one")
	cores    = runtime.GOMAXPROCS(0)
)

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	b := &bench{ctx: ctx}
	err := b.all()
	b.stopServer()
	if b.dir != "" {
		os.RemoveAll(b.dir)
	}
	if err = errors.Join(err, b.write()); err != nil {
		fmt.Fprintln(os.Stderr, "load:", err)
		os.Exit(1)
	}
}

type bench struct {
	ctx    context.Context
	dir    string // temporary: binary, config, certificate
	pool   *pgxpool.Pool
	key    string // master key
	people []uuid.UUID
	devs   []*device.Device
	check  [][]byte // GET /v1/session of every account
	smtp   *mailServer

	srv    *server
	nLogin atomic.Int64 // password logins started, each with its own account and device
	nMail  atomic.Int64 // accounts used for codes
	signed atomic.Int64 // 200 answers of logins
	seeded int64        // sessions before the first login

	started time.Time
	info    [][2]string
	mu      sync.Mutex // for the two below: loads can run beside each other
	rows    []*Result
	failed  []string
	silent  bool
	tables  string // more Markdown, for the end of the report
}

func (b *bench) all() (err error) {
	if *analyse != "" {
		return analyseFile(os.Stdout, *analyse)
	}
	if *dsn == "" {
		return errors.New("-dsn is missing")
	}
	want, err := regexp.Compile(*only)
	if err != nil {
		return err
	}
	if *accounts < 10_000 {
		return errors.New("-accounts must be at least 10000")
	}
	b.started = time.Now()
	if b.dir, err = os.MkdirTemp("", "shinkai-load-"); err != nil {
		return err
	}
	if err := b.build(); err != nil {
		return err
	}
	if err := b.seed(); err != nil {
		return fmt.Errorf("seed: %w", err)
	}
	defer b.pool.Close()
	if b.smtp, err = newMailServer(filepath.Join(b.dir, "ca.pem")); err != nil {
		return err
	}
	b.machine()
	for _, s := range []struct {
		name string
		run  func() error
	}{
		{"client", b.client}, {"startup", b.startup}, {"trips", b.trips}, {"session", b.session}, {"open", b.open},
		{"options", b.options}, {"pool", b.poolSizes}, {"login", b.login}, {"pin", b.pin}, {"mail", b.mail},
		{"mixed", b.mixed}, {"flood", b.flood}, {"ips", b.manyIPs}, {"soak", b.soak},
		{"share", b.share}, {"sweep", b.sweep},
	} {
		if !want.MatchString(s.name) || s.name == "soak" && *soak == 0 || *only == "" && (s.name == "share" || s.name == "sweep") {
			continue
		}
		fmt.Printf("\n== %s (after %s)\n", s.name, time.Since(b.started).Round(time.Second))
		if err := s.run(); err != nil {
			return fmt.Errorf("%s: %w", s.name, err)
		}
		if err := b.countSessions(s.name); err != nil {
			return err
		}
	}
	if len(b.failed) > 0 {
		return fmt.Errorf("%d checks failed:\n  %s", len(b.failed), strings.Join(b.failed, "\n  "))
	}
	return nil
}

// ---- server

// build makes the real binary.
func (b *bench) build() error {
	if *bin != "" {
		p, err := filepath.Abs(*bin)
		*bin = p
		return err
	}
	root, err := exec.CommandContext(b.ctx, "go", "list", "-m", "-f", "{{.Dir}}").Output()
	if err != nil {
		return fmt.Errorf("go list: %w", err)
	}
	dir := strings.TrimSpace(string(root))
	*bin = filepath.Join(b.dir, "shinkai")
	c := exec.CommandContext(b.ctx, "go", "build", "-trimpath", "-o", *bin, ".")
	c.Dir, c.Stderr = dir, os.Stderr
	return c.Run()
}

type server struct {
	cmd     *exec.Cmd
	addr    string
	startup time.Duration
}

type options struct {
	steps    string // the password option
	answer   string // min_answer_time
	limits   bool   // the default limits
	parallel int
	workers  int
	pool     int
	log      string
	dsn      string
	old      bool   // the binary of -old, which knows no cache setting
	ttl      string // session_ttl instead of -ttl
	max      int    // session_max instead of -max
}

func (o options) config(smtpPort int) []byte {
	limits := `"rate_limit": {"login_per_ip":"100000/1s","login_failures_per_ip":"100000/1s","login_per_ip_and_identifier":"100000/1s","codes_per_ip":"100000/1s"},`
	if o.limits {
		limits = ""
	}
	if ttl := cmp.Or(o.ttl, *cacheTTL); ttl != "" && !o.old { // no block without -ttl: binaries before the cache refuse it
		limits += fmt.Sprintf(` "cache": {"session_ttl": %q, "session_max": %d},`, ttl, cmp.Or(o.max, *cacheMax))
	}
	return fmt.Appendf(nil, `{
"login": {"options": [{"steps": [%s]}, {"steps": ["email_otp"]}], "min_answer_time": %q},
"methods": {"identifier_password": {"max_parallel": %d}, "email_otp": {}, "pin": {}},
"mfa": {"mode": "off", "confirm": "login"},
"session": {"max_devices": {"web": 1, "mobile": %d}}, %s
"delivery": {"email": {"from": "Load <no-reply@example.com>", "host": "localhost", "port": %d, "tls": "tls"},
  "queue": {"workers": %d, "max_per_minute": 100000}},
"notices": {"help": "https://app.example.com/help"},
"trusted_proxies": ["127.0.0.1"]
}`, cmp.Or(o.steps, `"identifier_password"`), cmp.Or(o.answer, "500ms"), o.parallel, devicesPer, limits, smtpPort, cmp.Or(o.workers, 4))
}

// withParam adds a run-time parameter to either form of a connection string.
func withParam(dsn, key, value string) string {
	if u, err := url.Parse(dsn); err == nil && strings.HasPrefix(u.Scheme, "postgres") {
		q := u.Query()
		q.Set(key, value)
		u.RawQuery = q.Encode()
		return u.String()
	}
	return dsn + " " + key + "=" + value
}

func (b *bench) start(o options) error {
	b.stopServer()
	conf := filepath.Join(b.dir, "shinkai.json")
	if err := os.WriteFile(conf, o.config(b.smtp.port), 0o600); err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	addr := l.Addr().String()
	l.Close()
	_, port, _ := net.SplitHostPort(addr)
	binary := *bin
	if o.old {
		binary = *old
	}
	c := exec.Command(binary, "serve")
	c.Dir = b.dir // no .env here
	c.Env = []string{"APP_HOST=127.0.0.1", "APP_PORT=" + port, "SHINKAI_CONFIG=" + conf, "SHINKAI_MASTER_KEY=" + b.key, "SSL_CERT_FILE=" + filepath.Join(b.dir, "ca.pem"),
		"DB_DSN=" + withParam(withParam(cmp.Or(o.dsn, *dsn), "search_path", schema), "application_name", serverApp),
		"DB_MAX_POOL=" + strconv.Itoa(cmp.Or(o.pool, 10)), "LOG_LEVEL=" + cmp.Or(o.log, "info")}
	c.Stderr = os.Stderr // the log goes to stdout, which is /dev/null here: made, but not stored
	begin := time.Now()
	if err := c.Start(); err != nil {
		return err
	}
	s := &server{cmd: c, addr: addr}
	b.srv = s
	probe := &conn{addr: addr}
	defer probe.close()
	for time.Since(begin) < 20*time.Second && b.ctx.Err() == nil {
		if status, _, err := probe.do([]byte("GET /readyz HTTP/1.1\r\nHost: load\r\n\r\n")); err == nil && status == 200 {
			s.startup = time.Since(begin)
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return errors.New("the service did not start")
}

func (b *bench) stopServer() {
	if b.srv == nil {
		return
	}
	c := b.srv.cmd
	c.Process.Signal(syscall.SIGTERM)
	t := time.AfterFunc(25*time.Second, func() { c.Process.Kill(); b.bad("the service did not stop by itself") })
	c.Wait()
	t.Stop()
	b.srv = nil
}

// ---- CPU and memory

const tick = 10 * time.Millisecond // USER_HZ is 100 on every Linux that Go runs on

func cpuOf(pid int) time.Duration {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b[bytes.LastIndexByte(b, ')')+1:]))
	u, _ := strconv.Atoi(f[11])
	s, _ := strconv.Atoi(f[12])
	return time.Duration(u+s) * tick
}

// memOf reads VmRSS (now) or VmHWM (the most so far), in MiB.
func memOf(pid int, field string) float64 {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for l := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(l, field+":"); ok {
			n, _ := strconv.Atoi(strings.Fields(v)[0])
			return float64(n) / 1024
		}
	}
	return 0
}

// backends finds the PostgreSQL processes that serve our service: other databases of the same server don't count.
// It works if PostgreSQL runs on this machine, also in a container. WAL writer, checkpointer and vacuum are not in it.
func (b *bench) backends() (pids []int) {
	rows, err := b.pool.Query(b.ctx, `SELECT client_port FROM pg_stat_activity WHERE application_name = $1 AND datname = current_database()`, serverApp)
	if err != nil {
		return nil
	}
	ports, err := pgx.CollectRows(rows, pgx.RowTo[int])
	if err != nil {
		return nil
	}
	dirs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, d := range dirs {
		c, _ := os.ReadFile(d)
		if !bytes.HasPrefix(c, []byte("postgres: ")) {
			continue
		}
		for _, p := range ports {
			if bytes.Contains(c, fmt.Appendf(nil, "(%d)", p)) {
				pid, _ := strconv.Atoi(strings.Split(d, "/")[2])
				pids = append(pids, pid)
			}
		}
	}
	return pids
}

type usage struct {
	server, client time.Duration
	db             map[int]time.Duration
}

func (b *bench) usage() (u usage) {
	var pids []int
	if b.srv != nil {
		pids = b.backends() // slow, so first: the numbers then belong to one moment
		u.server = cpuOf(b.srv.cmd.Process.Pid)
		u.db = map[int]time.Duration{}
	}
	for _, p := range pids {
		u.db[p] = cpuOf(p)
	}
	var r syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &r)
	u.client = time.Duration(r.Utime.Nano() + r.Stime.Nano())
	return u
}

// ---- a cheap HTTP client: ready-made request bytes, one connection per worker

type conn struct {
	addr string
	c    net.Conn
	r    *bufio.Reader
	buf  []byte
}

func (c *conn) close() {
	if c.c != nil {
		c.c.Close()
		c.c = nil
	}
}

// do sends one request. The body is valid until the next call.
func (c *conn) do(req []byte) (status int, body []byte, err error) {
	defer func() {
		if err != nil {
			c.close()
		}
	}()
	if c.c == nil {
		if c.c, err = net.DialTimeout("tcp", c.addr, 5*time.Second); err != nil {
			return 0, nil, err
		}
		c.r = bufio.NewReader(c.c)
	}
	c.c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err = c.c.Write(req); err != nil {
		return 0, nil, err
	}
	line, err := c.r.ReadSlice('\n')
	if err != nil {
		return 0, nil, err
	}
	if len(line) < 12 {
		return 0, nil, errors.New("bad status line")
	}
	if status, err = strconv.Atoi(string(line[9:12])); err != nil {
		return 0, nil, err
	}
	size, end := 0, false
	for {
		if line, err = c.r.ReadSlice('\n'); err != nil {
			return 0, nil, err
		}
		if line = bytes.TrimRight(line, "\r\n"); len(line) == 0 {
			break
		}
		k, v, _ := bytes.Cut(line, []byte(":"))
		if v = bytes.TrimSpace(v); bytes.EqualFold(k, []byte("Content-Length")) {
			if size, err = strconv.Atoi(string(v)); err != nil {
				return 0, nil, err
			}
		} else if bytes.EqualFold(k, []byte("Connection")) && bytes.EqualFold(v, []byte("close")) {
			end = true
		}
	}
	if cap(c.buf) < size {
		c.buf = make([]byte, size)
	}
	body = c.buf[:size]
	if _, err = io.ReadFull(c.r, body); err == nil && end {
		c.close()
	}
	return status, body, err
}

func get(path, token string) []byte {
	return fmt.Appendf(nil, "GET %s HTTP/1.1\r\nHost: load\r\nAuthorization: Bearer %s\r\n\r\n", path, token)
}

func post(path, ip, signature string, body []byte) []byte {
	return fmt.Appendf(nil, "POST %s HTTP/1.1\r\nHost: load\r\nX-Forwarded-For: %s\r\nDevice-Signature: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		path, ip, signature, len(body), body)
}

func ipOf(i int) string { return fmt.Sprintf("10.%d.%d.%d", i>>16&255, i>>8&255, i&255) }

// ---- load

// Result is one line of the report. Times are milliseconds.
type Result struct {
	Scenario   string
	Name       string
	Conns      int            `json:",omitempty"`
	Rate       float64        `json:",omitempty"` // wanted per second; 0 = closed loop
	Requests   int            `json:",omitempty"`
	PerSecond  float64        `json:",omitempty"`
	P50        float64        `json:",omitempty"`
	P95        float64        `json:",omitempty"`
	P99        float64        `json:",omitempty"`
	Max        float64        `json:",omitempty"`
	Outcomes   map[string]int `json:",omitempty"`
	Errors     int            // answers that were not expected
	ServerCPU  float64        `json:",omitempty"` // processors in use
	DBCPU      float64        `json:",omitempty"`
	ClientCPU  float64        `json:",omitempty"`
	ServerCost float64        `json:",omitempty"` // CPU microseconds of the server per request
	DBCost     float64        `json:",omitempty"`
	RSS        float64        `json:",omitempty"` // MiB
	PeakRSS    float64        `json:",omitempty"` // MiB, since this server started
	Queries    float64        `json:",omitempty"` // session statements at the database per request; only in share and sweep
	Note       string         `json:",omitempty"`
}

type load struct {
	name  string
	addr  string // empty: the service
	conns int
	time  time.Duration
	count int     // instead of time
	rate  float64 // open loop; 0 = closed: the next request starts after the last answer
	quiet bool    // runs beside another load: no CPU numbers

	prep func(i int) []byte                      // makes the request, outside of the measured time
	do   func(c *conn, i int, req []byte) string // returns the outcome
	good []string                                // outcomes that are fine; default "ok". Percentiles are of the first one
}

// run measures one load. In an open loop every request has its planned time and its latency counts from then, also if
// all connections are busy: a slow server can't hide behind requests that were never sent (coordinated omission).
func (b *bench) run(scenario string, l load) *Result {
	if l.good == nil {
		l.good = []string{"ok"}
	}
	if l.addr == "" {
		l.addr = b.srv.addr
	}
	var ready [][]byte
	if l.rate > 0 {
		if l.count == 0 {
			l.count = int(l.rate * l.time.Seconds())
		}
		ready = make([][]byte, l.count)
		each(l.count, cores, func(i int) { ready[i] = l.prep(i) })
	}
	type sample struct {
		outcome string
		took    time.Duration
	}
	workers := make([][]sample, l.conns)
	runtime.GC() // of the client, not in the middle of it
	before := b.usage()
	var next atomic.Int64
	var wg sync.WaitGroup
	begin := time.Now()
	for w := range workers {
		wg.Go(func() {
			c := &conn{addr: l.addr}
			defer c.close()
			for b.ctx.Err() == nil {
				i := int(next.Add(1) - 1)
				if l.count > 0 && i >= l.count {
					return
				}
				var req []byte
				var from time.Time
				if l.rate > 0 {
					req, from = ready[i], begin.Add(time.Duration(float64(i)/l.rate*1e9))
					time.Sleep(time.Until(from))
				} else {
					if l.count == 0 && time.Since(begin) >= l.time {
						return
					}
					req = l.prep(i)
					from = time.Now()
				}
				out := l.do(c, i, req)
				workers[w] = append(workers[w], sample{out, time.Since(from)})
			}
		})
	}
	wg.Wait()
	took, after := time.Since(begin), b.usage()

	r := &Result{Scenario: scenario, Name: l.name, Conns: l.conns, Rate: l.rate, Outcomes: map[string]int{}}
	var times []time.Duration
	for _, w := range workers {
		for _, s := range w {
			r.Requests++
			r.Outcomes[s.outcome]++
			if s.outcome == l.good[0] {
				times = append(times, s.took)
			}
		}
	}
	for o, n := range r.Outcomes {
		if !slices.Contains(l.good, o) {
			r.Errors += n
			b.bad("%s %s: %d unexpected answers: %s", scenario, l.name, n, o)
		}
	}
	r.PerSecond = float64(r.Requests) / took.Seconds()
	slices.Sort(times)
	r.P50, r.P95, r.P99, r.Max = at(times, .50), at(times, .95), at(times, .99), at(times, 1)
	if !l.quiet {
		b.cost(r, before, after, took)
	}
	return b.add(r)
}

func (b *bench) cost(r *Result, before, after usage, took time.Duration) {
	r.ClientCPU = (after.client - before.client).Seconds() / took.Seconds()
	if b.srv == nil {
		return
	}
	r.ServerCPU = (after.server - before.server).Seconds() / took.Seconds()
	var db time.Duration
	for p, t := range after.db {
		db += t - before.db[p]
	}
	r.DBCPU = db.Seconds() / took.Seconds()
	if r.Requests > 0 {
		r.ServerCost = (after.server - before.server).Seconds() * 1e6 / float64(r.Requests)
		r.DBCost = db.Seconds() * 1e6 / float64(r.Requests)
	}
	r.RSS, r.PeakRSS = memOf(b.srv.cmd.Process.Pid, "VmRSS"), memOf(b.srv.cmd.Process.Pid, "VmHWM")
}

// at is the nearest-rank percentile of sorted times, in milliseconds.
func at(sorted []time.Duration, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(q*float64(len(sorted)))) - 1
	return float64(sorted[max(i, 0)].Microseconds()) / 1000
}

func (b *bench) add(r *Result) *Result {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rows = append(b.rows, r)
	if !b.silent {
		fmt.Println(r)
	}
	return r
}

func (b *bench) bad(format string, a ...any) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if text := fmt.Sprintf(format, a...); !slices.Contains(b.failed, text) {
		b.failed = append(b.failed, text)
	}
}

func (r *Result) String() string {
	return fmt.Sprintf("%-44s %5d conns %8.0f/s  p50 %7.2f  p95 %7.2f  p99 %7.2f  max %7.1f ms  cpu server %4.1f db %4.1f client %4.1f  rss %4.0f  %v %s",
		r.Name, r.Conns, r.PerSecond, r.P50, r.P95, r.P99, r.Max, r.ServerCPU, r.DBCPU, r.ClientCPU, r.RSS, r.Outcomes, r.Note)
}

// each runs fn for 0 to n-1 on some goroutines.
func each(n, goroutines int, fn func(i int)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range goroutines {
		wg.Go(func() {
			for i := int(next.Add(1) - 1); i < n; i = int(next.Add(1) - 1) {
				fn(i)
			}
		})
	}
	wg.Wait()
}

// outcome is "ok" for the wanted status, else the error code of the answer.
func outcome(want, status int, body []byte, err error) string {
	if err != nil {
		return "network"
	}
	if status == want {
		return "ok"
	}
	var e struct{ Errors []struct{ Code string } }
	if json.Unmarshal(body, &e) == nil && len(e.Errors) == 1 {
		return e.Errors[0].Code
	}
	return "status " + strconv.Itoa(status)
}

// ---- data

func email(i int) string { return fmt.Sprintf("person%06d@example.com", i) }

func token(kind string, i int) ([]byte, string) {
	raw := sha256.Sum256(fmt.Appendf(nil, "%s %d", kind, i))
	h := sha256.Sum256(raw[:])
	return h[:], base64.RawURLEncoding.EncodeToString(raw[:])
}

// seed makes every account with Account.Create, so keys, encryption and lookup hashes are the real ones. The first
// withPW have a real password. The others get a copy of a stored hash with SQL: right in size, but bound to
// another account, so they can't log in with a password. Sessions and devices come with COPY.
func (b *bench) seed() error {
	ctx, begin := b.ctx, time.Now()
	pc, err := pgxpool.ParseConfig(withParam(*dsn, "search_path", schema))
	if err != nil {
		return errors.New("-dsn is not valid")
	}
	pc.MaxConns = 32
	if b.pool, err = pgxpool.NewWithConfig(ctx, pc); err != nil {
		return err
	}
	if _, err := b.pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE; CREATE SCHEMA "+schema); err != nil {
		return err
	}
	if err := shinkai.Migrate(ctx, b.pool); err != nil {
		return err
	}
	key := make([]byte, 32)
	rand.Read(key)
	b.key = base64.StdEncoding.EncodeToString(key)
	sk, err := shinkai.New(ctx, shinkai.Config{Store: shinkai.PGX(b.pool), MasterKey: key, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		return err
	}
	b.people = make([]uuid.UUID, *accounts)
	var failure atomic.Pointer[error]
	each(*accounts, 32, func(i int) {
		if failure.Load() != nil {
			return
		}
		opts := []shinkai.AccountOption{shinkai.WithVerified("email")}
		if i < withPW {
			opts = append(opts, shinkai.WithPassword(password))
		}
		var err error
		if b.people[i], err = sk.Account.Create(ctx, map[string]any{"email": email(i)}, opts...); err != nil {
			failure.Store(&err)
		}
	})
	if e := failure.Load(); e != nil {
		return *e
	}
	if _, err := b.pool.Exec(ctx, `UPDATE shinkai_accounts SET first_login_at = now(),
    password_hash = coalesce(password_hash, (SELECT password_hash FROM shinkai_accounts WHERE id = $1))`, b.people[0]); err != nil {
		return err
	}

	var devRows, sessRows [][]any
	now := time.Now()
	for range devicesPer {
		d, err := device.New()
		if err != nil {
			return err
		}
		b.devs = append(b.devs, d)
		raw, _ := base64.RawURLEncoding.DecodeString(d.PublicKey())
		h := sha256.Sum256(raw)
		for _, id := range b.people[:withPW] {
			devRows = append(devRows, []any{id, h[:], now})
		}
	}
	point := append([]byte{4}, make([]byte, 64)...)
	for i, id := range b.people {
		if i >= withPW {
			h := sha256.Sum256(id[:])
			devRows = append(devRows, []any{id, h[:], now})
		}
		access, text := token("access", i)
		refresh, _ := token("refresh", i)
		b.check = append(b.check, get("/v1/session", text))
		sessRows = append(sessRows, []any{id, "web", 1, uuid.Must(uuid.NewV7()), 1, point, access, refresh, now.Add(24 * time.Hour), 1, []string{"identifier_password"}})
	}
	if _, err := b.pool.CopyFrom(ctx, pgx.Identifier{"shinkai_devices"}, []string{"account_id", "device_key_hash", "last_login_at"}, pgx.CopyFromRows(devRows)); err != nil {
		return err
	}
	if b.seeded, err = b.pool.CopyFrom(ctx, pgx.Identifier{"shinkai_sessions"}, []string{"account_id", "device_type", "slot", "id", "session_version",
		"device_key", "access_hash", "refresh_hash", "expires_at", "aal", "methods"}, pgx.CopyFromRows(sessRows)); err != nil {
		return err
	}
	for _, t := range []string{"accounts", "identity", "identifiers", "sessions", "devices"} {
		if _, err := b.pool.Exec(ctx, "VACUUM ANALYZE shinkai_"+t); err != nil {
			return err
		}
	}
	b.note("Seeded in", "%s: %d accounts, %d sessions, %d known devices", time.Since(begin).Round(100*time.Millisecond), len(b.people), b.seeded, len(devRows))
	return nil
}

func (b *bench) note(k, format string, a ...any) {
	b.info = append(b.info, [2]string{k, fmt.Sprintf(format, a...)})
	fmt.Printf("%s: %s\n", k, fmt.Sprintf(format, a...))
}

func (b *bench) machine() {
	model, mem := "?", "?"
	if c, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		if _, v, ok := strings.Cut(string(c), "model name"); ok {
			model = strings.TrimLeft(strings.SplitN(v, "\n", 2)[0], "\t :")
		}
	}
	if m, err := os.ReadFile("/proc/meminfo"); err == nil {
		mem = strings.Join(strings.Fields(strings.SplitN(string(m), "\n", 2)[0])[1:], " ")
	}
	kernel, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	avg, _ := os.ReadFile("/proc/loadavg")
	b.note("Machine", "%s, %d threads, %s, Linux %s, %s", model, cores, mem, strings.TrimSpace(string(kernel)), runtime.Version())
	b.note("Load before the start", "%s", strings.TrimSpace(string(avg)))
	var pg string
	if err := b.pool.QueryRow(b.ctx, `SELECT 'PostgreSQL ' || current_setting('server_version') || ', shared_buffers ' || current_setting('shared_buffers') ||
    ', synchronous_commit ' || current_setting('synchronous_commit') || ', fsync ' || current_setting('fsync')`).Scan(&pg); err == nil {
		b.note("Database", "%s", pg)
	}
}

// countSessions: every 200 has one new session row, and nothing else has.
func (b *bench) countSessions(after string) error {
	var n int64
	if err := b.pool.QueryRow(b.ctx, `SELECT count(*) FROM shinkai_sessions`).Scan(&n); err != nil {
		return err
	}
	if got, want := n-b.seeded, b.signed.Load(); got != want {
		b.bad("after %s: %d new sessions in the database, but %d answers were 200", after, got, want)
	}
	return nil
}

// ---- scenarios: session checks

func (b *bench) sessionLoad(name string, conns int, rate float64) load {
	return load{name: name, conns: conns, time: *secs, rate: rate,
		prep: func(i int) []byte { return b.check[i*7919%len(b.check)] },
		do: func(c *conn, i int, req []byte) string {
			status, body, err := c.do(req)
			out := outcome(200, status, body, err)
			if out == "ok" && !bytes.Contains(body, []byte(b.people[i*7919%len(b.check)].String())) {
				return "wrong person"
			}
			return out
		}}
}

func (b *bench) warm() {
	l := b.sessionLoad("warm up", 64, 0)
	l.time = time.Second
	b.run("warm", l)
	b.rows = b.rows[:len(b.rows)-1]
}

// stub answers every request with the same 300 bytes, at no cost.
func stub(l net.Listener) {
	answer := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 300\r\n\r\n" + strings.Repeat("x", 300))
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			buf := make([]byte, 4096)
			for {
				if _, err := c.Read(buf); err != nil {
					return
				}
				c.Write(answer)
			}
		}()
	}
}

// client measures this program against an answer that costs nothing, made by itself: the limit of the tool.
func (b *bench) client() error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	go stub(l)
	for _, x := range []struct {
		conns int
		rate  float64
	}{{1, 0}, {32, 0}, {256, 0}, {256, 1000}, {256, 20000}} {
		x := load{name: fmt.Sprintf("tool against a stub in itself, %s", kind(x.rate)), addr: l.Addr().String(), conns: x.conns, rate: x.rate, time: 2 * time.Second,
			prep: func(i int) []byte { return b.check[i%len(b.check)] },
			do: func(c *conn, _ int, req []byte) string {
				status, body, err := c.do(req)
				return outcome(200, status, body, err)
			}}
		r := b.run("client", x)
		r.Note = fmt.Sprintf("%.1f µs CPU per request, stub included", r.ClientCPU/r.PerSecond*1e6)
	}
	d := b.devs[0]
	begin := time.Now()
	for range 2000 {
		d.SignCall("shinkai/v1/login", nil)
	}
	b.note("One device signature in the client", "%s", (time.Since(begin) / 2000).Round(100*time.Nanosecond))
	hash := func() { pbkdf2.Key(sha256.New, password, make([]byte, 16), 600_000, 32) }
	begin = time.Now()
	for range 5 {
		hash()
	}
	alone := time.Since(begin) / 5
	begin = time.Now()
	each(cores*4, cores, func(int) { hash() })
	b.note("One password hash", "%s alone; %.0f hashes per second with all %d threads", alone.Round(100*time.Microsecond), float64(cores*4)/time.Since(begin).Seconds(), cores)
	return nil
}

func kind(rate float64) string {
	if rate > 0 {
		return fmt.Sprintf("open %.0f/s", rate)
	}
	return "closed"
}

func (b *bench) startup() error {
	var all []time.Duration
	for range 7 {
		if err := b.start(options{}); err != nil {
			return err
		}
		all = append(all, b.srv.startup)
	}
	time.Sleep(time.Second)
	slices.Sort(all)
	b.add(&Result{Scenario: "startup", Name: "start of the process to the first ready answer", Requests: len(all), P50: at(all, .5), Max: at(all, 1),
		RSS: memOf(b.srv.cmd.Process.Pid, "VmRSS"), PeakRSS: memOf(b.srv.cmd.Process.Pid, "VmHWM")})
	return nil
}

func (b *bench) session() error {
	if err := b.start(options{}); err != nil {
		return err
	}
	b.warm()
	for _, n := range []int{1, 32, 256} {
		b.run("session", b.sessionLoad("GET /v1/session, valid", n, 0))
	}
	for _, n := range []int{1, 32, 256} {
		l := b.sessionLoad("GET /v1/session, unknown token", n, 0)
		l.good = []string{"SESSION-INVALID"}
		l.prep = func(i int) []byte { _, t := token("unknown", i); return get("/v1/session", t) }
		b.run("session", l)
	}
	return nil
}

// open looks for the highest rate with p99 under 50 ms: twice as much each time, then the middle.
func (b *bench) open() error {
	if err := b.start(options{}); err != nil {
		return err
	}
	b.warm()
	good, bad := 0.0, math.Inf(1)
	for rate := 4000.0; bad-good > 0.05*good && rate <= 512_000; {
		l := b.sessionLoad("GET /v1/session, "+kind(rate), 256, rate)
		l.time = min(*secs, 3*time.Second)
		r := b.run("open", l)
		if b.ctx.Err() != nil {
			return b.ctx.Err()
		}
		if r.Errors == 0 && r.P99 < 50 && r.PerSecond > 0.98*rate {
			good, r.Note = rate, "kept"
		} else {
			bad, r.Note = rate, "not kept"
		}
		if rate = good * 2; !math.IsInf(bad, 1) {
			rate = (good + bad) / 2
		}
		if good == 0 {
			rate = bad / 2
		}
	}
	b.note("Highest rate of session checks with p99 under 50 ms", "%.0f/s", good)
	return nil
}

func (b *bench) options() error {
	if err := b.start(options{}); err != nil {
		return err
	}
	for _, n := range []int{1, 32, 256} {
		b.run("options", load{name: "GET /v1/login/options", conns: n, time: *secs / 2,
			prep: func(int) []byte { return get("/v1/login/options", "") },
			do: func(c *conn, _ int, req []byte) string {
				status, body, err := c.do(req)
				if err == nil && !bytes.Contains(body, []byte(`"first_steps":["identifier_password","email_otp"]`)) {
					return "wrong body"
				}
				return outcome(200, status, body, err)
			}})
	}
	return nil
}

func (b *bench) poolSizes() error {
	for _, o := range []options{{pool: 5}, {pool: 10}, {pool: 20}, {pool: 40}, {pool: 10, log: "warn"}} {
		if err := b.start(o); err != nil {
			return err
		}
		b.warm()
		l := b.sessionLoad(fmt.Sprintf("GET /v1/session, DB_MAX_POOL %d, log %s", o.pool, cmp.Or(o.log, "info")), 256, 0)
		l.time = min(*secs, 3*time.Second)
		b.run("pool", l)
	}
	return nil
}

// ---- scenarios: logins

const (
	busy    = "LOGIN-BUSY"
	limited = "LOGIN-RATE-LIMITED"
)

// attempt is one password login: the account and device that belong to number n.
type attempt struct {
	who int
	dev *device.Device
	ip  string
	req []byte
}

func (b *bench) attempt(people int) attempt {
	n := int(b.nLogin.Add(1) - 1)
	a := attempt{who: n % people, ip: ipOf(n % 60_000)}
	round := n / people
	if people == withPW && round >= devicesPer {
		b.bad("more logins than devices: some took the place of another")
	}
	a.dev = b.devs[round%devicesPer]
	a.req = firstPost(a.ip, a.dev, "identifier_password", email(a.who), password)
	return a
}

// firstPost is a first step, signed by the device over the whole body.
func firstPost(ip string, d *device.Device, method, identifier, pw string) []byte {
	body := loginBody(d, method, identifier, pw)
	return post("/v1/login", ip, d.SignCall("shinkai/v1/login", body), body)
}

func loginBody(d *device.Device, method, identifier, pw string) []byte {
	b, _ := json.Marshal(struct {
		Method     string        `json:"method"`
		Identifier string        `json:"identifier"`
		Password   string        `json:"password,omitempty"`
		Device     device.Fields `json:"device"`
	}{method, identifier, pw, d.FirstStep("mobile", time.Now())})
	return b
}

// signIn notes a 200, after a look at what it says.
func (b *bench) signIn(status int, body []byte, err error, who int) string {
	out := outcome(200, status, body, err)
	if status == 200 {
		b.signed.Add(1)
		if !bytes.Contains(body, []byte(b.people[who].String())) || !bytes.Contains(body, []byte(`"access_token":"`)) {
			return "wrong person"
		}
	}
	return out
}

func (b *bench) loginLoad(name string, conns int, rate float64) load {
	return load{name: name, conns: conns, rate: rate, time: *secs, good: []string{"ok", busy},
		prep: func(int) []byte { return b.attempt(withPW).req },
		do: func(c *conn, _ int, req []byte) string {
			status, body, err := c.do(req)
			// the request says who it is: "personNNNNNN@"
			at := bytes.Index(req, []byte(`"person`)) + len(`"person`)
			who, _ := strconv.Atoi(string(req[at : at+6]))
			return b.signIn(status, body, err, who)
		}}
}

func (b *bench) login() error {
	for _, answer := range []string{"500ms", "100ms"} {
		if err := b.start(options{answer: answer}); err != nil {
			return err
		}
		b.warm()
		// 4 x cores is not enough to fill the places: each login lasts min_answer_time, but its hash only a part of it
		for _, n := range []int{1, cores, 4 * cores, 16 * cores, 64 * cores} {
			l := b.loginLoad("password login, min_answer_time "+answer, n, 0)
			r := b.run("login", l)
			r.Note = fmt.Sprintf("%.0f logins/s, %.1f%% busy", r.PerSecond*float64(r.Outcomes["ok"])/float64(r.Requests), 100*float64(r.Outcomes[busy])/float64(r.Requests))
			fmt.Println("   ", r.Note)
		}
	}
	return nil
}

// ticketCall sends one later step, signed by the same device.
func ticketCall(c *conn, d *device.Device, ip, call string, fields map[string]string) (int, []byte, error) {
	body, _ := json.Marshal(fields)
	return c.do(post("/v1/login/"+call, ip, d.SignCall("shinkai/v1/login/"+call, body), body))
}

func ticketOf(body []byte) string {
	var m struct{ Ticket string }
	json.Unmarshal(body, &m)
	return m.Ticket
}

// pin first gives some people a PIN through the real calls, then measures password + PIN.
func (b *bench) pin() error {
	if err := b.start(options{steps: `"identifier_password", "pin"`, answer: "100ms"}); err != nil {
		return err
	}
	var n atomic.Int64
	flow := func(setup bool) func(*conn, int, []byte) string {
		return func(c *conn, _ int, _ []byte) string {
			i := int(n.Add(1) - 1)
			// from the end of the device list, which the password logins have not reached
			who, dev, ip := i%pinPeople, b.devs[devicesPer-1-i/pinPeople%(devicesPer/2)], ipOf(i%60_000)
			status, body, err := c.do(firstPost(ip, dev, "identifier_password", email(who), password))
			if out := outcome(202, status, body, err); out != "ok" {
				return out
			}
			t := ticketOf(body)
			if setup {
				status, body, err = ticketCall(c, dev, ip, "setup", map[string]string{"ticket": t, "method": "pin"})
				if out := outcome(204, status, body, err); out != "ok" {
					return "setup " + out
				}
			}
			status, body, err = ticketCall(c, dev, ip, "step", map[string]string{"ticket": t, "method": "pin", "pin": newPIN})
			return b.signIn(status, body, err, who)
		}
	}
	none := func(int) []byte { return nil }
	b.run("pin", load{name: "set up a PIN (3 calls)", conns: 16, count: pinPeople, prep: none, do: flow(true)})
	n.Store(pinPeople)
	for _, answer := range []string{"500ms", "100ms"} {
		if err := b.start(options{steps: `"identifier_password", "pin"`, answer: answer}); err != nil {
			return err
		}
		for _, conns := range []int{1, cores, 2 * cores} {
			b.run("pin", load{name: "password + PIN (2 calls), min_answer_time " + answer, conns: conns, time: *secs, good: []string{"ok", busy}, prep: none, do: flow(false)})
		}
	}
	return nil
}

// ---- scenarios: codes by mail

func (b *bench) mail() error {
	for _, x := range []struct {
		name           string
		workers, count int
		delay          time.Duration
		rate           float64
	}{
		{"code by mail, few", 4, 60, 0, 20},
		{"code by mail, burst", 4, 5000, 0, 0},
		{"code by mail, mail server needs 200 ms", 4, 200, 200 * time.Millisecond, 0},
		{"code by mail, mail server needs 200 ms, 32 workers", 32, 1600, 200 * time.Millisecond, 0},
	} {
		if err := b.start(options{answer: "500ms", workers: x.workers}); err != nil {
			return err
		}
		b.smtp.reset(x.delay)
		asked := make([]time.Time, x.count)
		first := withPW + int(b.nMail.Add(int64(x.count))) - x.count
		if first+x.count > len(b.people) {
			return errors.New("not enough accounts for the codes")
		}
		l := load{name: x.name, conns: min(x.count, 1000), count: x.count, rate: x.rate,
			prep: func(i int) []byte {
				d := b.devs[i%devicesPer]
				return firstPost(ipOf(i), d, "email_otp", email(first+i), "")
			},
			do: func(c *conn, i int, req []byte) string {
				asked[i] = time.Now()
				status, body, err := c.do(req)
				if out := outcome(202, status, body, err); out != "ok" {
					return out
				}
				if x.rate == 0 {
					return "ok"
				}
				t := ticketOf(body) // the few also finish their login with the code from the mail
				m, ok := b.smtp.wait(email(first+i), 10*time.Second)
				if !ok {
					return "no mail"
				}
				status, body, err = ticketCall(c, b.devs[i%devicesPer], ipOf(i), "step", map[string]string{"ticket": t, "method": "email_otp", "code": m.code})
				return b.signIn(status, body, err, first+i)
			}}
		r := b.run("mail", l)
		var waits []time.Duration
		var last time.Time
		for i := range x.count {
			m, ok := b.smtp.wait(email(first+i), 60*time.Second)
			if !ok {
				b.bad("mail %s: a code was never sent", x.name)
				break
			}
			waits = append(waits, m.at.Sub(asked[i]))
			if m.at.After(last) {
				last = m.at
			}
		}
		if n := b.smtp.count(); n != x.count {
			b.bad("mail %s: %d mails for %d codes", x.name, n, x.count)
		}
		slices.Sort(waits)
		r.Note = fmt.Sprintf("request to mail handed over: p50 %.0f, p99 %.0f, max %.0f ms", at(waits, .5), at(waits, .99), at(waits, 1))
		if x.rate == 0 {
			slices.SortFunc(asked, time.Time.Compare)
			r.Note += fmt.Sprintf("; %.0f mails/s", float64(x.count)/last.Sub(asked[0]).Seconds())
		}
		fmt.Println("   ", r.Note)
	}
	return nil
}

// ---- scenarios: everything at once

// mixed asks if logins slow down the session checks: the hashes use all processors.
func (b *bench) mixed() error {
	const checks = 4000.0
	for _, x := range []struct {
		name     string
		parallel int
		rate     float64 // of logins
		conns    int     // of logins without a rate
		unknown  bool    // addresses without an account, as in an attack: they get three quarters of the places
	}{
		{name: "alone"},
		{name: "5% logins", rate: checks * 5 / 95, conns: 512},
		{name: "logins without end", conns: 16 * cores},
		{name: "logins without end, unknown addresses", conns: 16 * cores, unknown: true},
		{name: "logins without end, max_parallel 3/4 of the threads", parallel: max(1, cores*3/4), conns: 16 * cores},
		{name: "logins without end, max_parallel 1/2 of the threads", parallel: max(1, cores/2), conns: 16 * cores},
	} {
		if err := b.start(options{parallel: x.parallel}); err != nil {
			return err
		}
		b.warm()
		var wg sync.WaitGroup
		if x.conns > 0 {
			l := b.loginLoad("logins beside: "+x.name, x.conns, x.rate)
			l.time, l.quiet = *secs+2*time.Second, true
			if x.unknown {
				l.good = []string{"LOGIN-INVALID", busy}
				l.prep = func(i int) []byte {
					return firstPost(ipOf(i%60_000), b.devs[0], "identifier_password", fmt.Sprintf("person%06d@example.org", i), password)
				}
			}
			wg.Go(func() { b.run("mixed", l) })
			time.Sleep(time.Second)
		}
		s := b.sessionLoad(fmt.Sprintf("session checks %s: %s", kind(checks), x.name), 256, checks)
		s.time = *secs
		row := b.measured("mixed", s)
		wg.Wait()
		b.add(row)
	}
	return nil
}

// measured is run without a row, for use beside another one.
func (b *bench) measured(scenario string, l load) *Result {
	other := &bench{ctx: b.ctx, pool: b.pool, srv: b.srv, silent: true}
	r := other.run(scenario, l)
	for _, f := range other.failed {
		b.bad("%s", f)
	}
	return r
}

// flood: one address sends far more than its limit. A refused request costs a signature check, but no hash and no query.
func (b *bench) flood() error {
	if err := b.start(options{limits: true}); err != nil {
		return err
	}
	b.warm()
	req := firstPost("10.9.9.9", b.devs[0], "identifier_password", "nobody@example.com", password)
	for _, n := range []int{256, 4096} {
		r := b.run("flood", load{name: "login requests from one IP, over the limit", conns: n, time: *secs, good: []string{limited, "LOGIN-INVALID"},
			prep: func(int) []byte { return req },
			do: func(c *conn, _ int, req []byte) string {
				status, body, err := c.do(req)
				return outcome(0, status, body, err)
			}})
		if r.Outcomes["LOGIN-INVALID"] > 100 {
			b.bad("flood: %d requests passed the limit of 100", r.Outcomes["LOGIN-INVALID"])
		}
	}
	return nil
}

// manyIPs: does the memory stay limited when every request has another address? The ticket is unreadable, so the request
// is counted for its IP and then refused without a query. First the same load with few addresses, to compare.
func (b *bench) manyIPs() error {
	if err := b.start(options{answer: "100ms"}); err != nil {
		return err
	}
	body := []byte(`{"ticket":"x","method":"pin","pin":"493027"}`)
	for _, n := range []int{1000, *ips} {
		count := *ips
		if n < count {
			count = max(count/4, n)
		}
		r := b.run("ips", load{name: fmt.Sprintf("refused steps from %d IPs", n), conns: 4096, count: count, good: []string{"LOGIN-EXPIRED"},
			prep: func(i int) []byte { return post("/v1/login/step", ipOf(i%n), "", body) },
			do: func(c *conn, _ int, req []byte) string {
				status, body, err := c.do(req)
				return outcome(0, status, body, err)
			}})
		time.Sleep(3 * time.Second)
		r.Note = fmt.Sprintf("RSS 3 s after it: %.0f MiB", memOf(b.srv.cmd.Process.Pid, "VmRSS"))
		fmt.Println("   ", r.Note)
	}
	return nil
}

func (b *bench) soak() error {
	if err := b.start(options{}); err != nil {
		return err
	}
	type point struct {
		at    time.Duration
		rss   float64
		conns int
	}
	var points []point
	ctx, cancel := context.WithCancel(b.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		begin, pid := time.Now(), b.srv.cmd.Process.Pid
		for ctx.Err() == nil {
			points = append(points, point{time.Since(begin), memOf(pid, "VmRSS"), len(b.backends())})
			select {
			case <-ctx.Done():
			case <-time.After(10 * time.Second):
			}
		}
	}()
	l := b.loginLoad("soak: logins open 50/s", 128, 50)
	l.time, l.quiet = *soak, true
	prep, do := l.prep, l.do // signed when sent: the service refuses a signature older than 5 minutes
	l.prep = func(int) []byte { return nil }
	l.do = func(c *conn, i int, _ []byte) string { return do(c, i, prep(i)) }
	var wg sync.WaitGroup
	wg.Go(func() { b.run("soak", l) })
	s := b.sessionLoad("soak: session checks open 2000/s", 128, 2000)
	s.time = *soak
	r := b.measured("soak", s)
	wg.Wait()
	cancel()
	<-done
	var line []string
	for i, p := range points {
		if i%max(1, len(points)/12) == 0 || i == len(points)-1 {
			line = append(line, fmt.Sprintf("%s %.0f/%d", p.at.Round(time.Second), p.rss, p.conns))
		}
	}
	r.Note = "RSS in MiB / connections to the database: " + strings.Join(line, ", ")
	b.add(r)
	return nil
}

// ---- round trips to the database

// trips sends one request after the other through a proxy that counts how often the direction turns.
func (b *bench) trips() error {
	pc, err := pgx.ParseConfig(*dsn)
	if err != nil {
		return err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	var n atomic.Int64
	go countTrips(l, net.JoinHostPort(pc.Host, strconv.Itoa(int(pc.Port))), &n)
	if err := b.start(options{answer: "100ms", dsn: through(pc, l.Addr()), pool: 1}); err != nil {
		return err
	}
	flow := func(name string, count int, fn func(c *conn) string) {
		c := &conn{addr: b.srv.addr}
		defer c.close()
		for range 5 { // so that the statements are prepared
			if out := fn(c); out != "ok" {
				b.bad("trips %s: %s", name, out)
			}
		}
		from, begin := n.Load(), time.Now()
		time.Sleep(3 * time.Second)
		idle := float64(n.Load()-from) / time.Since(begin).Seconds()
		from, begin = n.Load(), time.Now()
		for range count {
			if out := fn(c); out != "ok" {
				b.bad("trips %s: %s", name, out)
			}
		}
		each := (float64(n.Load()-from) - idle*time.Since(begin).Seconds()) / float64(count)
		b.add(&Result{Scenario: "trips", Name: "round trips to the database: " + name, Requests: count, Note: fmt.Sprintf("%.1f per request (idle: %.0f per second)", each, idle)})
	}
	s := b.sessionLoad("", 1, 0)
	flow("session check", 1000, func(c *conn) string { return s.do(c, 0, s.prep(0)) })
	p := b.loginLoad("", 1, 0)
	flow("password login", 40, func(c *conn) string { return p.do(c, 0, p.prep(0)) })
	return nil
}

// through is the same database at another address.
func through(pc *pgx.ConnConfig, a net.Addr) string {
	host, port, _ := net.SplitHostPort(a.String())
	return fmt.Sprintf("host=%s port=%s user=%s password='%s' dbname=%s", host, port, pc.User,
		strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(pc.Password), pc.Database)
}

func countTrips(l net.Listener, to string, n *atomic.Int64) {
	for {
		a, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			defer a.Close()
			z, err := net.Dial("tcp", to)
			if err != nil {
				return
			}
			defer z.Close()
			var asked atomic.Bool
			pipe := func(dst, src net.Conn, ask bool) {
				defer dst.Close()
				buf := make([]byte, 32<<10)
				for {
					k, err := src.Read(buf)
					if k > 0 {
						if asked.Swap(ask) != ask && ask {
							n.Add(1)
						}
						if _, err := dst.Write(buf[:k]); err != nil {
							return
						}
					}
					if err != nil {
						return
					}
				}
			}
			go pipe(a, z, false)
			pipe(z, a, true)
		}()
	}
}

// ---- a mail server that only takes notes

type mailServer struct {
	port  int
	mu    sync.Mutex
	delay time.Duration
	got   map[string]mailNote
	n     int
}

type mailNote struct {
	at   time.Time
	code string
}

// newMailServer speaks TLS from the start, with a certificate that it writes to caFile for the service to trust.
func newMailServer(caFile string) (*mailServer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	t := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"localhost"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		return nil, err
	}
	m := &mailServer{port: l.Addr().(*net.TCPAddr).Port, got: map[string]mailNote{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go m.serve(c)
		}
	}()
	return m, nil
}

var codeLine = regexp.MustCompile(`(?m)^(\d{6})\r?$`)

func (m *mailServer) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Minute))
	r := bufio.NewReader(c)
	say := func(s string) { io.WriteString(c, s+"\r\n") }
	say("220 localhost")
	to := ""
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		switch verb := strings.ToUpper(strings.TrimSpace(line)); {
		case strings.HasPrefix(verb, "RCPT TO:"):
			to = line[strings.IndexByte(line, '<')+1 : strings.IndexByte(line, '>')]
			say("250 ok")
		case verb == "DATA":
			say("354 go")
			var text strings.Builder
			for {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				text.WriteString(line)
			}
			m.mu.Lock()
			delay := m.delay
			m.mu.Unlock()
			time.Sleep(delay)
			if f := codeLine.FindStringSubmatch(text.String()); f != nil { // a notice has none
				m.mu.Lock()
				m.got[to], m.n = mailNote{time.Now(), f[1]}, m.n+1
				m.mu.Unlock()
			}
			say("250 ok")
		case verb == "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (m *mailServer) reset(delay time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.delay, m.got, m.n = delay, map[string]mailNote{}, 0
}

func (m *mailServer) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.n
}

func (m *mailServer) wait(to string, limit time.Duration) (mailNote, bool) {
	for end := time.Now().Add(limit); ; time.Sleep(2 * time.Millisecond) {
		m.mu.Lock()
		n, ok := m.got[to]
		m.mu.Unlock()
		if ok || time.Now().After(end) {
			return n, ok
		}
	}
}

// ---- report

func (b *bench) write() error {
	if len(b.rows) == 0 {
		return nil
	}
	avg, _ := os.ReadFile("/proc/loadavg")
	b.note("Load at the end", "%s", strings.TrimSpace(string(avg)))
	b.note("Time of the whole run", "%s", time.Since(b.started).Round(time.Second))
	var err error
	if *jsonFile != "" {
		j, e := json.MarshalIndent(map[string]any{"info": b.info, "results": b.rows, "failed": b.failed}, "", "  ")
		err = errors.Join(e, os.WriteFile(*jsonFile, append(j, '\n'), 0o644))
	}
	if *mdFile != "" {
		err = errors.Join(err, os.WriteFile(*mdFile, []byte(b.markdown()), 0o644))
	}
	return err
}

func (b *bench) markdown() string {
	var w strings.Builder
	for _, i := range b.info {
		fmt.Fprintf(&w, "- **%s:** %s\n", i[0], i[1])
	}
	fmt.Fprint(&w, "\nLatency in ms, of the expected answers. CPU: processors in use. Cost: CPU µs per request, server / database. RSS: MiB now / most since this server started.\n")
	last := ""
	for _, r := range b.rows {
		if r.Scenario != last {
			last = r.Scenario
			fmt.Fprintf(&w, "\n### %s\n\n| What | Connections | Requests/s | p50 | p95 | p99 | Max | Unexpected | CPU server / db / client | Cost | RSS | Notes |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n", r.Scenario)
		}
		note := r.Note
		if len(r.Outcomes) > 1 {
			for _, k := range slices.Sorted(maps.Keys(r.Outcomes)) {
				note = strings.TrimPrefix(note+fmt.Sprintf("; %d %s", r.Outcomes[k], k), "; ")
			}
		}
		fmt.Fprintf(&w, "| %s | %d | %.0f | %.2f | %.2f | %.2f | %.1f | %d | %.1f / %.1f / %.1f | %.0f / %.0f | %.0f / %.0f | %s |\n",
			r.Name, r.Conns, r.PerSecond, r.P50, r.P95, r.P99, r.Max, r.Errors, r.ServerCPU, r.DBCPU, r.ClientCPU, r.ServerCost, r.DBCost, r.RSS, r.PeakRSS, note)
	}
	if len(b.failed) > 0 {
		fmt.Fprintf(&w, "\n**Failed checks**\n\n- %s\n", strings.Join(b.failed, "\n- "))
	}
	w.WriteString(b.tables)
	return w.String()
}

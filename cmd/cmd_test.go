package cmd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/libgo/pkg/xttp"
	"github.com/moeghifar/shinkai/config"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

// cleanPG removes everything pgx reads besides the DSN.
func cleanPG(t *testing.T) {
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); strings.HasPrefix(k, "PG") {
			t.Setenv(k, "")
			os.Unsetenv(k)
		}
	}
	t.Setenv("HOME", t.TempDir())
}

func withDSN(dsn string, insecure bool) config.Config {
	var c config.Config
	c.Database.DSN = shinkai.Secret(dsn)
	c.Database.MaxPoolSize = 7
	c.Database.Insecure = insecure
	return c
}

func TestDSNRule(t *testing.T) {
	const verified = "sslmode=verify-full"
	tests := []struct {
		dsn string
		ok  bool
	}{
		{"postgres://u:p@db.example.com/x?" + verified, true},
		{"postgres://u:p@db.example.com/x?sslrootcert=system", true}, // pgx makes it verify-full
		{"postgres://u:p@192.0.2.7/x?" + verified, true},
		{"host=db.example.com user=u " + verified, true},
		{"postgres://u:p@localhost/x", true},
		{"postgres://u:p@127.0.0.1/x?sslmode=disable", true},
		{"postgres://u:p@127.9.9.9/x", true},
		{"postgres://u:p@[::1]/x", true},
		{"host=/var/run/postgresql user=u", true},
		{"postgres://u:p@127.0.0.1,db.example.com/x?" + verified, true},

		{"postgres://u:p@db.example.com/x", false}, // prefer
		{"postgres://u:p@db.example.com/x?sslmode=disable", false},
		{"postgres://u:p@db.example.com/x?sslmode=allow", false},
		{"postgres://u:p@db.example.com/x?sslmode=require", false},
		{"postgres://u:p@db.example.com/x?sslmode=verify-ca", false},
		{"postgres://u:p@db.example.com/x?application_name=sslmode%3Dverify-full", false},
		{"postgres://u:sslmode=verify-full@db.example.com/x", false},
		{"postgres://u:p@localhost,db.example.com/x", false}, // the second host
		{"postgres://u:p@localhost/x?host=db.example.com", false},
		{"postgres://u:p@localhost.example.com/x", false},
		{"postgres://u:p@127.0.0.1.example.com/x", false},
		{"postgres://u:p@192.0.2.7/x", false},
		{"postgres://u:p@0.0.0.0/x", false},
		{"postgres://u:p@[::ffff:192.0.2.7]/x", false},
	}
	cleanPG(t)
	slog.SetDefault(slog.New(slog.DiscardHandler))
	for _, tt := range tests {
		t.Run(tt.dsn, func(t *testing.T) {
			_, err := poolConfig(withDSN(tt.dsn, false))
			if (err == nil) != tt.ok || err != nil && !strings.Contains(err.Error(), "verify-full") {
				t.Fatalf("err = %v, want ok = %v", err, tt.ok)
			}
			if _, err := poolConfig(withDSN(tt.dsn, true)); err != nil {
				t.Errorf("SHINKAI_DB_INSECURE: %v", err)
			}
		})
	}

	t.Run("host from the environment", func(t *testing.T) {
		t.Setenv("PGHOST", "db.example.com")
		if _, err := poolConfig(withDSN("user=u dbname=x", false)); err == nil {
			t.Error("a remote PGHOST was accepted")
		}
	})
}

func TestInsecureWarns(t *testing.T) {
	cleanPG(t)
	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	if _, err := poolConfig(withDSN("postgres://u:planted@db/x", true)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), "INSECURE") || strings.Contains(log.String(), "planted") {
		t.Errorf("log: %s", log.String())
	}
	log.Reset()
	if _, err := poolConfig(withDSN("postgres://u:p@localhost/x", true)); err != nil || log.Len() > 0 {
		t.Errorf("nothing to warn about: %v %s", err, log.String())
	}
}

func TestPoolConfig(t *testing.T) {
	cleanPG(t)
	c, err := poolConfig(withDSN("postgres://u:p@localhost/x?statement_timeout=5s", false))
	if err != nil {
		t.Fatal(err)
	}
	limitQueries(c)
	p := c.ConnConfig.RuntimeParams
	if c.MaxConns != 7 || c.ConnConfig.ConnectTimeout != 5*time.Second || p["statement_timeout"] != "5s" || p["idle_in_transaction_session_timeout"] != "30s" {
		t.Errorf("max %d, connect %s, params %v", c.MaxConns, c.ConnConfig.ConnectTimeout, p)
	}
	for _, dsn := range []string{"", "postgres://u:planted@localhost:port/x", "postgres://u:planted%zz@localhost/x", "planted"} {
		if _, err := poolConfig(withDSN(dsn, true)); err == nil || strings.Contains(err.Error(), "planted") {
			t.Errorf("a bad DSN must be refused without quoting it, got: %v", err)
		}
	}
}

func TestCommands(t *testing.T) {
	a := app(config.Config{}) // no database, no key
	tests := []struct {
		args  string
		wrong string
	}{
		{"db", "subcommand"},
		{"account", "subcommand"},
		{"db up", "DB_DSN"},
		{"db status", "DB_DSN"},
		{"account create", "--data"},
		{"account create --data [1]", "JSON object"},
		{"account create --data null", "JSON object"},
		{"account create --data {} --password planted", "unknown argument"},
		{"account verify --id 1 --field email", "UUID"},
		{"account verify --id 01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe", "--field"},
		{"account unlock", "--id"},
		{"serve planted", "unknown argument"},
		{"key --planted", "unknown argument"},
	}
	for _, tt := range tests {
		t.Run(tt.args, func(t *testing.T) {
			err := climd.Run(a, strings.Fields(tt.args))
			if err == nil || !strings.Contains(err.Error(), tt.wrong) || strings.Contains(err.Error(), "planted") {
				t.Errorf("err = %v, want %q", err, tt.wrong)
			}
		})
	}
}

func TestNewKey(t *testing.T) {
	a, b := newKey(), newKey()
	var c config.Config
	c.Shinkai.MasterKey = shinkai.Secret(a)
	if _, _, err := c.MasterKeys(); err != nil || a == b {
		t.Errorf("key: %v, repeated: %v", err, a == b)
	}
}

func TestReadPassword(t *testing.T) {
	tests := []struct {
		name, env, in, want string
	}{
		{"line", "", "kopi hitam tanpa gula\n", "kopi hitam tanpa gula"},
		{"windows line", "", "kopi hitam\r\n", "kopi hitam"},
		{"no line feed", "", "kopi", "kopi"},
		{"spaces stay", "", " kopi \n", " kopi "},
		{"env first", "teh", "kopi\n", "teh"},
		{"empty", "", "", ""},
		{"empty line", "", "\n", ""},
		{"two lines", "", "kopi\nhitam\n", ""},
		{"too long", "", strings.Repeat("a", 5000), ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := readPassword(tt.env, strings.NewReader(tt.in))
			if got != tt.want || (err == nil) != (tt.want != "") {
				t.Errorf("got %q, %v", got, err)
			}
		})
	}
}

func TestHTTP(t *testing.T) {
	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	var up atomic.Bool
	api := newAPI(config.Config{}, []string{"https://app.example.com"}, up.Load)
	api.Group("/v1").Add(xttp.Route{Method: "POST", Path: "/login", Handler: func(c fiber.Ctx) error { return c.JSON(len(c.Body())) }})

	do := func(method, path, body string, header ...string) *http.Response {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		for i := 0; i < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		res, err := api.App().Test(r)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if s := do("GET", "/livez", "").StatusCode; s != 200 {
		t.Errorf("livez = %d", s)
	}
	if s := do("GET", "/readyz", "").StatusCode; s != 503 {
		t.Errorf("readyz without a database = %d", s)
	}
	up.Store(true)
	if s := do("GET", "/readyz", "").StatusCode; s != 200 {
		t.Errorf("readyz = %d", s)
	}

	res := do("POST", "/v1/login", strings.Repeat("a", 16<<10+1), "X-Forwarded-For", "203.0.113.9") // the package refuses it, not the server
	if res.StatusCode != 200 || res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("X-Content-Type-Options") != "nosniff" ||
		!strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'none'") || res.Header.Get("Strict-Transport-Security") != "" {
		t.Errorf("status %d, headers %v", res.StatusCode, res.Header)
	}
	for _, path := range []string{"/docs", "/debug/pprof/", "/planted@example.com?token=planted"} {
		if s := do("GET", path, "").StatusCode; s != 404 {
			t.Errorf("%s = %d", path, s)
		}
	}
	for range 150 { // xttp's own limit would be 100 a second
		if s := do("POST", "/v1/login", "{}").StatusCode; s != 200 {
			t.Fatalf("login = %d", s)
		}
	}

	pre := []string{"Access-Control-Request-Method", "POST", "Access-Control-Request-Headers", "content-type,device-signature"}
	if h := do("OPTIONS", "/v1/login", "", append(pre, "Origin", "https://app.example.com")...).Header; h.Get("Access-Control-Allow-Origin") != "https://app.example.com" || h.Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("trusted website: %v", h)
	}
	if h := do("OPTIONS", "/v1/login", "", append(pre, "Origin", "https://evil.example.com")...).Header; h.Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("other website: %v", h)
	}

	if !strings.Contains(log.String(), `"route":"/v1/login"`) {
		t.Errorf("no access log: %s", log.String())
	}
	for _, private := range []string{"planted", "0.0.0.0", "203.0.113.9"} {
		if strings.Contains(log.String(), private) {
			t.Errorf("the log holds %q", private)
		}
	}
}

// Over TLS xttp would add HSTS with preload for the whole domain.
func TestTLS(t *testing.T) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	helper := httptest.NewTLSServer(nil) // only for its certificate
	defer helper.Close()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: helper.TLS.Certificates})
	if err != nil {
		t.Fatal(err)
	}
	app := newAPI(config.Config{}, nil, func() bool { return true }).App()
	go app.Listener(ln, fiber.ListenConfig{DisableStartupMessage: true})
	defer app.Shutdown()

	url := "https://" + ln.Addr().String()
	if err := checkHealth(t.Context(), url+"/livez"); err != nil {
		t.Error(err)
	}
	res, err := helper.Client().Get(url + "/none")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if h := res.Header.Get("Strict-Transport-Security"); res.StatusCode != 404 || h != "" {
		t.Errorf("status %d, HSTS %q", res.StatusCode, h)
	}
}

func TestInitLog(t *testing.T) {
	file := shinkai.LogSettings{Level: "error", Format: "text"}
	var env config.Config
	env.Log.Level, env.Log.Format = "warn", "json"
	tests := []struct {
		name string
		conf config.Config
		file shinkai.LogSettings
		want string // start of the line for a warning
	}{
		{"nothing set", config.Config{}, shinkai.LogSettings{}, "{"},
		{"file", config.Config{}, file, ""},
		{"environment wins", env, file, "{"},
	}
	for _, tt := range tests {
		var b bytes.Buffer
		if err := initLog(&b, tt.conf, tt.file); err != nil {
			t.Fatal(err)
		}
		slog.Warn("x")
		if (tt.want == "") != (b.Len() == 0) || !strings.HasPrefix(b.String(), tt.want) {
			t.Errorf("%s: %q", tt.name, b.String())
		}
	}
	if initLog(io.Discard, config.Config{}, shinkai.LogSettings{Level: "loud"}) == nil || initLog(io.Discard, config.Config{}, shinkai.LogSettings{Format: "xml"}) == nil {
		t.Error("a wrong setting was accepted")
	}
}

func TestRunBoth(t *testing.T) {
	broken := errors.New("broken")
	wait := func(ctx context.Context) error { <-ctx.Done(); return nil }
	fail := func(context.Context) error { return broken }
	tests := []struct {
		name           string
		worker, listen func(context.Context) error
		stop           bool
		want           string
	}{
		{"stopped", func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }, wait, true, ""},
		{"worker fails", fail, wait, false, "worker: broken"},
		{"worker ends", func(context.Context) error { return nil }, wait, false, "ended by itself"},
		{"port in use", wait, fail, false, "broken"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.stop {
				time.AfterFunc(20*time.Millisecond, cancel)
			}
			err := runBoth(ctx, tt.worker, tt.listen)
			if (err == nil) != (tt.want == "") || err != nil && !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestWatch(t *testing.T) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	var down atomic.Bool
	ready := watch(t.Context(), func(context.Context) error {
		if down.Load() {
			return errors.New("down")
		}
		return nil
	}, time.Millisecond)
	for _, want := range []bool{true, false, true} {
		down.Store(!want)
		for end := time.Now().Add(5 * time.Second); ready() != want; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("ready is not %v", want)
			}
		}
	}
}

func TestHealth(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
	if err := checkHealth(t.Context(), srv.URL); err != nil {
		t.Errorf("alive: %v", err)
	}
	status = http.StatusServiceUnavailable
	if checkHealth(t.Context(), srv.URL) == nil {
		t.Error("503 counts as healthy")
	}
	srv.Close()
	if checkHealth(t.Context(), srv.URL) == nil {
		t.Error("a closed port counts as healthy")
	}
}

// The example file must stay valid, also when the settings change.
func TestExampleSettings(t *testing.T) {
	var c config.Config
	c.Shinkai.File = filepath.Join("..", "shinkai.example.json")
	set, err := c.Settings()
	if err != nil {
		if strings.Contains(err.Error(), "not built") {
			t.Skip("ParseSettings is not built")
		}
		t.Fatal(err)
	}
	if set.ServiceName == "" {
		t.Error("the file was not read")
	}
}

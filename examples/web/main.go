// A login page in the browser: password, then PIN. No framework, nothing from other servers.
//
//	export DB_DSN=... SHINKAI_MASTER_KEY=...        # as for the service, see README.md
//	go run ./examples/web
//
// Then open http://localhost:8080 (not 127.0.0.1). Use Firefox or Chrome: Safari refuses secure cookies without https.
package main

import (
	"context"
	"embed"
	"encoding/base64"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/libgo/pkg/xttp"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

//go:embed index.html app.js shinkai.js style.css
var files embed.FS

// Only our own files, no inline script, no text that becomes HTML, no form that leaves without the script.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; " +
	"form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'"

// The first login asks for a new PIN. "confirm": "login" because this example has no mail server for a code.
const settings = `{
  "service_name": "Example",
  "login": { "options": [{ "steps": ["identifier_password", "pin"] }] },
  "methods": { "pin": { "min_length": 6, "max_length": 6, "throttle": {
    "delays": ["1s", "2m", "5m"], "new_logins": 2, "final": { "action": "wait", "wait": "24h" }, "reset_after": "24h" } } },
  "mfa": { "confirm": "login" }
}`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	key, err := base64.StdEncoding.DecodeString(os.Getenv("SHINKAI_MASTER_KEY"))
	if err != nil {
		log.Fatal("SHINKAI_MASTER_KEY is not base64")
	}
	set, err := shinkai.ParseSettings([]byte(settings))
	if err != nil {
		log.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, os.Getenv("DB_DSN"))
	if err != nil {
		log.Fatal(err)
	}
	sk, err := shinkai.New(ctx, shinkai.Config{Store: shinkai.PGX(pool), MasterKey: key, Settings: set})
	if err != nil {
		log.Fatal(err)
	}
	go func() { // cleans up
		if err := sk.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
	}()

	api := newAPI()
	sk.Mount(api.Group("/v1"))
	log.Print("open http://localhost:8080")
	if err := api.Run(ctx, "127.0.0.1:8080"); err != nil {
		log.Fatal(err)
	}
}

func newAPI() *xttp.API {
	api := xttp.New(xttp.Config{
		Info:         xttp.Info{Title: "Example", Version: "1.0.0"},
		HelmetPreset: xttp.HelmetStrict,
		Helmet:       helmet.Config{ContentSecurityPolicy: csp},
	})
	page := func(path, name, contentType string) {
		b, err := files.ReadFile(name)
		if err != nil {
			panic(err)
		}
		api.App().Get(path, func(c fiber.Ctx) error {
			c.Set(fiber.HeaderContentType, contentType+"; charset=utf-8")
			return c.Send(b)
		})
	}
	page("/", "index.html", "text/html")
	page("/app.js", "app.js", "text/javascript")
	page("/shinkai.js", "shinkai.js", "text/javascript")
	page("/style.css", "style.css", "text/css")
	return api
}

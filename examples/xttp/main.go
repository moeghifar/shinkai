// Shinkai inside an xttp server: all login routes, and two pages of your own that need a session.
//
//	export DB_DSN=... SHINKAI_MASTER_KEY=...        # as for the service, see README.md
//	go run ./examples/xttp
//	go run ./examples/client -identifier budi@example.com
//
// GET /me needs a session, GET /salary also a second step (AAL2).
package main

import (
	"context"
	"encoding/base64"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/libgo/pkg/xttp"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	key, err := base64.StdEncoding.DecodeString(os.Getenv("SHINKAI_MASTER_KEY"))
	if err != nil {
		log.Fatal("SHINKAI_MASTER_KEY is not base64")
	}
	pool, err := pgxpool.New(ctx, os.Getenv("DB_DSN"))
	if err != nil {
		log.Fatal(err)
	}
	sk, err := shinkai.New(ctx, shinkai.Config{Store: shinkai.PGX(pool), MasterKey: key}) // default settings: email and password
	if err != nil {
		log.Fatal(err)
	}
	go func() { // sends codes and cleans up
		if err := sk.Run(ctx); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
	}()

	api := xttp.New(xttp.Config{Info: xttp.Info{Title: "Example", Version: "1.0.0"}, HelmetPreset: xttp.HelmetStrict})
	sk.Mount(api.Group("/v1"))
	api.Add(
		xttp.Route{Method: fiber.MethodGet, Path: "/me", Middlewares: []fiber.Handler{sk.RequireSession()}, Handler: me},
		xttp.Route{Method: fiber.MethodGet, Path: "/salary", Middlewares: []fiber.Handler{sk.RequireSession(shinkai.WithAAL(2))}, Handler: salary},
	)
	if err := api.Run(ctx, "127.0.0.1:8080"); err != nil {
		log.Fatal(err)
	}
}

func me(c fiber.Ctx) error {
	who, ok := shinkai.SessionFrom(c)
	if !ok {
		return fiber.ErrUnauthorized
	}
	return c.JSON(who)
}

// RequireSession says who the person is. What they may see is your decision, for example by who.AccountID.
func salary(c fiber.Ctx) error { return c.JSON(fiber.Map{"salary": "a lot"}) }

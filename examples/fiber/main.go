// Shinkai in a plain Fiber app, with your own paths. Here they are Indonesian.
//
//	export DB_DSN=... SHINKAI_MASTER_KEY=...        # as for the service, see README.md
//	go run ./examples/fiber
//	curl http://localhost:8080/masuk/pilihan
//
// The paths change, the signed text does not: a device still signs shinkai/v1/login, shinkai/v1/login/step and so on.
package main

import (
	"context"
	"encoding/base64"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jackc/pgx/v5/pgxpool"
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

	app := fiber.New(fiber.Config{
		BodyLimit:    17 << 10, // Shinkai needs at most 16 KiB
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  2 * time.Minute,
	})
	app.Get("/masuk/pilihan", sk.OptionsHandler())
	app.Post("/masuk", sk.LoginHandler())
	app.Post("/masuk/kode", sk.ChallengeHandler())
	app.Post("/masuk/langkah", sk.StepHandler())
	app.Post("/masuk/pasang", sk.SetupHandler())
	app.Get("/sesi", sk.SessionHandler())

	app.Get("/profil", sk.RequireSession(), func(c fiber.Ctx) error {
		who, ok := shinkai.SessionFrom(c)
		if !ok {
			return fiber.ErrUnauthorized
		}
		return c.JSON(fiber.Map{"akun": who.AccountID})
	})
	if err := app.Listen("127.0.0.1:8080", fiber.ListenConfig{GracefulContext: ctx}); err != nil {
		log.Fatal(err)
	}
}

// Login without HTTP: your own Go code calls the usecase. The rules are the same.
//
//	export DB_DSN=... SHINKAI_MASTER_KEY=...        # as for the service, see README.md
//	SHINKAI_PASSWORD=... go run ./examples/direct budi@example.com
//
// A real caller gets the signed device fields from the app of the person. Here we play the device too.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatal("usage: direct <email>")
	}
	if err := run(context.Background(), os.Args[1], os.Getenv("SHINKAI_PASSWORD")); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, email, password string) error {
	key, err := base64.StdEncoding.DecodeString(os.Getenv("SHINKAI_MASTER_KEY"))
	if err != nil {
		return fmt.Errorf("SHINKAI_MASTER_KEY is not base64")
	}
	pool, err := pgxpool.New(ctx, os.Getenv("DB_DSN"))
	if err != nil {
		return err
	}
	defer pool.Close()
	sk, err := shinkai.New(ctx, shinkai.Config{Store: shinkai.PGX(pool), MasterKey: key}) // default settings: email and password
	if err != nil {
		return err
	}

	dev, err := device.New()
	if err != nil {
		return err
	}
	// A real app gets body and signature from the phone or browser and passes them on unchanged.
	body, err := json.Marshal(shinkai.LoginInput{
		Method:     shinkai.MethodPassword,
		Identifier: email,
		Password:   shinkai.Secret(password),
		Device:     shinkai.Device(dev.FirstStep("mobile", time.Now())),
	})
	if err != nil {
		return err
	}
	res, err := sk.Login.Start(ctx, shinkai.SignedCall{
		IP:        "127.0.0.1", // the IP of the person, needed for the limits
		Body:      body,
		Signature: dev.SignCall("shinkai/v1/login", body),
	})
	switch {
	case shinkai.IsCode(err, shinkai.CodeInvalid):
		return fmt.Errorf("wrong email or password")
	case err != nil:
		return err
	case res.Missing != nil: // not signed in: go on with sk.Login.Challenge, Step or Setup
		return fmt.Errorf("not signed in yet, next: %s %v", res.Missing.Next.Action, res.Missing.Next.Methods)
	case res.SignedIn == nil:
		return fmt.Errorf("not signed in")
	}

	// You deliver the tokens yourself. Later, check the access token with every request.
	who, err := sk.Session.Check(ctx, string(res.SignedIn.AccessToken))
	if err != nil {
		return err
	}
	fmt.Printf("account %s is signed in until %s\n", who.AccountID, who.ExpiresAt.Format(time.RFC3339))
	return nil
}

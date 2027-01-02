# Implementation: from nothing to a protected page

Two ways to use Shinkai. The rules, the calls and the tables are the same.

| | As a package | As a service |
|---|---|---|
| You have | a Go program | any language |
| You do | import `pkg`, mount the routes | run one binary beside your app |
| Your app asks who is signed in | with a function call | with `GET /v1/session` |
| Your pages are protected by | `RequireSession` | your own check of that answer |

- [1. Prepare](#1-prepare)
- [2. As a package](#2-as-a-package)
- [3. As a service](#3-as-a-service)
- [4. Make accounts](#4-make-accounts)
- [5. The client](#5-the-client)
- [6. Choose the login steps](#6-choose-the-login-steps)
- [Before you show it to others](#before-you-show-it-to-others)

To look first, start the [demo](../README.md#try-it-with-docker): service, database, mailbox and authenticator.

## 1. Prepare

- **PostgreSQL 18.** Two users: one that may create tables, for the setup; one that only reads and writes rows, for running.
- **A master key:** `openssl rand -base64 32`. It belongs in your secret manager, never in the database or in git. If you lose it, all logins are lost.
- **A config file**, if email and password are not enough. Every setting is in [Configuration](architecture/configuration.md).

## 2. As a package

```sh
go get github.com/moeghifar/shinkai
```

```go
import shinkai "github.com/moeghifar/shinkai/pkg"

err := shinkai.Migrate(ctx, pool) // installs or updates the tables: once per release, before the first start

settings, err := shinkai.ParseSettings(file) // leave it out for email and password
sk, err := shinkai.New(ctx, shinkai.Config{
	Store:     shinkai.PGX(pool),
	MasterKey: key, // the 32 bytes, decoded
	Settings:  settings,
})
go sk.Run(ctx) // sends codes and notices, and cleans up. Without it no mail leaves
```

Then the routes. Take what fits your server:

| You use | Do this | Complete program |
|---|---|---|
| xttp | `sk.Mount(api.Group("/v1"))` | [examples/xttp](../examples/xttp/main.go) |
| Fiber | `LoginHandler`, `StepHandler`, `ChallengeHandler`, `SetupHandler`, `OptionsHandler`, `SessionHandler`, `RefreshHandler`, `LogoutHandler`, `LogoutAllHandler`, on your own paths | [examples/fiber](../examples/fiber/main.go) |
| no HTTP, or another framework | `sk.Login.Start`, `Step`, `Challenge`, `Setup` and `sk.Session.Check`, `Refresh`, `End`, `EndAll`, `List` | [examples/direct](../examples/direct/main.go) |

A protected page:

```go
app.Get("/me", sk.RequireSession(), func(c fiber.Ctx) error {
	who, ok := shinkai.SessionFrom(c)
	if !ok {
		return fiber.ErrUnauthorized
	}
	return c.JSON(who)
})
app.Get("/salary", sk.RequireSession(shinkai.WithAAL(2)), salary) // also needs a second step
```

**Why `RequireSession` and not your own check:** with the cookie it also refuses changes from a foreign website, and with `WithAAL(2)` a second step that is too old.

**What a check costs:** one query. Equal checks at the same moment share it, and an optional cache removes most of them, see [Performance](performance.md).

## 3. As a service

```sh
export DB_DSN='postgres://shinkai@db.example.com/shinkai?sslmode=verify-full'
export SHINKAI_MASTER_KEY=...              # from your secret manager
export SHINKAI_CONFIG=/etc/shinkai/shinkai.json
shinkai db up                              # installs or updates the tables: once per release, with the user that may create tables
shinkai serve
```

Your app passes on what the person sent, and trusts only a 200:

```sh
curl https://login.example.com/v1/session -H "Authorization: Bearer $TOKEN"
```

Every other answer means: not signed in. All variables and commands are in the [README](../README.md#run-it-as-a-service).

## 4. Make accounts

There is no signup call yet. Your own signup page makes the account after it has proven the address:

```go
id, err := sk.Account.Create(ctx, map[string]any{"email": "budi@example.com"},
	shinkai.WithVerified("email"), shinkai.WithPassword(password))
```

**Only pass `WithVerified` for an address you have proven.** Shinkai logs people in by proven addresses only. Your code must also check who may call these functions: they ask nobody.

## 5. The client

The client signs every login call with a key that it makes itself. The server says after each answer what comes next, so one loop covers every config:

1. Send the first step. 200: signed in. 202: read `next`.
2. `next.action` is `verify`: ask for one of `next.methods`, send it to `/v1/login/step`. For a code by message, ask `/v1/login/challenge` first if `sent` is not true.
3. `next.action` is `setup`: the person has to add a method. A new PIN goes straight to `/v1/login/step`. For an authenticator, call `/v1/login/setup` first, show the QR code, then send the code to `/v1/login/step`.
4. Repeat with the new ticket until 200.
5. Signed in: before the access token ends, after 1 hour, call `/v1/session/refresh`, signed by the same key, and keep the new tokens. To sign out, call `/v1/logout`. See [Session](modules/session/README.md#refresh) and [Logout](modules/logout/README.md).

| You build | Use |
|---|---|
| a web page | `shinkai.js` and the [frontend guide](https://github.com/moeghifar/shinkai-web/blob/main/docs/frontend.md) in Shinkai Web |
| a mobile app or another client | [examples/client](../examples/client/main.go), and the signing in [device.go](../examples/client/device/device.go) |

Every state with its call: [Using the API](usage.md). Every call as it really ran: [Recorded flows](flows.md).

## 6. Choose the login steps

| You want | `login.options` |
|---|---|
| password only | `[{ "steps": ["identifier_password"] }]` |
| password, then a PIN, and an authenticator for everybody | `[{ "steps": ["identifier_password", "pin"], "mfa": "required" }]` |
| a code by email, and an authenticator for everybody | `[{ "steps": ["email_otp"], "mfa": "required" }]` |
| password, then a code by email | `[{ "steps": ["identifier_password", "email_otp"] }]` |

Codes and notices need `delivery.email`. A complete file that works: [examples/demo/shinkai.json](../examples/demo/shinkai.json). A config that asks for something that isn't built stops the start with a clear message.

## Before you show it to others

- [ ] Only made-up people. Shinkai is [not ready for real users](next-release.md#release-gate)
- [ ] The master key comes from a secret manager and has a copy in another place
- [ ] HTTPS in front, and `trusted_proxies` names your proxy. Otherwise everybody shares one IP address and its limits
- [ ] The database is reached with `sslmode=verify-full`, by a user that can't change tables
- [ ] The warnings at the start are read. Each one names a setting that is weaker than it should be
- [ ] The [known risks](review.md#what-stays-a-risk) are acceptable for you

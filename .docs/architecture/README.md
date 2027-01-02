# Architecture

This page explains what Shinkai is for, how the code is organised, and why. The other pages in this folder hold the rules that every module shares.

- [Objectives](#objectives)
- [Scope](#scope)
- [Technology](#technology)
- [The concept](#the-concept)
- [Code structure](#code-structure)
- [Standalone service](#standalone-service)
- [Decisions and reasons](#decisions-and-reasons)
- [Build order](#build-order)

## Objectives

| # | Objective | How the design meets it |
|---|---|---|
| 1 | **Easy to import.** One package, one name | `import shinkai "github.com/moeghifar/shinkai/pkg"`, then `shinkai.New(...)` |
| 2 | **Fits Fiber, xttp and plain Go calls** | the same login works through all three |
| 3 | **Secure without setup** | every security feature has a safe default |
| 4 | **Adjustable** | login ways, limits, texts and sending are set in one JSON file |
| 5 | **Reveals nothing by default** | unknown addresses get the same answers, waits and work as known ones |
| 6 | **A stolen database is not enough** | personal data and password hashes are encrypted, tokens are stored as hashes, and codes are not stored at all |
| 7 | **Few moving parts** | PostgreSQL is the only service it needs. No Redis |
| 8 | **Wrong tries of others can't lock you out of your own phone** | devices you used before have their own counts |

## Scope

**First build: login**
- every way to log in on the [login page](../modules/login/README.md), with PIN and MFA
- codes and security notices by email; codes also by SMS and WhatsApp
- creating, checking, refreshing and ending sessions

Passkey, device lock and OIDC belong to it but aren't built yet: a config that names them is refused.

**Built directly after:** refresh, logout and sign out everywhere. What comes before anything goes live is in [Next release](../next-release.md).

**Later:** signup, forgotten password, profile, changing MFA while signed in, PIN inside the app, more admin commands than `account create`, `verify` and `unlock`, roles.

**Not planned:** being an OpenID Connect provider (that is Ory Hydra's job), gRPC in this version, Redis, other databases, AAL3.

## Technology

| Need | Choice | Version |
|---|---|---|
| Language | Go | 1.27.5 |
| Database | PostgreSQL, nothing else. No Redis | 18 |
| Database access | `jackc/pgx/v5`; Bun later, as an optional package | 5.14.1 |
| HTTP | `gofiber/fiber/v3` through `moeghifar/libgo` (`xttp`, `xerr`, `envy`, `climd`) | 3.8.0, 0.6.5 |
| Encryption | `moeghifar/mainecoon` | 0.2.4 |
| Password hashes, signatures, HMAC | Go's `crypto/*`; `golang.org/x/crypto` for scrypt, Argon2id and bcrypt | Go, 0.62.0 |
| Ids | `google/uuid` | 1.6.0 |
| Counters in memory, and sessions if you turn on the [session cache](../modules/session/README.md#session-cache). Nothing of the login is cached | `maypok86/otter/v2` | 2.4.0 |
| One query for equal reads at the same time | `golang.org/x/sync` | 0.25.0 |
| Identity check | `santhosh-tekuri/jsonschema/v6` | 6.0.3 |
| OIDC client, not built yet | `coreos/go-oidc/v3`, `golang.org/x/oauth2` | 3.22.0, 0.38.0 |
| Passkeys, not built yet | `go-webauthn/webauthn` | 0.18.2 |
| Text, languages | `golang.org/x/text` | 0.45.0 |
| Mail | Go's `net/smtp`, `html/template`, `text/template` | Go |

We don't write our own encryption, OIDC checks or passkey checks.

## The concept

One idea carries the design: **every rule lives in a usecase, and there are several thin ways to reach it.** No matter how a login arrives, it goes through the same checks.

```mermaid
flowchart LR
    X["xttp<br/>sk.Mount"] --> H[handler]
    F["Fiber<br/>sk.LoginHandler"] --> H
    H --> U["usecase<br/>sk.Login"]
    D["your Go code"] --> U
    U --> L["request limits<br/>in memory"]
    U --> S["Store interface"]
    S --> P["pgx, the default"]
    S -.-> B["Bun, optional,<br/>not built yet"]
    P --> DB[(PostgreSQL)]
    B -.-> DB
    W["worker<br/>sk.Run"] --> DB
    W --> M["mail, SMS,<br/>WhatsApp"]
```

| Layer | Does | Never contains |
|---|---|---|
| handler | reads the request, checks which website it comes from, writes the answer | login rules |
| usecase | every rule | HTTP, SQL |
| store | SQL | readable personal data |

- A rule in a handler could be missed by someone who calls the usecase directly. Rules in the usecase always apply.
- The usecase encrypts and hashes before it calls the store. So no store ever sees a readable email or password.

**Three ways to use it**
```go
sk, err := shinkai.New(ctx, shinkai.Config{
	Store:     shinkai.PGX(pool),
	MasterKey: masterKey, // 32 random bytes
	Settings:  settings,  // from shinkai.ParseSettings(file)
	Senders:   senders,   // secrets come from your environment
	OnEvent:   audit,     // optional
})
sk.Mount(api.Group("/v1"))               // 1. xttp: all routes
app.Post("/masuk", sk.LoginHandler())    // 2. Fiber: your own paths
res, err := sk.Login.Start(ctx, call)    // 3. direct call, also Challenge, Step, Setup, and sk.Session
go sk.Run(ctx)                           // sends the codes and cleans up
```

A direct call must pass the client's IP. It sets `Web` to true only for a browser whose `Origin` it has checked. It delivers the tokens itself.

## Code structure

```
main.go                    reads the environment, starts cmd
cmd/  config/              standalone service, uses pkg/ like everyone else
pkg/                       package shinkai: the only import
  shinkai.go  types.go     New, the public types
  settings.go  errors.go  event.go  i18n.go  json.go
  login.go  login_step.go  Start, Challenge, Step, Setup
  login_need.go            what is still missing: one function, no database
  session.go  account.go
  attempts.go  limiter.go  counts in PostgreSQL and in memory
  password.go  mfa.go      hashing, rules for passwords and PINs; authenticator and recovery codes
  passwords_common.txt     common passwords that are refused
  otp.go  notice.go  messenger.go  sender_smtp.go  sender_api.go  templates/
  identity.go  protect.go  login fields; keys and encryption
  http.go  http_guard.go   Mount, Fiber handlers, RequireSession
  cache.go                 equal reads share one query; the session cache
  store.go  store_pgx.go  migrate.go  shinkai_bootstrap.sql  updates/
examples/                  xttp, fiber, direct, command line client
test/                      the running service: every flow, load, many accounts, attacks
```

- **One package.** Importers learn one name. File names may still change while building, and so may the `Store` interface before version 1.0.
- **Bun is the only exception, later.** It gets its own package, so a project that doesn't import it gets no trace of Bun.

**Style**
- Plain structs in and out, `ctx` first. Fiber and xttp types appear only in `Mount`, the handlers, `RequireSession` and `SessionFrom`; pgx types only in `PGX` and `Migrate`.
- SQL is fixed text with parameters only.
- A failure always means "not signed in". No default case grants access.
- Secrets have a type that prints `[redacted]`.
- Every rule has a test. `login_need.go` also gets a random test ([Tests](../review.md#tests)).

## Standalone service

It uses the package like everyone else, without private shortcuts. It reads the config file, takes secrets from the environment, sends the messages and cleans up every hour.

- It refuses a database on another machine without `sslmode=verify-full`. `SHINKAI_DB_INSECURE=true` allows it with a warning, only for a private Docker network on one machine.
- It ends a database statement, or a transaction that does nothing, after 30 seconds, unless `DB_DSN` sets other limits.
- Give it a database user that can only read and write rows. Use a different user to create the tables.

## Decisions and reasons

| Decision | Reason | Alternative we did not choose |
|---|---|---|
| One package for everything | one import, one name to learn | a package per layer: more work for importers |
| PostgreSQL only | one database to support, test and secure | a generic SQL layer: counts and queues rely on PostgreSQL |
| pgx by default, Bun optional | pgx sends values separately from the SQL | Bun for everyone: a dependency most projects don't need |
| No Redis | one service less to run and protect | shared counters in Redis |
| Only 200 means signed in | an app can't mistake a half-finished login for a complete one | 200 with a "needs MFA" flag |
| The server decides the next step | a client can't skip or swap steps | the client says which step it does |
| One row per running login | every step works once; passkey answers and OIDC `state` will too | an encrypted ticket that isn't stored: could be used twice |
| Random tokens, checked in the database | a session can be ended at once, or within `cache.session_ttl` on other servers | JWT: no lookup, but hard to withdraw |
| An ended session is deleted | nothing is left that could work again, and an ended token looks like an unknown one | a row that is marked as ended |
| A new status ends the sessions in the database, by a trigger | it also holds for a status that is set with SQL, and nothing comes back when a suspension ends | a rule in the Go code only |
| Refresh token bound to a device key | a stolen refresh token alone is useless | refresh token only |
| PBKDF2 by default | NIST-approved, needs almost no memory | Argon2id is only read, for imported users. bcrypt reads only 72 bytes |
| Password hashes are encrypted | the key can be changed without new passwords | an HMAC with the key: a change needs every password again |
| Codes are calculated, not stored | a stolen database has no codes, not even a hash of one | a stored hash: 6 digits can be tried out quickly |
| One sending place per address | a flood of requests can't fill a queue | a list of messages |
| `same_email: "refuse"` by default (OIDC isn't built yet) | a provider can't open an existing account | joining by itself: more convenient, more trust in the provider |
| Required MFA is set up inside the first login | no signed-in state without it, except in the grace period for older accounts | a session that may only add MFA |
| Reasons are hidden by default | nobody can find out who has an account | exact errors, available with `show` for internal tools |

## Build order

Steps 1 to 6 and 9 are built. Steps 7 and 8 are not.

| # | Build | Done when |
|---|---|---|
| 1 | config, keys, schema, `Migrate` | every bad config is refused with the name of the setting |
| 2 | `login_need.go` | the random test of [Tests](../review.md#tests) passes |
| 3 | password login, counts, session create and check | unknown and known addresses can't be told apart |
| 4 | tickets, steps, PIN | 40 requests at once give one step and one session |
| 5 | codes, notices, queue, SMTP, API sender, templates | 30 requests at once send one mail; 30 events at once send one notice; a change that is rolled back sends none |
| 6 | authenticator, recovery codes, setup | RFC examples pass, no code works twice |
| 7 | OIDC | a fake provider with wrong tokens is refused in every case |
| 8 | passkey, device lock | tested with real browsers and phones |
| 9 | HTTP, standalone service, OpenAPI | the security tests of [Tests](../review.md#tests) pass over HTTP |

- **A step is done only when its security tests pass too.** They are written before the code.
- After steps 1 to 4 there is a usable login.

# Architecture

This page explains what Shinkai is for, how the code will be organised, and why. The other pages in this folder hold the rules that every module shares.

- [Objectives](#objectives)
- [Scope](#scope)
- [Technology](#technology)
- [The concept](#the-concept)
- [Code structure](#code-structure)
- [Public interfaces](#public-interfaces)
- [Naming](#naming)
- [Standalone service](#standalone-service)
- [Decisions and reasons](#decisions-and-reasons)
- [Known trade-offs](#known-trade-offs)
- [Build order](#build-order)

## Objectives

| # | Objective | How the design meets it |
|---|---|---|
| 1 | **Easy to import.** One package, one name | `import shinkai "github.com/moeghifar/shinkai/pkg"`, then `shinkai.New(...)` |
| 2 | **Fits Fiber, xttp and plain Go calls** | The same login works through all three. There are no ready-made handlers for `net/http` |
| 3 | **Secure without setup** | Every security feature has a safe default. Only a database and a key are required |
| 4 | **Adjustable** | Config first. Many settings can be changed again for one mount, handler or call |
| 5 | **Reveals nothing by default** | Unknown emails get the same answers as known ones. [One indirect sign remains](security.md#what-is-hidden) |
| 6 | **A stolen database is not enough** | Personal data is encrypted, search values are hashed with a key, and password hashes are encrypted too |
| 7 | **Few moving parts** | PostgreSQL is the only service it needs. No Redis |
| 8 | **Repeatable security testing** | Each feature comes with tests that can run again after every change |

## Scope

**In version 1**
- Login with email and password, session check, logout.
- From Go also: create, read, disable, unban and delete accounts, change passwords, change the secret key, clean up old data.
- Use as a package or as a standalone service.

**Not in version 1**
- Pages for signup and password reset
- Two-factor login and passkeys
- Login by phone number or username. The tables are already prepared for them
- OpenID Connect through Hydra, and gRPC
- Redis, or any database other than PostgreSQL

## Technology

| Need | Choice |
|---|---|
| Language | Go 1.27.5 |
| Database | PostgreSQL 18 |
| Database access | pgx v5.13.0 by default; Bun v1.3.0 as an optional package |
| HTTP | Fiber v3.8.0 and libgo v0.6.4 (`xttp`, `xerr`, `envy`, `climd`) |
| Cryptography | mainecoon v0.2.4 |
| Cache and request counters | otter/v2 v2.4.0 |
| Text normalisation | golang.org/x/text v0.45.0 |

## The concept

One idea carries the whole design: **every rule lives in a usecase, and there are several thin ways to reach it.** No matter how a login arrives, it goes through the same checks.

```mermaid
flowchart LR
    X["xttp<br/>sk.Mount"] --> H[handler]
    F["Fiber<br/>sk.LoginHandler"] --> H
    H --> U["usecase<br/>sk.Login.Do"]
    D["your Go code"] --> U
    U --> L["request limiter<br/>in memory"]
    U --> C["cache<br/>1 second"]
    C --> S["Store interface"]
    S --> P["pgx, the default"]
    S --> B["Bun, optional"]
    P --> DB[(PostgreSQL)]
    B --> DB
```

### Layers

Each layer has one job. The last column keeps the boundaries clear.

| Layer | Its one job | Never contains |
|---|---|---|
| handler | read the request, call the usecase, write the reply | rules about who may log in |
| usecase | every rule: format, limits, hashing, what is hidden | HTTP or SQL |
| store | SQL only, on data that is already hashed and encrypted | readable personal data |

**Why this split?**
- A rule in a handler could be missed by someone who calls the usecase directly. Rules in the usecase always apply.
- The usecase encrypts and hashes before it calls the store. So neither pgx nor Bun, nor a store you write yourself, ever sees a readable email or password.
- Handlers and stores stay small enough to read in one go.

### Three ways to call it

| | xttp | Fiber | Direct |
|---|---|---|---|
| Login | `sk.Mount(api.Group("/v1"))` | `sk.LoginHandler()` | `sk.Login.Do(ctx, in)` |
| Paths | `/login`, `/session`, `/logout` under your group | you choose | none |
| Cookie or token | done for you | done for you | you do it |
| Client IP | done for you | done for you | you pass it |
| Limits, hashing, hiding | yes | yes | yes |

- **xttp** is the least work: one line adds all three routes and documents them in xttp's OpenAPI output.
- **Fiber** lets you choose the paths. Errors look the same as with xttp, and your app's own error handler is not involved.
- **Direct** gives full freedom, for example for gRPC or a command. In return, you deliver the token to the client yourself.

The [login module](../modules/login/README.md#go-usage) shows all three in full.

## Code structure

```
pkg/                      package shinkai: everything a project needs
  shinkai.go              New
  config.go  options.go   settings, defaults, overrides
  errors.go  event.go     codes, texts, what is shown or logged
  login.go  session.go    the usecases
  account.go
  password.go             password rules and hashing
  protect.go              encryption and lookup hashes
  limiter.go              request limit
  http.go                 Mount, handlers, RequireSession
  store.go  store_pgx.go  the Store interface and its pgx version
  cache.go                the cache in front of the store
  migrate.go              Migrate
  shinkai_bootstrap.sql   the schema
  bun/                    package shinkaibun: only for projects that use Bun

main.go  cmd/  config/  infra/  lib/    standalone service, from the mariana template
```

- **One package.** Importers learn one name. The exact file names may still change while building.
- **Bun is the only exception.** It has its own package, so a project that doesn't import it gets no trace of Bun, not even in `go.sum`.
- **The standalone service uses the package like everyone else.** It has no private shortcuts, so it also proves that the package is complete.

## Public interfaces

```go
type Login interface {
	Do(ctx context.Context, in LoginInput, opts ...Option) (LoginResult, error)
}

type Session interface {
	Check(ctx context.Context, token string, opts ...Option) (SessionInfo, error)
	Logout(ctx context.Context, token string) error
	Purge(ctx context.Context) (int64, error)
}

type Account interface { // Go only, no HTTP route in v1
	Create(ctx context.Context, in AccountInput) (AccountInfo, error)
	Get(ctx context.Context, id uuid.UUID) (AccountInfo, error)
	SetPassword(ctx context.Context, id uuid.UUID, password string) error
	SetStatus(ctx context.Context, id uuid.UUID, status Status) error
	Unban(ctx context.Context, id uuid.UUID) error
	Delete(ctx context.Context, id uuid.UUID) error
	Rekey(ctx context.Context) (RekeyResult, error)
}

// Limiter counts requests. Provide your own to share the count between servers.
type Limiter interface {
	// Take counts one try. A positive retryAfter means the limit is already used up.
	Take(ctx context.Context, key string, max int, per time.Duration) (retryAfter time.Duration, err error)
}
```

They are reached as `sk.Login`, `sk.Session` and `sk.Account`. `Store` is an interface too, so another database layer can be added without touching the usecases.

```go
type LoginInput struct{ Email, Password, IP, UserAgent string }

type LoginResult struct {
	AccountID uuid.UUID
	Token     string
	ExpiresAt time.Time
}

type SessionInfo struct {
	ID, AccountID        uuid.UUID
	CreatedAt, ExpiresAt time.Time
}

type AccountInput struct{ Email, Password string }

type AccountInfo struct {
	ID        uuid.UUID
	Email     string
	Status    Status // shinkai.Active or shinkai.Disabled
	CreatedAt time.Time
}

type RekeyResult struct {
	Changed   int64
	Failed    int64 // rows no configured key can open; left as they were
	Remaining int64 // rows that still name another key
}
```

## Naming

| Thing | Rule | Example |
|---|---|---|
| Usecase | group, then verb | `sk.Session.Check` |
| Input | `ctx` first, one input, options last | `Do(ctx, in, opts...)` |
| Option | starts with `With` | `WithTTL(...)` |
| Error code | `AREA-REASON` | `LOGIN-INVALID` |
| Table, index, constraint | starts with `shinkai_` | `shinkai_sessions` |

Inputs and outputs are plain structs. They never contain Fiber, pgx or Bun types.

## Standalone service

Based on the mariana template. It reads its config from the environment names in [Configuration](configuration.md).

| Command | Does |
|---|---|
| `shinkai key generate` | prints a new random key, once |
| `shinkai db up` | [creates the tables](database.md#creating-the-tables) |
| `shinkai account create` | [creates an account](../modules/account/README.md#create) |
| `shinkai account unban` | [ends a ban](../modules/account/README.md#unban) |
| `shinkai serve --http` | starts the HTTP API and [cleans up](../modules/session/README.md#cleaning-up) every hour |

- It refuses a database on another machine without `sslmode=verify-full`.
- Give the service a database user that can only read and write rows in the four tables. Use a different user for `db up`.

## Decisions and reasons

| Decision | Reason | Alternative we did not choose |
|---|---|---|
| One package for everything | One import, one name to learn | A package per layer: tidier inside, more work for importers |
| PostgreSQL only | One database to support, test and secure | A generic SQL layer: the bans and key changes rely on PostgreSQL features |
| pgx by default, Bun optional | pgx sends values separately from the SQL. Bun is for projects that already use it | Bun for everyone: adds a dependency most projects don't need |
| No Redis | One service less to run and protect | Shared counters in Redis. You can add them with your own `Limiter` |
| A 1-second cache on repeated reads | Checking a session is the most frequent action. From the cache it took 0.24 instead of 39 microseconds | No cache: simpler, but every page view asks the database |
| Sessions stored in the database | They can be ended at any time | Self-contained tokens (JWT): no lookup, but hard to withdraw |
| PBKDF2 by default | NIST-approved, needs almost no memory | scrypt resists GPUs better and is available by config. Argon2id is deliberately not offered. bcrypt reads only 72 bytes |
| Password hashes are **encrypted** with the key | The key can be changed without anyone resetting a password | An HMAC with the key (a "pepper"): changing it needs every user's password again |
| Emails stored twice: a keyed hash and an encrypted copy | The hash finds the account, the copy makes the email readable again | Plain text: searchable in part, but exposed in every leak |
| Bans stored in PostgreSQL | They survive a restart and count over all servers | In memory: faster, but an attacker could wait for a restart or switch servers |
| Long ban is 1 day, permanent by config | Someone who only knows an email can't lock its owner out forever | Permanent by default: closer to NIST, but easy to abuse |
| Reasons hidden by default | Prevents finding out who has an account | Exact errors by default. Available with `Show` for internal tools |

## Known trade-offs

We accept these on purpose. Please challenge them in the review.

| # | Trade-off | Details |
|---|---|---|
| 1 | After a logout, other servers may accept the session for up to 1 second | [Cache](database.md#cache) |
| 2 | Someone who knows an email can block that person's login for as long as they keep trying. After the first 60 failures, 10 requests a day are enough | [Bans](../modules/login/README.md#failed-logins-and-bans) |
| 3 | The default bans don't fully meet NIST's limit of 100 failures. A permanent ban does | [Bans](../modules/login/README.md#failed-logins-and-bans) |
| 4 | The request limit per IP is counted per server | [Request limit](security.md#request-limit) |
| 5 | Emails can only be searched by the full address, and v1 has no function for it yet | [Design review](../review.md#proposed-changes) |
| 6 | If the database **and** the key are stolen, PBKDF2 is easier to attack with GPUs than scrypt | [Passwords](security.md#passwords) |
| 7 | If every copy of the key is lost, all logins are lost | [Secret key](security.md#the-secret-key) |
| 8 | A ban that starts between `Rekey` and removing the old key is lost | [Rekey](../modules/account/README.md#rekey) |
| 9 | Everyone who imports the package also compiles Fiber and libgo | [Design review](../review.md#decide-before-coding) |

## Build order

1. Keys, encryption, and types that hide secrets
2. Schema, pgx store, and store tests that both stores will share
3. Cache and limits
4. Passwords and accounts
5. Login, session and logout usecases
6. HTTP handlers and xttp, checked against `openapi.yaml`
7. Key change and clean-up
8. Bun package
9. Standalone service
10. Security tests: a quick run, then a deep run before the first release

Every step includes the acceptance tests of its module. A step is done when they pass.

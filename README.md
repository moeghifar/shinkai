<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/moeghifar/shinkai-web/main/docs/logo/shinkai-lockup-dark.svg">
  <img src="https://raw.githubusercontent.com/moeghifar/shinkai-web/main/docs/logo/shinkai-lockup-light.svg" alt="Shinkai" width="360">
</picture>

# Shinkai

**A login you can read, change and own.** Shinkai is a login service written in Go. Import it as a package, or run it as one small binary. It needs PostgreSQL 18 and nothing else.

You say in one JSON file how people log in: password, code by message, PIN, authenticator app, in the order you want. The server then leads every app through it, one step at a time.

> **Not ready for real users yet.** Login, refresh and logout work, but a forgotten password and account control come next, and nobody outside has tested it. Try it with made-up data.

This repository is the backend only. Sign-in pages, an example session and an admin console are in [Shinkai Web](https://github.com/moeghifar/shinkai-web).

## How it works

```mermaid
sequenceDiagram
    participant App as Your web or mobile app
    participant S as Shinkai
    participant DB as PostgreSQL
    App->>S: POST /v1/login, signed by the device
    S->>DB: count the try, then check the password
    S-->>App: 202, next: verify the authenticator app
    App->>S: POST /v1/login/step, signed by the same device
    S->>DB: lock the login, check again, create the session
    S-->>App: 200, signed in
```

**202 means "something is still missing", 200 means signed in.** The server alone knows the state, so no app can skip a step. Change the config, and the same app code follows the new steps.

The whole API is nine calls: start, step, send a code, set up an authenticator, list the login ways, ask who is signed in, get new tokens, sign out, and sign out everywhere.

## What makes it different

| | What Shinkai does |
|---|---|
| **The device signs every login call and every refresh** | Each browser or phone has its own key and signs the whole request. A stolen login ticket or refresh token is useless on another device, and a changed request is refused |
| **Guessing hits a wall by default** | Every try is counted before it is checked. Waits grow, and after 100 wrong tries only you can unlock. A stranger's tries don't block a device you already use |
| **Strangers can't learn who has an account** | Known and unknown addresses get the same answer, after the same minimum time |
| **A stolen database says little** | Emails and phones are encrypted, password hashes too. Session tokens are stored only as hashes, codes by message not at all |
| **The config decides, not the code** | Methods, order, limits, waiting times and texts are settings. Settings weaker than NIST or OWASP advise give a warning at start |
| **It says what it can't do** | Known [risks](.docs/review.md#what-stays-a-risk) and [gaps to the standards](.docs/compliance.md) are written down |

## Measured

On one desktop machine (Ryzen 9 9950X3D, 32 threads) that ran the client, the service and the database together:

| | Result |
|---|---|
| Session checks, every one for a random person | about 71,000 a second |
| Session checks, pages that ask 6 times at once | about 258,000 a second: equal reads share one query |
| Password logins | about 275 a second. Slow on purpose: 600,000 rounds of hashing stop guessing |
| Largest database tested | 100 million accounts, 85 GB |

How it was measured, and what it does not say: [performance](.docs/performance.md).

## Built with

| Part | Choice | Why |
|---|---|---|
| Language | Go | one static binary, one package to import |
| Database | PostgreSQL 18, through pgx | the only thing you run; no Redis, no queue |
| HTTP | Fiber v3 and xttp, or no HTTP at all | mount all routes, pick single handlers, or call the Go functions |
| Passwords | PBKDF2-SHA256, 600,000 rounds, then encrypted | allowed by NIST, in Go's standard library |
| Device key | ECDSA P-256 | in every browser, and in the secure chips of phones |
| Equal reads | singleflight, with an optional memory cache | one query for many equal questions |

## Status

| Part | Status |
|---|---|
| Password | works |
| Code by email, SMS or WhatsApp | works |
| PIN | works |
| Authenticator app and recovery codes | works |
| Checking who is signed in | works |
| Create, find, verify and unlock accounts, reset PIN and MFA | works from Go; create, verify and unlock also from the command line |
| Staying signed in (refresh), logout, sign out everywhere | works |
| Forgotten password, account control | next, see the [checklist](.docs/next-release.md) |
| Passkey, Google and other OIDC providers, Bun | later |

If your config asks for something that isn't built, Shinkai refuses to start. The tests and their results are in the [review](.docs/review.md#tests).

## Try it with Docker

You need Docker and Go. This starts everything a login needs, on your own machine only:

| Address | What |
|---|---|
| <http://localhost:8080> | the login service |
| <http://localhost:8025> | the mailbox: every mail Shinkai sends, codes too ([Mailpit](https://github.com/axllent/mailpit)) |
| <https://localhost:8026> | an authenticator ([Vaultwarden](https://github.com/dani-garcia/vaultwarden)). The browser warns once, because the certificate is made on your machine. An authenticator app on your phone works as well |
| no port | PostgreSQL 18 |

```sh
# Once. Compose reads .env by itself. Keep the key: the database is useless without it.
echo "SHINKAI_MASTER_KEY=$(openssl rand -base64 32)" >> .env
docker compose up -d --build --wait

# A person to log in with. The password has at least 15 characters and comes on stdin.
echo 'kopi hitam tanpa gula' | docker compose run --rm -T shinkai \
  account create --data '{"email":"budi@example.com"}' --verified email
```

**First login**, like a mobile app: password, a new PIN, then an authenticator.

```sh
go run ./examples/client -identifier budi@example.com
```

When it shows a secret, open the authenticator, create an account there with any address, and add a new login item with the secret as its authenticator key. The item then shows the 6 digits that the client asks for. The mailbox now has two notices: a PIN was set, a second step was added.

**Second login**, without the password: a code by email, then the authenticator. A code of the authenticator works once, so wait for the next one.

```sh
go run ./examples/client -identifier budi@example.com -method email_otp
```

After each login the client gets new tokens with a refresh, as an app does before the hour of its access token is over, and then signs out.

The steps come from [examples/demo/shinkai.json](examples/demo/shinkai.json). Change it, run `docker compose restart shinkai`, and the same client follows the new steps.

`docker compose down -v` removes everything again. For a sign-in page in the browser, see [Shinkai Web](https://github.com/moeghifar/shinkai-web).

## Use it as a package

```sh
go get github.com/moeghifar/shinkai
```

```go
import shinkai "github.com/moeghifar/shinkai/pkg"

err := shinkai.Migrate(ctx, pool) // the tables, once per release

sk, err := shinkai.New(ctx, shinkai.Config{
	Store:     shinkai.PGX(pool),
	MasterKey: masterKey, // 32 random bytes, not from the database
})
go sk.Run(ctx)             // sends the codes and cleans up
sk.Mount(api.Group("/v1")) // all routes, on an xttp server

app.Get("/me", sk.RequireSession(), handler) // your own page
```

Without settings you get email and password. Pass your JSON file through `shinkai.ParseSettings` for more.

| Example | Shows |
|---|---|
| [examples/xttp](examples/xttp/main.go) | all routes, and pages that need a session or a second step |
| [examples/fiber](examples/fiber/main.go) | a plain Fiber app with your own paths |
| [examples/direct](examples/direct/main.go) | a login from Go code, without HTTP |
| [examples/client](examples/client/main.go) | a client that signs its calls like a mobile app, refreshes its tokens and signs out |

To run the server examples, set `DB_DSN` and `SHINKAI_MASTER_KEY`, then run `go run . db up` and `go run . account create`, as below.

## Run it as a service

```sh
export DB_DSN='postgres://shinkai@db.example.com/shinkai?sslmode=verify-full'
export SHINKAI_MASTER_KEY=...   # from your secret manager
go run . db up
go run . serve
```

| Command | Does |
|---|---|
| `serve` | answers the calls under `/v1`, sends messages, cleans up |
| `db up` | installs or updates the tables. Run it before you start a new version |
| `db status` | shows the version of the tables and what `db up` would do |
| `account create`, `verify`, `unlock` | small helpers to try things out. They read a new password from `SHINKAI_PASSWORD` or stdin |
| `key` | prints a new master key |
| `health` | asks the service on this machine if it is alive, for containers |

| Variable | Default | Meaning |
|---|---|---|
| `DB_DSN` | needed | the PostgreSQL connection |
| `SHINKAI_MASTER_KEY` | needed | 32 random bytes as base64 or hex. **If you lose it, all logins are lost** |
| `SHINKAI_PREVIOUS_MASTER_KEY` | | the old key, only while you change it |
| `SHINKAI_CONFIG` | | path of the JSON file. Without it: email and password |
| `APP_HOST` | every address | `127.0.0.1` if a proxy on the same machine is in front |
| `APP_PORT` | `8080` | |
| `APP_ENV` | `local` | a name for the log |
| `LOG_LEVEL`, `LOG_FORMAT` | from the JSON file | `debug`, `info`, `warn`, `error`; `json`, `text` |
| `DB_MAX_POOL` | `10` | most database connections |
| `SHINKAI_TLS_CERT`, `SHINKAI_TLS_KEY` | | files, if no proxy does TLS for you |
| `SHINKAI_DB_INSECURE` | `false` | `true` allows a database on another machine without a checked certificate. Only for a private Docker network |

Your JSON file can name more variables, such as the password of your mail server.

Good to know:

- Shinkai refuses a database on another machine without `sslmode=verify-full`.
- Use two database users: one that may create tables for `db up`, and one that only reads and writes rows for `serve`.
- Behind a proxy, set `trusted_proxies` in the JSON file. Otherwise everybody shares one IP address and its limits.
- `/livez` says that the process runs, `/readyz` that it also reaches the database.
- The access log has no IP addresses and no typed paths.

## Documentation

The [overview](.docs/README.md) lists every page. The shortest way in:

- [Implementation](.docs/implementation.md): from nothing to a protected page
- [Architecture](.docs/architecture/README.md) and [configuration](.docs/architecture/configuration.md)
- [Using the API](.docs/usage.md) and the [OpenAPI file](.docs/openapi.yaml)
- [Security](.docs/architecture/security.md), [known risks](.docs/review.md#what-stays-a-risk) and [performance](.docs/performance.md)
- [What is built](.docs/features.md) and the [next release](.docs/next-release.md)

## Security and licence

Found a security problem? Please report it in private: see [SECURITY.md](SECURITY.md).

Shinkai is free software under the [Apache License 2.0](LICENSE). Parts from others are named in [NOTICE](NOTICE).

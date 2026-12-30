<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".docs/logo/shinkai-lockup-dark.svg">
  <img src=".docs/logo/shinkai-lockup-light.svg" alt="Shinkai" width="360">
</picture>

# Shinkai

Shinkai is a slim login service written in Go. You import it into your own project, or run it as a standalone service. It needs PostgreSQL 18 and nothing else.

You choose in one JSON file how people log in: password, code by message, PIN, and a second step on top.

> **Shinkai is not ready for real users.** The login works, but there is no refresh or logout yet, and nobody outside has tested it. Try it with made-up data.

## Status

| Part | Status |
|---|---|
| Password | works |
| Code by email, SMS or WhatsApp | works |
| PIN | works |
| Authenticator app and recovery codes | works |
| Checking who is signed in | works |
| Create, verify and unlock accounts, from Go or the command line | works |
| Login with Google and other OIDC providers | not yet |
| Passkey, device lock | not yet |
| Refresh and logout | not yet, they come right after the login |
| Bun instead of pgx | not yet |

If your config asks for a passkey or device lock, Shinkai refuses to start. The tests and their results are in the [review](.docs/review.md#tests).

## Try it with Docker

You need Docker and Go.

```sh
export SHINKAI_MASTER_KEY=$(openssl rand -base64 32)   # keep it: the database is useless without it
docker compose up -d --build

# A person to log in with. The password has at least 15 characters and comes on stdin.
echo 'kopi hitam tanpa gula' | docker compose run --rm -T shinkai \
  account create --data '{"email":"budi@example.com"}' --verified email

# Log in like a mobile app
go run ./examples/client -identifier budi@example.com
```

[shinkai.example.json](shinkai.example.json) asks for a password, a PIN and an authenticator app. So the first login lets you choose a PIN and shows a secret for the app.

`docker compose down -v` removes everything again.

The compose file is only for your own machine.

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
| [examples/web](examples/web/main.go) | a login page in the browser |
| [examples/client](examples/client/main.go) | a client that signs its calls like a mobile app |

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
| `db up` | installs or updates the tables |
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

- [Overview](.docs/README.md)
- [Architecture and decisions](.docs/architecture/README.md)
- [Configuration](.docs/architecture/configuration.md)
- [HTTP: requests, signatures, errors](.docs/architecture/http.md) and the [OpenAPI file](.docs/openapi.yaml)
- [Login, step by step](.docs/modules/login/README.md)
- [Security](.docs/architecture/security.md) and the [review with known risks](.docs/review.md)
- [Standards followed and open gaps](.docs/compliance.md), [performance](.docs/performance.md)
- [What is built](.docs/features.md), [what comes next](.docs/roadmap.md), and [Shinkai next to other projects](.docs/comparison.md)

## Security and licence

Found a security problem? Please report it in private: see [SECURITY.md](SECURITY.md).

Shinkai is free software under the [Apache License 2.0](LICENSE). Parts from others are named in [NOTICE](NOTICE).

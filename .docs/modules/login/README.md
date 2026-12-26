# Module: login

- [Objective](#objective)
- [API](#api)
- [Go usage](#go-usage)
- [Settings](#settings)
- [Logic](#logic)
- [Failed logins and bans](#failed-logins-and-bans)
- [Queries](#queries)
- [Errors](#errors)
- [Security](#security)
- [Acceptance tests](#acceptance-tests)

## Objective

Check an email and a password, and start a session. While doing so:

- give unknown emails the same answers as known ones
- stop password guessing, also when it comes from many IPs or hits many servers
- keep the server usable when many logins arrive at once

## API

### Request

`POST /v1/login`

| Field | Type | Rule |
|---|---|---|
| `email` | string | required; ASCII, at most 254 characters; spaces around it and letter case don't matter |
| `password` | string | required; at most 256 bytes, or your `Password.MaxLen` |

```http
POST /v1/login
Content-Type: application/json

{"email":"budi@example.com","password":"kopi hitam tanpa gula"}
```

### Response: 200

| Field | Type | Meaning |
|---|---|---|
| `account_id` | UUID | who signed in |
| `expires_at` | time | end of the session |
| `token` | string, 43 characters | only with `Bearer` |

```http
HTTP/1.1 200 OK
Cache-Control: no-store
Set-Cookie: __Host-shinkai=<43 characters>; expires=...; path=/; HttpOnly; secure; SameSite=Lax

{"account_id":"01a2a86e-35a5-75fe-beb0-f4fdb681247b","expires_at":"2026-12-31T14:22:04.913516Z"}
```

With `Bearer` there is no cookie, and `token` is in the JSON body.

### Response: wrong login

A wrong password, an unknown email and a disabled account give exactly the same answer by default:

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/vnd.api+json
Cache-Control: no-store

{"errors":[{"status":"401","code":"LOGIN-INVALID","title":"Email or password is incorrect"}]}
```

### Response: too many attempts

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/vnd.api+json
Cache-Control: no-store
Retry-After: 600

{"errors":[{"status":"429","code":"LOGIN-RATE-LIMITED","title":"Too many attempts","meta":{"retry_after":600}}]}
```

### From a browser

```js
// The login page: send JSON, let the browser keep the cookie.
async function login(email, password) {
  const res = await fetch("/v1/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (res.ok) return { ok: true, ...(await res.json()) };

  const { errors: [error] } = await res.json();
  return {
    ok: false,
    code: error.code, // stable: decide with this
    message: error.title, // text: show this
    field: error.source?.pointer?.slice(1), // "email" or "password"
    retryAfter: error.meta?.retry_after, // seconds
  };
}
```

## Go usage

**xttp, a complete service**

```go
import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/libgo/pkg/xttp"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

func WithXttp(ctx context.Context, dsn string, key shinkai.Key) error {
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := shinkai.Migrate(ctx, pool); err != nil {
		return err
	}

	sk, err := shinkai.New(shinkai.Config{
		Store: shinkai.PGX(pool),
		Keys:  shinkai.Keys{Active: 1, Set: map[uint32]shinkai.Key{1: key}},
	})
	if err != nil {
		return err
	}

	api := xttp.New(xttp.Config{Info: xttp.Info{Title: "My service", Version: "1.0.0"}})
	sk.Mount(api.Group("/v1")) // POST /v1/login, GET /v1/session, POST /v1/logout
	return api.Run(ctx, ":8080")
}
```

xttp has its own limiter of 100 requests per second per IP. It also stays active unless you turn it off for the whole API.

**Fiber, with your own paths**

```go
import (
	"github.com/gofiber/fiber/v3"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

func WithFiber(sk *shinkai.Shinkai) *fiber.App {
	app := fiber.New()
	app.Post("/masuk", sk.LoginHandler())
	app.Get("/sesi", sk.SessionHandler())
	app.Post("/keluar", sk.LogoutHandler())

	// a page that needs a signed-in user
	app.Get("/profil", sk.RequireSession(), func(c fiber.Ctx) error {
		s, _ := shinkai.SessionFrom(c)
		return c.JSON(fiber.Map{"account_id": s.AccountID})
	})

	// a sensitive action: skip the 1-second cache
	app.Post("/transfer", sk.RequireSession(shinkai.WithFresh()), func(c fiber.Ctx) error {
		return c.SendStatus(fiber.StatusAccepted)
	})
	return app
}
```

**Direct call**

```go
import (
	"context"
	"fmt"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

func Direct(ctx context.Context, sk *shinkai.Shinkai, email, password, clientIP string) (token string, err error) {
	res, err := sk.Login.Do(ctx, shinkai.LoginInput{
		Email: email, Password: password,
		IP: clientIP, // required while a per-IP rule is active
	})
	switch {
	case err == nil:
		return res.Token, nil // also res.AccountID and res.ExpiresAt
	case shinkai.IsCode(err, shinkai.CodeRateLimited):
		return "", fmt.Errorf("please wait: %w", err)
	case shinkai.IsCode(err, shinkai.CodeInvalidCredentials):
		return "", fmt.Errorf("wrong email or password: %w", err)
	default:
		return "", err
	}
}

func CheckAndLogout(ctx context.Context, sk *shinkai.Shinkai, token string) error {
	if _, err := sk.Session.Check(ctx, token); err != nil {
		return err // SESSION-INVALID: not signed in
	}
	return sk.Session.Logout(ctx, token)
}
```

With a direct call you must pass `IP` while a per-IP rule is active. Otherwise the call fails and the log says why. The alternative would be worse: the limit would silently stop working.

## Settings

| Setting | Project | Mount or handler | One call |
|---|---|---|---|
| `RateLimit.Rules` | yes | `WithRules` | `WithRules` |
| `RateLimit.Attempts` | yes | `WithAttempts` | `WithAttempts` |
| `Show` | yes | `WithShow` | `WithShow` |
| `Session.TTL` | yes | `WithTTL` | `WithTTL` |
| `Messages` | yes | `WithMessage` | `WithMessage` |
| `Session.Transport`, `Password.*`, `TrustedProxies` | yes | no | no |

Defaults and ranges are in [Configuration](../../architecture/configuration.md#optional).

## Logic

```mermaid
flowchart TD
    A[request] --> B{"JSON, email and<br/>password well formed?"}
    B -- no --> B1[400 LOGIN-VALIDATION]
    B -- yes --> C{"IP below its<br/>request limit?"}
    C -- no --> C1[429 LOGIN-RATE-LIMITED]
    C -- yes --> D["count this try<br/>for the email"]
    D --> E{"email banned?"}
    E -- yes --> E1["429 LOGIN-RATE-LIMITED<br/>or 403 LOGIN-BANNED"]
    E -- no --> F[find the account]
    F --> G["check the password,<br/>or a dummy one"]
    G --> H{"correct, and<br/>account active?"}
    H -- no --> H1[401 LOGIN-INVALID]
    H -- yes --> I{"create session:<br/>account unchanged?"}
    I -- no --> H1
    I -- yes --> J["clear failed logins,<br/>200 with the session"]
```

| # | Step | If it fails |
|---|---|---|
| 1 | HTTP only: with cookies, refuse a request from another site | `LOGIN-FORBIDDEN` |
| 2 | HTTP only: check the JSON body | `LOGIN-VALIDATION` |
| 3 | Clean the email: trim, ASCII only, lowercase, valid format | `LOGIN-VALIDATION` |
| 4 | Clean the password: NFC, not empty, not too long | `LOGIN-VALIDATION` |
| 5 | Request limit: count this request for the IP | `LOGIN-RATE-LIMITED` |
| 6 | Failed-login limit: count this try for the email, **before** checking the password | `LOGIN-RATE-LIMITED` or `LOGIN-BANNED` |
| 7 | Find the account by the email's hash, through the cache | `LOGIN-INFRA` |
| 8 | Wait for a free hashing place | `LOGIN-BUSY` |
| 9 | Check the password. Without a usable account, check a dummy one, so it takes equally long | `LOGIN-NOT-FOUND`, `LOGIN-INVALID` |
| 10 | If the hash settings changed, store the password in the new form | logged only |
| 11 | Create the session, only if the account did not change since step 7 | `LOGIN-INVALID` |
| 12 | Clear the failed-login count, report to `OnEvent`, reply | logged only |

This table shows the exact reasons. With `Show.Response` off, some are [hidden from the client](../../architecture/security.md#what-is-hidden).

**Why these steps are in this order**
- **Step 6 before step 9.** If a try were counted only after the check, an attacker could send hundreds of guesses at the same moment and have all of them checked. In the test, 40 guesses at once led to exactly 10 checks.
- **Step 9 always hashes.** Answering quickly for unknown emails would reveal which ones exist.
- **Step 11 checks again.** The password could be changed, or the account disabled, while this login is being checked. The session is then refused.

A crash in steps 3 to 11 becomes `LOGIN-UNEXPECTED` and does not stop your service.

## Failed logins and bans

On by default, per email, counted over all IPs and all servers.

| Failed logins in a row | What happens |
|---|---|
| 1 to 9 | "Email or password is incorrect" |
| 10 | the same answer, and a **10-minute ban** starts |
| 20, 30, 40, 50 | another 10-minute ban each time |
| 60 | a **1-day ban** starts |
| 70, 80, 90 and so on | another 1-day ban each time |

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Open
    Open --> ShortBan: 10 failures
    ShortBan --> Open: after 10 minutes
    Open --> LongBan: 10 failures, after 5 short bans
    LongBan --> Open: after 1 day
    Open --> [*]: successful login clears the count
```

### Setting it

It can be set for the project, one mount, one handler or one call:

```go
import (
	"context"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/google/uuid"
	"github.com/moeghifar/libgo/pkg/xttp"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

// Failed logins per email. On by default: 10 tries, a 10-minute ban, 1 day after 5 of those.
// The closest setting wins: call, then handler or Mount, then Config.
var strict = shinkai.WithAttempts(shinkai.Attempts{Max: 5, Ban: 15 * time.Minute, MaxBans: 3})

func AttemptsWithXttp(api *xttp.API, sk *shinkai.Shinkai) { sk.Mount(api.Group("/v1"), strict) }

func AttemptsWithFiber(app *fiber.App, sk *shinkai.Shinkai) {
	app.Post("/masuk", sk.LoginHandler(strict))
}

func AttemptsWithUsecase(ctx context.Context, sk *shinkai.Shinkai, in shinkai.LoginInput) (shinkai.LoginResult, error) {
	return sk.Login.Do(ctx, in, strict)
}

// Permanent instead of 1 day. Only an admin can end it.
var permanent = shinkai.WithAttempts(shinkai.Attempts{LongBan: shinkai.Permanent})

// Only the 10-minute bans.
var shortOnly = shinkai.WithAttempts(shinkai.Attempts{MaxBans: -1})

// Off for one route. That route also ignores existing bans, so never use it on a public one.
func AttemptsOff(app *fiber.App, sk *shinkai.Shinkai) {
	app.Post("/internal/login", sk.LoginHandler(shinkai.WithAttempts(shinkai.Attempts{Off: true})))
}

// Let someone back in.
func Unban(ctx context.Context, sk *shinkai.Shinkai, id uuid.UUID) error {
	return sk.Account.Unban(ctx, id)
}
```

| You want | Setting |
|---|---|
| The default | nothing, or `Attempts{Max: 10, Ban: 10 * time.Minute, MaxBans: 5, LongBan: 24 * time.Hour}` |
| A permanent ban at the 60th failure | `Attempts{LongBan: shinkai.Permanent}` |
| Only 10-minute bans | `Attempts{MaxBans: -1}` |
| No limit; this route also ignores existing bans | `Attempts{Off: true}` |

### Rules

- **During a ban, the right password is refused too.** The answer is 429 with `Retry-After` in seconds. A permanent ban gives 403 `LOGIN-BANNED`.
- **What ends it early:** a [new password](../account/README.md#setpassword), an [unban](../account/README.md#unban), or [creating an account](../account/README.md#create) for that email.
- **What resets the count:** all of these, a successful login, or 30 days without a try. The 30 days need [Purge](../session/README.md#cleaning-up) to run. A permanent ban never ends by itself.
- **Unknown emails** get the same answers and the same bans. [One indirect sign remains](../../architecture/security.md#what-is-hidden).
- A ban stops new logins. Devices already signed in stay signed in.
- A busy server or an unexpected error does not count as a failed login.
- Routes with different settings share one count per email.
- Tries are counted before the check. So 10 correct logins for one email at exactly the same moment can start a short ban too, until the first one finishes and clears it.
- While several keys are configured, tries are counted under the **lowest** key version, so all servers use the same row.

### Things to weigh

- **NIST** asks to disable a login after at most 100 failures in a row. The default slows an attacker to 10 tries per day after the 60th, but does not disable the login. If you must follow this rule strictly, use `shinkai.Permanent`.
- **Lockout risk:** anyone who knows an email can keep that person from logging in. After the first 60 failures, 10 requests a day are enough to continue the 1-day ban without end. With `Permanent` it lasts until an admin acts. The [design review](../../review.md#proposed-changes) proposes a fix.

## Queries

**1. Count the try** (step 6)

| Parameter | Meaning |
|---|---|
| `$1`, `$2` | kind and email hash |
| `$3` | failures before a ban |
| `$4` | short ban in seconds |
| `$5` | number of short bans; negative = never a long one |
| `$6` | long ban in seconds; negative = permanent |

```sql
INSERT INTO shinkai_attempts AS t (kind, lookup_hash, tries, bans, banned_until)
VALUES ($1, $2,
    CASE WHEN $3::int > 1 THEN 1 ELSE 0 END,
    CASE WHEN $3::int > 1 THEN 0 ELSE 1 END,
    CASE WHEN $3::int > 1 THEN NULL ELSE now() + $4::bigint * interval '1 second' END)
ON CONFLICT (kind, lookup_hash) DO UPDATE SET
    tries = CASE WHEN t.tries + 1 >= $3::int THEN 0 ELSE t.tries + 1 END,
    bans = CASE WHEN t.tries + 1 >= $3::int THEN t.bans + 1 ELSE t.bans END,
    banned_until = CASE
        WHEN t.tries + 1 < $3::int THEN NULL
        WHEN $5::int >= 0 AND t.bans + 1 > $5::int THEN
            CASE WHEN $6::bigint < 0 THEN 'infinity'::timestamptz ELSE now() + $6::bigint * interval '1 second' END
        ELSE now() + $4::bigint * interval '1 second' END,
    updated_at = now()
WHERE t.banned_until IS NULL OR t.banned_until <= now()
RETURNING banned_until IS NOT NULL;
```

It reads, decides and writes in one statement, so parallel tries can't overtake each other. If a row comes back, the try may go on; the value says whether this try started a ban. No row means the email is banned.

**2. How long the ban lasts**, only when query 1 returned no row. The ban can end between the two queries, so a result below 1 second, or no row, is answered as 1 second.

```sql
SELECT banned_until = 'infinity',
       CASE WHEN isfinite(banned_until) THEN ceil(extract(epoch FROM banned_until - now()))::bigint ELSE 0 END
FROM shinkai_attempts
WHERE kind = $1 AND lookup_hash = $2 AND banned_until IS NOT NULL;
```

**3. Find the account** (step 7). `$2` has one hash per configured key.

```sql
SELECT a.id, a.status, a.password_hash, a.password_version
FROM shinkai_identifiers i
JOIN shinkai_accounts a ON a.id = i.account_id
WHERE i.kind = $1 AND i.lookup_hash = ANY($2::bytea[])
LIMIT 1;
```

**4. Create the session** (step 11). `$7` is the password version read in step 7. No row back means the account was disabled or the password changed meanwhile. `FOR SHARE` makes it wait for a change that is still running.

```sql
INSERT INTO shinkai_sessions (id, account_id, token_hash, client_encrypted, key_version, expires_at)
SELECT $1, a.id, $3, $4, $5, now() + $6 * interval '1 second'
FROM shinkai_accounts a
WHERE a.id = $2 AND a.status = 'active' AND a.password_version = $7
FOR SHARE
RETURNING created_at, expires_at;
```

**5. Give the try back**, after a fault on our side

```sql
UPDATE shinkai_attempts SET tries = tries - 1
WHERE kind = $1 AND lookup_hash = $2 AND tries > 0;
```

**6. The same, if that try had started a ban**

```sql
UPDATE shinkai_attempts SET tries = $3, bans = bans - 1, banned_until = NULL
WHERE kind = $1 AND lookup_hash = $2 AND banned_until IS NOT NULL AND bans > 0;
```

Also used, from the [shared queries](../../architecture/database.md#shared-queries): "Store the same password in a new form" (step 10) and "Forget failed logins" (step 12).

## Errors

| Status | Code | When |
|---|---|---|
| 400 | `LOGIN-VALIDATION` | wrong JSON, email format or password length |
| 401 | `LOGIN-INVALID` | wrong password, disabled account, unknown email |
| 403 | `LOGIN-FORBIDDEN` | request from another site, with cookies |
| 403 | `LOGIN-BANNED` | permanent ban, only when configured |
| 404 | `LOGIN-NOT-FOUND` | unknown email, only with `Show.Response` |
| 429 | `LOGIN-RATE-LIMITED` | request limit or temporary ban; see `Retry-After` |
| 500 | `LOGIN-FAILED` | something failed on our side; with `Show.Response` you see `LOGIN-UNEXPECTED` or `LOGIN-INFRA` (503) instead |
| 503 | `LOGIN-BUSY` | too many logins at the same moment |

## Security

- The token has 256 random bits. The database stores only its SHA-256, so a stolen database contains no usable session.
- The cookie is `HttpOnly`, `Secure` and `SameSite=Lax`, with the `__Host-` prefix. Scripts can't read it and other subdomains can't set it.
- The request body can never change settings such as `Show` or the limits.
- Logs never contain the email, the password or the token.

## Acceptance tests

The module is done when these pass, with pgx and with Bun:

| # | Test |
|---|---|
| 1 | Unknown email, wrong password and disabled account give byte-identical answers |
| 2 | Answer times don't separate known from unknown emails |
| 3 | Bans start at failures 10, 20, 30, 40, 50 (10 minutes) and 60, 70, 80 (1 day), also with two servers and after a restart |
| 4 | With `Permanent`, failure 60 blocks the login until an unban |
| 5 | 40 wrong guesses sent at once lead to at most 10 password checks |
| 6 | The correct password is refused during a ban and works after it |
| 7 | 5000 parallel requests from one IP against a limit of 1000 let exactly 1000 through |
| 8 | A made-up `X-Forwarded-For` header does not change the counted IP |
| 9 | A login that overlaps a password change never leaves a valid session |
| 10 | Other content types, extra fields, repeated fields and bodies above 8 KiB are refused |
| 11 | With cookies, a request from another site is refused |
| 12 | A database failure or a crash never becomes a successful login |
| 13 | No log line, in any switch state, contains a planted email, password or token |
| 14 | Every reply that Shinkai writes matches [openapi.yaml](../../openapi.yaml) |

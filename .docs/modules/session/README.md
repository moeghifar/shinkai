# Module: session

- [Objective](#objective)
- [API](#api)
- [Go usage](#go-usage)
- [Settings](#settings)
- [Logic](#logic)
- [Queries](#queries)
- [Errors](#errors)
- [Cleaning up](#cleaning-up)
- [Security](#security)
- [Acceptance tests](#acceptance-tests)

## Objective

Tell who is signed in, quickly enough to do it on every request. The same check protects your own pages.

A session starts with a [login](../login/README.md) and ends in one of these ways:

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Active: login
    Active --> Ended: logout
    Active --> Ended: expires_at reached
    Active --> Ended: password changed
    Active --> Ended: account status changed
    Active --> Ended: account deleted
    Ended --> [*]: row deleted
```

## API

### Request

`GET /v1/session`, without a body. The cookie or the bearer token identifies the session.

```http
GET /v1/session
Cookie: __Host-shinkai=<43 characters>
```

### Response: 200

| Field | Type | Meaning |
|---|---|---|
| `id` | UUID | the session |
| `account_id` | UUID | who is signed in |
| `expires_at` | time | end of the session |

```http
HTTP/1.1 200 OK
Cache-Control: no-store

{"id":"01a2a86e-9c1f-7d02-8a55-0f3b9f6f2f11","account_id":"01a2a86e-35a5-75fe-beb0-f4fdb681247b","expires_at":"2026-12-31T14:22:04.913516Z"}
```

### Response: not signed in

```http
HTTP/1.1 401 Unauthorized
Content-Type: application/vnd.api+json
Cache-Control: no-store

{"errors":[{"status":"401","code":"SESSION-INVALID","title":"Not signed in"}]}
```

## Go usage

| Way | Code |
|---|---|
| xttp | included in `sk.Mount(...)` |
| Fiber | `app.Get("/sesi", sk.SessionHandler())` |
| Protect a page | `app.Get("/profil", sk.RequireSession(), handler)`, then `shinkai.SessionFrom(c)` |
| Protect a sensitive action | `sk.RequireSession(shinkai.WithFresh())` |
| Direct | `sk.Session.Check(ctx, token)` |

```go
// a page that needs a signed-in user
app.Get("/profil", sk.RequireSession(), func(c fiber.Ctx) error {
	s, _ := shinkai.SessionFrom(c)
	return c.JSON(fiber.Map{"account_id": s.AccountID})
})

// a sensitive action: skip the 1-second cache
app.Post("/transfer", sk.RequireSession(shinkai.WithFresh()), func(c fiber.Ctx) error {
	return c.SendStatus(fiber.StatusAccepted)
})
```

`RequireSession` answers with 401 itself, so your handler only runs for signed-in users. It says **who** the user is. What that user may do is up to your code. It also doesn't refuse [requests from other subdomains](../../architecture/security.md#requests-from-other-sites).

## Settings

| Setting | Default | Change it for |
|---|---|---|
| `Session.TTL` | 7 days, at most 30 | the project, or a login route or call with `WithTTL` |
| `Session.Transport` | `Cookie` | the project |
| `Cache.TTL` | 1 second | the project, or skip it for one route or call with `WithFresh()` |

## Logic

1. Read the token from the configured place only: the cookie or the `Authorization` header. It must be exactly 43 valid characters.
2. Hash it with SHA-256 and look it up, through the [cache](../../architecture/database.md#cache).
3. The session must not be expired, and the account must be active.

**Good to know**
- **A session has a fixed end.** Using it does not extend it, so a stolen token can't live forever.
- Measured on one machine: about 0.24 microseconds from the cache, 39 without.
- After a logout, other servers may accept the session for up to 1 more second. Use `WithFresh()` where that matters.

## Queries

```sql
SELECT s.id, s.account_id, s.created_at, s.expires_at
FROM shinkai_sessions s
JOIN shinkai_accounts a ON a.id = s.account_id
WHERE s.token_hash = $1 AND s.expires_at > now() AND a.status = 'active';
```

Expiry and account status are part of the search, so an expired session or a disabled account simply finds nothing.

## Errors

| Status | Code | When |
|---|---|---|
| 401 | `SESSION-INVALID` | no token, or unknown, expired or signed out. The answer doesn't say which |
| 500 | `SESSION-FAILED` | the database failed |

A database failure is never treated as "signed in".

## Cleaning up

`sk.Session.Purge(ctx)` deletes expired sessions and forgotten failed logins, and returns the number of deleted rows.

- Run it every hour. The standalone service does this by itself. **As a package, you must call it.**
- Expired sessions never work, even if nobody cleans up. This only keeps the tables small.
- Several servers may run it at the same time.
- If it returns `SESSION-FAILED`, run it again.

**1. Expired sessions**, 1000 at a time

```sql
DELETE FROM shinkai_sessions
WHERE id IN (SELECT id FROM shinkai_sessions WHERE expires_at <= now() ORDER BY expires_at LIMIT $1 FOR UPDATE SKIP LOCKED);
```

**2. Failed logins without a new try for 30 days**, never permanent bans

```sql
DELETE FROM shinkai_attempts
WHERE (kind, lookup_hash) IN (
    SELECT kind, lookup_hash FROM shinkai_attempts
    WHERE updated_at < now() - interval '30 days' AND banned_until IS DISTINCT FROM 'infinity'
    LIMIT $1 FOR UPDATE SKIP LOCKED);
```

## Security

- The database holds only the hash of a token. A database administrator can't use it to sign in.
- Shinkai creates every token itself. A token chosen by a client never becomes a session.
- The answer never says why a token is refused: unknown, expired and signed out look the same.

## Acceptance tests

| # | Test |
|---|---|
| 1 | A made-up, shortened or altered token gives `SESSION-INVALID` |
| 2 | Unknown, expired and signed-out tokens give the same answer |
| 3 | A session stops working at `expires_at`, also when it is still cached |
| 4 | With `Cookie`, a token in the `Authorization` header is ignored, and the other way round |
| 5 | After a logout on one server, another server refuses the session within the cache time, and at once with `WithFresh()` |
| 6 | A database error gives `SESSION-FAILED`, is not cached and never lets anyone in |
| 7 | `Purge` deletes exactly the expired sessions and old counts, and keeps permanent bans |
| 8 | A login with `WithTTL` above 30 days is refused |

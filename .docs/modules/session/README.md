# Module: session

- [How a session lives](#how-a-session-lives)
- [Check](#check)
- [Refresh](#refresh)
- [Devices](#devices)
- [Acceptance tests](#acceptance-tests)

## How a session lives

A session starts with a complete [login](../login/README.md#creating-the-session). It has two tokens, both 32 random bytes:

| Token | Lives | Used for |
|---|---|---|
| access token | 1 hour | every request |
| refresh token | until 7 days after the login, works once | a new pair of tokens |

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Active: login complete
    Active --> Active: refresh
    Active --> Ended: logout
    Active --> Ended: 7 days after login
    Active --> Ended: new password or status
    Active --> Ended: place taken by a new device
    Active --> Ended: refresh token stolen
```

There is no JWT: the database decides. Ending a session works at once, on every server, unless you turn on the [session cache](#session-cache).

## Check

`GET /v1/session`, with the cookie or `Authorization: Bearer`.

```http
HTTP/1.1 200 OK

{
  "session_id": "01a2bd04-0d9a-7e51-9bf4-1aa32cf62ba7",
  "account_id": "01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe",
  "device_type": "web",
  "methods": ["identifier_password", "mfa_authenticator"],
  "aal": 2,
  "expires_at": "2026-12-29T04:00:00Z",
  "refresh_until": "2027-01-05T03:00:00Z"
}
```

Otherwise 401 `SESSION-INVALID`, without saying why. A database failure is 500 `SESSION-FAILED` and never counts as signed in.

**What is checked:** the hash of the token, `expires_at`, `session_version`, the status of the account, and that the place is within `max_devices`. AAL2 older than `aal2_max_age` is shown as 1.

| You want | Code |
|---|---|
| protect a page | `app.Get("/profil", sk.RequireSession(), handler)`, then `shinkai.SessionFrom(c)` |
| ask for MFA | `sk.RequireSession(shinkai.WithAAL(2))` |
| check it yourself | `sk.Session.Check(ctx, token)` |

`RequireSession` says **who** the person is. What they may do is up to your code.

**The query.** `$1` is the token hash, `$2` and `$3` are the places for web and mobile.

```sql
SELECT s.id, s.account_id, s.device_type, s.methods, s.aal, s.mfa_proved_at, s.created_at, s.expires_at
FROM shinkai_sessions s
JOIN shinkai_accounts a ON a.id = s.account_id
WHERE s.access_hash = $1 AND s.expires_at > now() AND s.session_version = a.session_version
  AND s.slot <= CASE s.device_type WHEN 'web' THEN $2::int ELSE $3::int END
  AND shinkai_account_status(a.status, a.status_until) = 'active';
```

### Session cache

Off by default. With `cache.session_ttl` above `0s`, up to 60 seconds, each server keeps the sessions it found in memory for that long, at most `cache.session_max` of them. Then most checks need no query.

| A session is ended | `session_ttl: "0s"` | above `0s` |
|---|---|---|
| by Shinkai on this server | at once | at once |
| on another server, by a command such as `account`, or with your own SQL, such as a suspension | at once | after `session_ttl` at the latest |

- The time counts from the start of the query. Using the session doesn't make it longer.
- A session never works after `expires_at`, and AAL2 ends on time.
- Only found sessions are kept, by the hash of the token. "Not found" and errors are always asked again.

**Which time?** Measured with 6,000 checks a second. "Saved" are queries to the database, on top of the sharing below:

| `session_ttl` | Saved, pages with 6 checks opened every 30 s | Saved, a few people do most of it | An ended session still works on other servers |
|---|---|---|---|
| `1s` | 3% | 56% | up to 1 s |
| **`5s`** | **15%** | **69%** | **up to 5 s, 2.5 s on average** |
| `30s` | 50% | 83% | up to 30 s |
| `60s` | 67% | 88% | up to 60 s |

**Leave it off until the database is busy.** Then take `5s`: the gain bends at 5.5 s for the second pattern and at 22 s for the first, and the shorter one costs less security. At this load the cache doesn't make the slowest 1% of answers faster. One session needs about 700 bytes. Measure your own pattern with [test/load](../../../test/load/README.md).

**With or without the cache**, equal checks that arrive while one query runs share its answer. So a check that comes right after a change on another server can still get the answer of a query that started before it. That lasts as long as this one query, normally milliseconds, never more than 15 seconds. After a change by Shinkai on the same server, nobody joins an older query.

## Refresh

> Outline. Built right after the login.

`POST /v1/session/refresh` gives a new access and refresh token.

- It needs the refresh token **and** a signature of the device over `refresh_nonce` from the last answer. The nonce is calculated from the refresh token. A web page needs it, because scripts can't read the cookie.
- New end: now + 1 hour, but never later than 7 days after the login.
- The previous refresh token works 60 seconds longer, for a lost answer.
- **A real refresh token with a wrong signature is treated as theft:** the session ends and is reported to `OnEvent`.

## Devices

- `max_devices` counts per type, by default 1 `web` and 1 `mobile`. One login too many replaces the device of that type that was refreshed longest ago. Refusing instead would keep someone who lost their phone out for up to 7 days.
- The same device logging in again takes its own place.
- The type is what the app says, not proof. A lie never gives more than both limits together.
- A lower limit works at once, at the next check.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Unknown, expired, replaced and signed-out tokens give the same answer |
| 2 | No session survives a new password or status, also when a login runs at the same moment. With the session cache: on other servers at most `session_ttl` |
| 3 | Parallel logins never use more places than allowed |
| 4 | A database error never lets anyone in |
| 5 | `WithAAL(2)` refuses AAL1, and AAL2 older than `aal2_max_age` |
| 6 | Refresh: works once, and a stolen token without the device key ends the session |

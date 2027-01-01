# Module: session

- [How a session lives](#how-a-session-lives)
- [Check](#check)
- [Refresh](#refresh)
- [Devices](#devices)
- [Acceptance tests](#acceptance-tests)

**Built:** creating a session and checking it. **Not built yet:** refresh and logout. See [next release](../../next-release.md).

## How a session lives

A session starts with a complete [login](../login/README.md#creating-the-session). It has two tokens, both 32 random bytes:

| Token | Lives | Used for |
|---|---|---|
| access token | 1 hour | every request |
| refresh token | until 7 days after the login | planned: a new pair of tokens, once. Nothing accepts it today |

**Until refresh is built, a session ends after 1 hour** (`access_ttl`), and the person logs in again. `refresh_until` already shows the later end that refresh will have.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Active: login complete
    Active --> Ended: 1 hour after login
    Active --> Ended: place taken by a new device
    Active --> Ended: PIN or MFA reset by your app
    Active --> Ended: account no longer active
    Active --> Active: planned, refresh
    Active --> Ended: planned, logout
    Active --> Ended: planned, new password
    Active --> Ended: planned, refresh token stolen
```

There is no JWT: the database decides. Ending a session works at once, on every server, unless you turn on the [session cache](#session-cache).

## Check

`GET /v1/session`, with the cookie `__Host-shinkai` or `Authorization: Bearer`, not both. No body, no `Device-Signature`. `Origin` isn't needed, because this call only reads.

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

**Step by step**

| # | Step | If not | Cost |
|---|---|---|---|
| 1 | exactly one token: a cookie and a bearer token together are refused. Another scheme, such as `Basic`, is ignored | 401 | none |
| 2 | the token has the right form, 43 characters | 401 | none |
| 3 | look in the memory of this server, if the [session cache](#session-cache) is on | go on | none |
| 4 | ask the database; equal checks at the same time share one query | 401, or 500 if it fails | one query |
| 5 | `aal` is shown as 1 if the MFA is older than `aal2_max_age` | | none |

Wrong tokens are not counted and block nobody: a token has 256 random bits. A 401 for a missing or unknown token gives no event, because every visitor who isn't signed in causes one. A failure, and two tokens at once, do.

**What the query checks:** the hash of the token, `expires_at`, `session_version`, the status of the account, and that the place is within `max_devices`.

| You want | Code |
|---|---|
| protect a page | `app.Get("/profil", sk.RequireSession(), handler)`, then `shinkai.SessionFrom(c)` |
| ask for MFA | `sk.RequireSession(shinkai.WithAAL(2))` |
| check it yourself | `sk.Session.Check(ctx, token)` |

`RequireSession` says **who** the person is. What they may do is up to your code. It does the steps above, and:

- With the cookie, everything except `GET`, `HEAD` and `OPTIONS` needs an allowed `Origin`, otherwise 403 `ORIGIN-FORBIDDEN`. A request with an `Upgrade` header needs it too: a WebSocket starts as a `GET`, also from other websites.
- `WithAAL(2)` answers 403 `MFA-REQUIRED` if `aal` is 1. See [AAL](../login/README.md#creating-the-session).

**The query.** `$1` is the token hash, `$2` and `$3` are the places for web and mobile.

```sql
SELECT s.id, s.account_id, s.device_type, s.methods, s.aal, s.mfa_proved_at, s.created_at, s.expires_at, clock_timestamp()
FROM shinkai_sessions s
JOIN shinkai_accounts a ON a.id = s.account_id
WHERE s.access_hash = $1 AND s.expires_at > clock_timestamp() AND s.session_version = a.session_version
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

**With or without the cache**, equal checks that arrive while one query runs share its answer. So a check that comes right after a change on another server can still get the answer of a query that started before it. That lasts as long as this one query, normally milliseconds, never more than 15 seconds. After a change by Shinkai on the same server, an answer from before the change isn't used: the check asks again. This also happens after a change that ended with an error, because a commit whose answer was lost may have worked.

## Refresh

> **Not built yet.** This is the plan. `POST /v1/session/refresh` answers 404 today. The details are settled when it is built.

`POST /v1/session/refresh` will give a new access and refresh token.

- It will need the refresh token **and** a signature of the device over `refresh_nonce` from the last answer. The nonce is calculated from the refresh token. A web page needs it, because scripts can't read the cookie. The login already sends `refresh_nonce`.
- New end: now + 1 hour, but never later than 7 days after the login.
- The previous refresh token will work `retry_window` (60 seconds) longer, for a lost answer.
- **A real refresh token with a wrong signature will be treated as theft:** the session ends and is reported to `OnEvent`.

## Devices

- `max_devices` counts per type, by default 1 `web` and 1 `mobile`. One login too many replaces the device of that type that was refreshed longest ago; while refresh isn't built, that is the oldest login. Refusing instead would keep someone who lost their phone out for up to 7 days.
- The same device logging in again takes its own place.
- The type is what the app says, not proof. A lie never gives more than both limits together.
- The settings are read at start. After a restart with a lower limit, places above it are refused at the next check.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Unknown, expired and replaced tokens, and signed-out ones when logout is built, give the same answer |
| 2 | No session survives a new status (or a new password, when that is built), also when a login runs at the same moment. With the session cache: on other servers at most `session_ttl` |
| 3 | Parallel logins never use more places than allowed |
| 4 | A database error never lets anyone in |
| 5 | `WithAAL(2)` refuses AAL1, and AAL2 older than `aal2_max_age` |
| 6 | Planned, refresh: works once, and a stolen token without the device key ends the session |

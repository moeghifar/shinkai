# Module: session

- [How a session lives](#how-a-session-lives)
- [Check](#check)
- [Refresh](#refresh)
- [Lost device key](#lost-device-key)
- [Devices](#devices)
- [Acceptance tests](#acceptance-tests)

**Built:** creating a session, checking it, refreshing it, ending it ([Logout](../logout/README.md)) and the list of devices in Go.

## How a session lives

A session starts with a complete [login](../login/README.md#creating-the-session). It has two tokens, both 32 random bytes:

| Token | Lives | Used for |
|---|---|---|
| access token | 1 hour (`access_ttl`) | every request |
| refresh token | until it is used, at most 7 days after the login (`max_age`) | a new pair of tokens, once |

With a refresh about once an hour, a person stays signed in for 7 days. Then they log in again.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Active: login complete
    Active --> Active: refresh, signed by the device
    Active --> Ended: max_age after the login
    Active --> Ended: idle_timeout without a refresh
    Active --> Ended: logout, or sign out everywhere
    Active --> Ended: refresh token used with a wrong device key
    Active --> Ended: place taken by a new device
    Active --> Ended: PIN or MFA reset by your app
    Active --> Ended: account no longer active
    Active --> Ended: planned, new password
```

There is no JWT: the database decides. Ending a session works at once, on every server, unless you turn on the [session cache](#session-cache).

**A session that ended is deleted.** Logout, a wrong device key, a reset of PIN or MFA and a new status delete the row at once. A session that only ran out of time is deleted by the hourly [clean-up](../../architecture/database.md#cleaning-up). A session never comes back: when a suspension ends, the person logs in again.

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

`expires_at` is the end of the access token. `refresh_until` is the last moment a refresh can work: `max_age` after the login, or `idle_timeout` after the last refresh, whichever is earlier.

Otherwise 401 `SESSION-INVALID`, without saying why. A database failure is 500 `SESSION-FAILED` and never counts as signed in.

**Step by step**

| # | Step | If not | Cost |
|---|---|---|---|
| 1 | exactly one token: a cookie and a bearer token together are refused. Another scheme, such as `Basic`, is ignored | 401 | none |
| 2 | the token has the right form, 43 characters | 401 | none |
| 3 | look in the memory of this server, if the [session cache](#session-cache) is on | go on | none |
| 4 | ask the database; equal checks at the same time share one query | 401, or 500 if it fails | one query |
| 5 | `aal` is shown as 1 if the MFA is older than `aal2_max_age` | | none |

Wrong tokens are not counted and block nobody: a token has 256 random bits. A request without a token gives no event, because every visitor who isn't signed in causes one. **A token that is unknown or has ended gives an event** (`session`, `SESSION-INVALID`, reason `unknown_token`), at most 10 a minute for one IP address, so a flood can't fill your log. The same counts for refresh and logout. An unknown token and an ended one can't be told apart, in the answer or in time: an ended session is not in the database any more. A failure, and two tokens at once, give an event too.

**What the query checks:** the hash of the token, `expires_at`, `session_version`, the status of the account, and that the place is within `max_devices`.

| You want | Code |
|---|---|
| protect a page | `app.Get("/profil", sk.RequireSession(), handler)`, then `shinkai.SessionFrom(c)` |
| ask for MFA | `sk.RequireSession(shinkai.WithAAL(2))` |
| check it yourself | `sk.Session.Check(ctx, token)` |
| new tokens | `sk.Session.Refresh(ctx, call, cookie)` |
| end one session, or all of a person | `sk.Session.End(ctx, token)`, `sk.Session.EndAll(ctx, accountID)` |
| the devices of a person | `sk.Session.List(ctx, accountID, currentSessionID)` |

`RequireSession` says **who** the person is. What they may do is up to your code. It does the steps above, and:

- With the cookie, everything except `GET`, `HEAD` and `OPTIONS` needs an allowed `Origin`, otherwise 403 `ORIGIN-FORBIDDEN`. A request with an `Upgrade` header needs it too: a WebSocket starts as a `GET`, also from other websites.
- `WithAAL(2)` answers 403 `MFA-REQUIRED` if `aal` is 1. See [AAL](../login/README.md#creating-the-session).

**The query.** `$1` is the token hash, `$2` and `$3` are the places for web and mobile.

```sql
SELECT s.id, s.account_id, s.device_type, s.methods, s.aal, s.mfa_proved_at, s.created_at, s.refreshed_at, s.expires_at, clock_timestamp()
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
| by Shinkai on this server: logout, sign out everywhere, refresh (the old access token), a wrong device key, a reset of PIN or MFA | at once | at once |
| on another server, by a command such as `account`, or with your own SQL, such as a suspension | at once | after `session_ttl` at the latest |

- The time counts from the start of the query. Using the session doesn't make it longer.
- A session never works after `expires_at`, and AAL2 ends on time.
- Only found sessions are kept, by the hash of the access token. "Not found" and errors are always asked again.
- **Only the check reads the cache.** Refresh and logout always ask the database, so a refresh token that has ended never works, on any server.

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

`POST /v1/session/refresh` gives a new access token and a new refresh token, without a new login. **A refresh token alone is useless:** the call must be signed by the device key of the session.

| | `web` | `mobile` |
|---|---|---|
| Refresh token | the cookie `__Host-shinkai-refresh`, sent by the browser | in the body: `refresh_token` |
| Body | `{ "refresh_nonce": "<43 characters>" }`, or `{}` if the page doesn't know the nonce | `{ "refresh_token": "<43 characters>" }` |
| `Origin` | needed | must not be sent |
| `Device-Signature` | over 2 lines: `shinkai/v1/session/refresh`, and the SHA-256 of the body as base64url | the same |
| New tokens | in two cookies, set by the server | in the body |

`refresh_nonce` is the SHA-256 of the refresh token, under a fixed name. A web page needs it because scripts can't read the cookie, and without it the page would sign the same empty body every time: a recorded signature would then work for ever. The login and every refresh give the nonce of the newest token. A mobile app signs the token itself, so it needs no nonce.

```http
POST /v1/session/refresh
Origin: https://app.example.com
Cookie: __Host-shinkai-refresh=<token>
Device-Signature: <86 characters>

{ "refresh_nonce": "<43 characters>" }
```

```http
HTTP/1.1 200 OK
Set-Cookie: __Host-shinkai=<new token>; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax
Set-Cookie: __Host-shinkai-refresh=<new token>; Max-Age=601200; Path=/; HttpOnly; Secure; SameSite=Strict

{
  "session_id": "01a2bd04-0d9a-7e51-9bf4-1aa32cf62ba7",
  "account_id": "01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe",
  "device_type": "web",
  "methods": ["identifier_password", "mfa_authenticator"],
  "aal": 2,
  "expires_at": "2026-12-29T05:00:00Z",
  "refresh_until": "2027-01-05T03:00:00Z",
  "refresh_nonce": "<43 characters, of the new token>"
}
```

The answer has the same fields as a login. `mobile` also gets `access_token` and `refresh_token`, and no cookies.

**What the server does**

| # | Step | If not |
|---|---|---|
| 1 | request from an allowed website, as in the login. Content type `application/json`, no `Content-Encoding`, `Device-Signature` at most once, at most 8 KiB | 403 `ORIGIN-FORBIDDEN`, 400 `SESSION-VALIDATION` |
| 2 | limit per IP, `rate_limit.refresh_per_ip`, shared with the logout | 429 `SESSION-RATE-LIMITED` |
| 3 | JSON, only known fields, each once. `web` sends no `refresh_token`, `mobile` no `refresh_nonce` | 400 `SESSION-VALIDATION` |
| 4 | find the session by the hash of the refresh token: the current one, or the one before it | 401 `SESSION-INVALID`, and an event |
| 5 | the signature is of the device key of this session, over this call and this body | **the session is ended**, 401 `SESSION-INVALID`, and the event `refresh` with the reason `wrong_device` |
| 6 | the token travelled the way of its device type: a `web` session by cookie, a `mobile` one in the body | 403 `ORIGIN-FORBIDDEN` |
| 7 | `web`: `refresh_nonce` is the nonce of the token in the cookie | 409 `SESSION-NONCE-OLD` with `meta.refresh_nonce`: sign again with that one |
| 8 | one statement replaces both tokens, only if the session is still alive: see below | 401 `SESSION-INVALID`, and an event |

Step 8 changes the row only if all of this is true at that moment: the token is the current one, or the one before it and not older than `retry_window`; the login is not longer ago than `max_age`; the last refresh is not longer ago than `idle_timeout`; `session_version` is the one of the account; the account is active; the place is within `max_devices`. So a refresh can't race with a logout, a suspension or a reset: whoever comes second finds the row gone or changed.

**Rules**

- **The old refresh token works once.** The refresh replaces both tokens. The old access token stops working at once, also before its hour is over.
- **A wrong device key ends the session.** Somebody who has the refresh token but not the device is a thief, or the device lost its key. Both get the same 401 as for an unknown token, the session is deleted, and `OnEvent` gets `refresh`, `SESSION-INVALID`, `wrong_device` with the account. A missing signature counts as a wrong one.
- **Two tabs and a reloaded page are not theft.** Tab A refreshes, and the browser now holds the new cookie. Tab B still knows the old nonce, and a reloaded page knows none. Both sign what they have, with the right key. The answer is 409 `SESSION-NONCE-OLD` with the nonce of the cookie in `meta.refresh_nonce`. The page signs that and calls again. Nothing is ended and nothing is replaced by the 409.
- **A lost answer can be repeated.** If the answer of a refresh never arrived, the device still has the old token. Within `retry_window` (60 seconds) after the first refresh the old token works again and gives another new pair. The pair of the lost answer is dead. After `retry_window` the old token is refused with 401, and the session stays, if the key was right.
- **Never later than login + `max_age`.** The new access token ends after `access_ttl`, or at that moment if it comes first.
- **`idle_timeout`:** no refresh after this long without one. The default is 168 hours, as long as the default `max_age`, so it changes nothing until you lower it. If you raise `max_age`, raise it too: otherwise a session ends after 7 days without a refresh.
- **The MFA time is not renewed.** `aal` falls to 1 when the MFA proof of the login is older than `aal2_max_age`, however often the session is refreshed.
- **40 refreshes at once leave exactly one working pair.** They wait for each other at the row. Each one gets an answer, and only the tokens of the last one work.
- `web`: a failed refresh never clears the cookies. Another tab may just have got good ones.

**What a replayed request can do.** A recorded refresh request is the cookie or token, the body and the signature together. It works again only within `retry_window` after the first use. Later the nonce or the token is old, and nothing can be signed without the device. A request that was recorded but never reached the server works once when it is sent later, as long as the device hasn't refreshed since: the body carries no time. Both need somebody who reads the traffic inside TLS, or the device itself.

| Answer | When |
|---|---|
| 200 | new tokens |
| 400 `SESSION-VALIDATION` | the body is wrong |
| 401 `SESSION-INVALID` | no token, an unknown or ended one, a wrong device key, or the session is over. Log in again |
| 403 `ORIGIN-FORBIDDEN` | request from another website, or a token that travelled the wrong way |
| 409 `SESSION-NONCE-OLD` | `web`: sign `meta.refresh_nonce` and call again |
| 429 `SESSION-RATE-LIMITED` | too many refreshes and logouts from this IP address. `Retry-After` says how long |
| 500 `SESSION-FAILED` | the database failed. Try again with the same token |

In Go: `sk.Session.Refresh(ctx, call, cookie)`. `call` is a `SignedCall` as in the login, `cookie` is the refresh token from the cookie for `web`, and empty for `mobile`.

## Lost device key

The private key never leaves the device. When it is gone, nothing can bring it back:

| What happened | The session | The next login |
|---|---|---|
| browser data cleared | the cookies are gone too. The row stays until it runs out of time, or until the next login of this type takes its place | a new key, so a **new device** |
| new phone, app installed again | the tokens are gone with the key | a new device |
| the key is gone but the refresh token is still there | the first refresh is signed by another key: the session is ended | a new device |

A new device means: the person gets the notice `new_device`, the counts of wrong tries for unknown devices apply, and it takes a place of its type. With the default of one place, the old session of that type ends with the login. Until then an access token that the device still has keeps working for the rest of its hour, because a check needs no signature. There is no way to move a session to a new key: that would be the way in for a thief with the refresh token.

## Devices

- `max_devices` counts per type, **by default 1 `web` and 1 `mobile`**. That is the strict choice: a stolen session is pushed out by the next login of the owner, and a person has at most two sessions to lose. Raise it if your people use two browsers at the same time.
- **One login too many replaces the session of that type that was refreshed longest ago.** Its row is overwritten in the transaction of the login, so both of its tokens stop working at once. Refusing the new login instead would keep someone who lost their phone out for up to 7 days.
- The same device logging in again takes its own place.
- The type is what the app says, not proof. A lie never gives more than both limits together.
- The settings are read at start. After a restart with a lower limit, places above it are refused at the next check.
- **Known devices** are those that logged in within the last 90 days. They have their own counts of wrong tries. The clean-up deletes a device that was not used for a login for 90 days.

**The list of devices.** `sk.Session.List(ctx, accountID, currentSessionID)` returns the sessions of a person that still work or can still be refreshed: the session id, the device type, when it logged in, when it was last refreshed, the browser or app name, and whether it is the calling session. There is no HTTP call for it yet.

For this list a session stores two things about the device, at the login and at every refresh:

| Stored | As | Why |
|---|---|---|
| `User-Agent` | text, without control characters, cut at 200 characters | so a person can recognise "Firefox on Linux" |
| IP address | only a keyed hash (HMAC-SHA256 with the lookup key), never the address | to tell later whether two uses came from the same address. Nobody can read the address from it, also not with a copy of the database |

Neither of them ever decides anything: a changed browser name or address doesn't end a session.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Unknown, expired, replaced and signed-out tokens give the same answer |
| 2 | No session survives a new status (or a new password, when that is built), also when a login or a refresh runs at the same moment, and also after the status is active again. With the session cache: on other servers at most `session_ttl` |
| 3 | Parallel logins never use more places than allowed |
| 4 | A database error never lets anyone in |
| 5 | `WithAAL(2)` refuses AAL1, and AAL2 older than `aal2_max_age`, also after a refresh |
| 6 | Refresh works once, and again only within `retry_window`. 40 at once leave one working pair |
| 7 | A refresh token without the device key gives nothing and ends the session. The right key with an old nonce ends nothing |
| 8 | No refresh after `max_age`, after `idle_timeout`, after a logout or after an account change, also when they happen at the same moment |
| 9 | A lost device key: the session is dead and the device counts as new |
| 10 | All of this also with the session cache on |

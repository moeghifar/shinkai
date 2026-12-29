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

There is no session cache and no JWT. Ending a session works at once, on every server.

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
| 2 | No session survives a new password or status, also when a login runs at the same moment |
| 3 | Parallel logins never use more places than allowed |
| 4 | A database error never lets anyone in |
| 5 | `WithAAL(2)` refuses AAL1, and AAL2 older than `aal2_max_age` |
| 6 | Refresh: works once, and a stolen token without the device key ends the session |

# Module: logout

- [Sign out this device](#sign-out-this-device)
- [Sign out everywhere](#sign-out-everywhere)
- [When it takes effect](#when-it-takes-effect)
- [Acceptance tests](#acceptance-tests)

**Built.** A logout ends the session for real: the row with both tokens is deleted in the database, not only the cookie in the browser.

## Sign out this device

`POST /v1/logout`, without a body and without `Device-Signature`. The session is named by any of its tokens:

| | `web` | `mobile` |
|---|---|---|
| Token | the cookies `__Host-shinkai` and `__Host-shinkai-refresh`, whichever the browser still has | `Authorization: Bearer` with the access token or the refresh token |
| `Origin` | needed | must not be sent |

The refresh token is the better one to send: it still names the session after the access token ran out, and after a refresh whose answer was lost.

```http
HTTP/1.1 204 No Content
Set-Cookie: __Host-shinkai=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax
Set-Cookie: __Host-shinkai-refresh=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict
```

| Answer | When |
|---|---|
| 204 | signed out, or there was no session, or it was gone already. Safe to repeat. For `web` the answer removes both cookies |
| 403 `ORIGIN-FORBIDDEN` | request from another website, or cookies without an allowed `Origin`. Nothing is ended and no cookie is changed |
| 429 `SESSION-RATE-LIMITED` | too many refreshes and logouts from this IP address (`rate_limit.refresh_per_ip`) |
| 500 `SESSION-FAILED` | the database failed. The cookies are kept, otherwise the person would believe they are signed out |

- It is a `POST`, so a link or image on another page can't sign anyone out. The `Origin` is checked as for every call, and the refresh cookie is `SameSite=Strict`.
- **No signature is needed.** Signing out must also work for a device that lost its key. The price: somebody who has a token of the session can end it. They can't do more with a logout.
- A token in the address (`?token=`) or in the body is never read.
- The device stays known for 90 days, so its own counts of wrong tries keep working.
- Other devices stay signed in.
- A token that names no session gives 204 and an event, at most 10 a minute for one IP address: see [Check](../session/README.md#check).

In Go: `sk.Session.End(ctx, token)`.

## Sign out everywhere

`POST /v1/logout/all` ends **every** session of the person, on all devices, this one too. It needs a session that works: the cookie `__Host-shinkai` with an allowed `Origin`, or `Authorization: Bearer` with the access token. No body, no `Device-Signature`.

| Answer | When |
|---|---|
| 204 | every session of the account is ended. For `web` the answer removes both cookies |
| 401 `SESSION-INVALID` | no session that works. Nothing was ended: refresh first, or log in |
| 403 `ORIGIN-FORBIDDEN` | request from another website |
| 429 `SESSION-RATE-LIMITED` | too many refreshes and logouts from this IP address |
| 500 `SESSION-FAILED` | the database failed. The cookies are kept |

In one transaction it deletes all sessions, raises `session_version` and `login_version`, and forgets the known devices. So:

- running logins of the person end too, on every device
- every device counts as new at its next login, this one too: the person gets the notice `new_device`, and the counts for unknown devices apply. This is meant for "somebody else may be in my account", and a stolen device must not stay known

In Go: `sk.Session.EndAll(ctx, accountID)`. It needs no session, so your own admin page can use it.

## When it takes effect

| | Without the session cache | With `cache.session_ttl` above `0s` |
|---|---|---|
| the refresh token | at once, on every server | at once, on every server: refresh never reads the cache |
| the access token, on the server that did the logout | at once | at once |
| the access token, on other servers | at once | after `cache.session_ttl` at the latest, 60 seconds at most |

A check that arrives while the logout runs can still share a query that started just before it. That lasts as long as this one query: see [Session cache](../session/README.md#session-cache).

## Acceptance tests

| # | Test |
|---|---|
| 1 | After a logout, both tokens are refused at once, on every server. With the session cache: the access token on other servers after `session_ttl` at the latest |
| 2 | Logging out twice, or without a session, gives 204 |
| 3 | The person's other devices stay signed in. After "sign out everywhere" none is |
| 4 | A request from another website gives 403, and the session keeps working |
| 5 | A database failure gives 500 and keeps the cookies |
| 6 | A logout and 40 refreshes at the same moment: no session is left |

# Module: logout

> Outline. Built right after the login.

End the session of this device, for real: the tokens are deleted in the database, not only the cookie in the browser.

`POST /v1/logout`, without a body. The cookie or `Authorization: Bearer` names the session.

| Answer | When |
|---|---|
| 204 | signed out, or there was no session. Safe to repeat |
| 403 `ORIGIN-FORBIDDEN` | request from another website |
| 500 `SESSION-FAILED` | the database failed. The cookies are kept, otherwise the person would believe they are signed out |

- It works at once on every server. With the [session cache](../session/README.md#session-cache), other servers may accept the access token up to `cache.session_ttl` longer.
- It is a `POST`, so a link or image on another page can't sign anyone out.
- The device stays known for 90 days, so its own counts keep working. Signing out a device **from another one** also forgets it.
- Other devices stay signed in. A new password or status signs out all of them.

## Acceptance tests

| # | Test |
|---|---|
| 1 | After a logout, both tokens are refused at once, on every server. With the session cache: on other servers after `session_ttl` at the latest |
| 2 | Logging out twice, or without a session, gives 204 |
| 3 | The person's other devices stay signed in |
| 4 | A request from another website gives 403, and the session keeps working |
| 5 | A database failure gives 500 and keeps the cookies |

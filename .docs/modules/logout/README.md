# Module: logout

> **Not built yet.** This is the plan. `POST /v1/logout` answers 404 today, and a session ends by itself after `access_ttl`, 1 hour by default. When it comes: [next release](../../next-release.md).

It will end the session of this device, for real: the tokens will be deleted in the database, not only the cookie in the browser.

`POST /v1/logout`, without a body. The cookie or `Authorization: Bearer` will name the session.

| Answer | When |
|---|---|
| 204 | signed out, or there was no session. Safe to repeat |
| 403 `ORIGIN-FORBIDDEN` | request from another website |
| 500 `SESSION-FAILED` | the database failed. The cookies will be kept, otherwise the person would believe they are signed out |

- It will work at once on every server. With the [session cache](../session/README.md#session-cache), other servers may accept the access token up to `cache.session_ttl` longer.
- It will be a `POST`, so a link or image on another page can't sign anyone out.
- The device will stay known for 90 days, so its own counts keep working. Signing out a device **from another one** will also forget it.
- Other devices will stay signed in. A new password or status will sign out all of them.

## Acceptance tests

For the time when it is built:

| # | Test |
|---|---|
| 1 | After a logout, both tokens are refused at once, on every server. With the session cache: on other servers after `session_ttl` at the latest |
| 2 | Logging out twice, or without a session, gives 204 |
| 3 | The person's other devices stay signed in |
| 4 | A request from another website gives 403, and the session keeps working |
| 5 | A database failure gives 500 and keeps the cookies |

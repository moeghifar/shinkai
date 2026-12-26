# Module: logout

- [Objective](#objective)
- [API](#api)
- [Go usage](#go-usage)
- [Settings](#settings)
- [Logic](#logic)
- [Queries](#queries)
- [Errors](#errors)
- [Security](#security)
- [Acceptance tests](#acceptance-tests)

## Objective

End the session of this device, for real: the session is deleted in the database, not only the cookie in the browser.

## API

### Request

`POST /v1/logout`, without a body. The cookie or the bearer token identifies the session.

```http
POST /v1/logout
Cookie: __Host-shinkai=<43 characters>
```

It is a `POST` so that a link or an image on another page can't sign anyone out.

### Response: 204

No body. With cookies, the cookie is removed. The answer is also 204 when there was no session, so it is safe to repeat.

## Go usage

| Way | Code |
|---|---|
| xttp | included in `sk.Mount(...)` |
| Fiber | `app.Post("/keluar", sk.LogoutHandler())` |
| Direct | `sk.Session.Logout(ctx, token)` |

After a direct call, remove the cookie yourself if you set one.

## Settings

`Session.Transport`, for the whole project.

## Logic

```mermaid
flowchart TD
    A[request] --> B{"cookies, and from<br/>another site?"}
    B -- yes --> B1[403 LOGIN-FORBIDDEN]
    B -- no --> C["delete the session<br/>by the token's hash"]
    C -- database failed --> C1[500 SESSION-FAILED]
    C -- done, or nothing to delete --> D["clear this server's cache,<br/>remove the cookie"]
    D --> E[204]
```

1. With cookies, refuse a request from another site.
2. Delete the session by the token's hash and clear it from this server's cache.
3. Remove the cookie.

**Good to know**
- Other servers may accept the session for up to 1 more second, because of their [cache](../../architecture/database.md#cache).
- To sign out **every** device, [change the password](../account/README.md#setpassword) or [disable the account](../account/README.md#setstatus).

## Queries

```sql
DELETE FROM shinkai_sessions WHERE token_hash = $1;
```

## Errors

| Status | Code | When |
|---|---|---|
| 403 | `LOGIN-FORBIDDEN` | request from another site, with cookies |
| 500 | `SESSION-FAILED` | the database failed; the session may still work, so try again |

If the database fails, the cookie is kept. Otherwise the user would believe they are signed out while the session still works.

## Security

- Another website can't sign a user out, because requests from other sites are refused.
- The reply doesn't say whether the session existed.

## Acceptance tests

| # | Test |
|---|---|
| 1 | After a logout, the same token gives `SESSION-INVALID` on this server at once |
| 2 | Logging out twice, or without a session, gives 204 |
| 3 | The user's other devices stay signed in |
| 4 | With cookies, a request from another site gives 403 and the session keeps working |
| 5 | A database failure gives 500 and keeps the cookie. **Not tested in the prototype yet** |

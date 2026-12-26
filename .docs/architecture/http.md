# HTTP conventions

These rules apply to every endpoint. The exact contract is in [openapi.yaml](../openapi.yaml).

## Endpoints

| Method and path | Module | Success |
|---|---|---|
| `POST /v1/login` | [Login](../modules/login/README.md) | 200 with the session |
| `GET /v1/session` | [Session](../modules/session/README.md) | 200 with who is signed in |
| `POST /v1/logout` | [Logout](../modules/logout/README.md) | 204 |

Paths are shown as mounted with `sk.Mount(api.Group("/v1"))`. With Fiber you choose them yourself.

## Requests and replies

| Topic | Rule |
|---|---|
| Request body | `application/json` only, at most 8 KiB, exactly the documented fields, each once |
| Success body | plain JSON, `snake_case` names |
| Error body | JSON:API document, `application/vnd.api+json`, always one error |
| Times | UTC, RFC 3339 |
| Ids | UUIDv7 |
| Caching | every reply has `Cache-Control: no-store` |

**Why so strict about the body?** Unknown and repeated fields are where two programs can read the same request differently, for example a firewall and Shinkai. Refusing them removes that risk. A plain HTML form post is refused too, so the login page must send JSON.

## Session transport

The token that proves a session can travel in two ways. You choose one for the whole project.

| | `Cookie` (default) | `Bearer` |
|---|---|---|
| Client sends | cookie `__Host-shinkai` | `Authorization: Bearer <token>` |
| Login returns the token in | `Set-Cookie`: `Path=/; HttpOnly; Secure; SameSite=Lax` | the JSON field `token` |
| Request from another site | refused with `LOGIN-FORBIDDEN` | not checked, because browsers don't send the token by themselves |

- Choose **`Cookie`** for websites. Scripts on the page can't read the token.
- Choose **`Bearer`** for mobile apps and for programs that call your API.
- `__Host-` cookies need HTTPS. Most browsers make an exception for `localhost`.
- A request counts as coming from another site when it has an `Origin` header whose host differs from the request's own host.

## Errors

```json
{"errors":[{"status":"429","code":"LOGIN-RATE-LIMITED","title":"Too many attempts","meta":{"retry_after":600}}]}
```

- `code` never changes. **Programs decide with it.**
- `title` is text for people. Change it with `Messages`.
- `source.pointer` names the wrong field, `/email` or `/password`, when there is one.
- `meta.retry_after` is the number of seconds to wait. The `Retry-After` header has the same number.
- `id` is the request id, if your app sets one.

### All codes

| Code | Status | Default text | Used by |
|---|---|---|---|
| `LOGIN-VALIDATION` | 400 | Invalid input | login |
| `LOGIN-INVALID` | 401 | Email or password is incorrect | login |
| `LOGIN-FORBIDDEN` | 403 | Request from another site | login, logout |
| `LOGIN-BANNED` | 403 | Login is blocked, please contact support | login, only with `LongBan: shinkai.Permanent` |
| `LOGIN-NOT-FOUND` | 404 | Account not found | login, only with `Show.Response` |
| `LOGIN-RATE-LIMITED` | 429 | Too many attempts | login |
| `LOGIN-FAILED` | 500 | Login could not be completed | login |
| `LOGIN-UNEXPECTED` | 500 | Unexpected error | login, only with `Show.Response` |
| `LOGIN-INFRA` | 503 | Service unavailable | login, only with `Show.Response` |
| `LOGIN-BUSY` | 503 | Server is busy | login |
| `SESSION-INVALID` | 401 | Not signed in | session check |
| `SESSION-FAILED` | 500 | Session could not be checked | session check, logout, cleaning up |
| `ACCOUNT-VALIDATION` | 400 | Invalid input | account, Go only |
| `ACCOUNT-NOT-FOUND` | 404 | Account not found | account, Go only |
| `ACCOUNT-TAKEN` | 409 | Email is already in use | account, Go only |
| `ACCOUNT-FAILED` | 500 | Account could not be changed | account, Go only |

`ACCOUNT-*` codes never appear over HTTP in v1. In Go, test for a code with `shinkai.IsCode(err, shinkai.CodeRateLimited)`.

By default some reasons are replaced before the client sees them. See [What is hidden](security.md#what-is-hidden).

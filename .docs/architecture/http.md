# HTTP conventions

These rules apply to every call. The exact contract is in [openapi.yaml](../openapi.yaml).

## Calls

| Method and path | Does | Page |
|---|---|---|
| `GET /v1/login/options` | what the login page can show | [Login](../modules/login/README.md) |
| `POST /v1/login` | first step | [First step](../modules/login/README.md#first-step) |
| `POST /v1/login/challenge` | sends a code, or gives the text to sign | [Next steps](../modules/login/README.md#answers-and-next-steps) |
| `POST /v1/login/step` | one more step | [Next steps](../modules/login/README.md#answers-and-next-steps) |
| `POST /v1/login/setup` | starts adding a PIN or MFA method that is needed but missing | [Adding a method](../modules/login/pin-and-mfa.md#adding-a-missing-pin-or-mfa-method) |
| `GET /v1/session` | who is signed in | [Session](../modules/session/README.md) |
| `POST /v1/session/refresh` | 1 more hour (outline) | [Session](../modules/session/README.md#refresh) |
| `POST /v1/logout` | ends this session (outline) | [Logout](../modules/logout/README.md) |

Paths are shown as mounted with `sk.Mount(api.Group("/v1"))`. With Fiber you choose them yourself.

## Requests and answers

| Topic | Rule |
|---|---|
| Request body | `application/json` only, at most 8 KiB (16 KiB when a method is added), only known fields, each once, in exactly this spelling |
| Answer | plain JSON, `snake_case`. **For a login, only 200 means signed in** |
| Error | JSON:API document, `application/vnd.api+json`, always one error |
| Times, ids | UTC in RFC 3339; UUIDv7 |
| Tokens, keys, signatures | base64url without `=` |
| Headers | always `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin` and a `Content-Security-Policy` that allows nothing, also when your own app sets no security headers. HSTS is the job of your proxy; the standalone service sends it when it does TLS itself |

**Why so strict?** Unknown and repeated fields are where two programs can read the same request differently, for example a firewall and Shinkai.

## Device signature

Every device has its own key pair (ECDSA P-256). The private key stays in WebCrypto, Secure Enclave or Android Keystore. Signatures use SHA-256 and are 64 bytes.

Every call of a login carries the header `Device-Signature`: the signature over 2 lines.

| Line | What |
|---|---|
| 1 | the name of the call: `shinkai/v1/login` for the first step, then `shinkai/v1/login/step`, `shinkai/v1/login/challenge`, `shinkai/v1/login/setup` |
| 2 | the SHA-256 of the body exactly as sent, as base64url |

Lines are separated by one line feed, with none at the end. The whole body is signed, so a recorded signature can't be used for another guess, another field or another call. The first step is checked with the key in its own body; every later call with the key of the first step. A first step is also refused when `device.signed_at` is more than `device_clock_skew` (5 minutes) away from the server, so a recorded one works only for that long, and only with exactly the same body.

## How tokens travel

| | `web` | `mobile` |
|---|---|---|
| Access token | cookie `__Host-shinkai`, `SameSite=Lax` | in the body, then `Authorization: Bearer` |
| Refresh token | cookie `__Host-shinkai-refresh`, `SameSite=Strict` | in the body |

- Both cookies are `HttpOnly` and `Secure`. Scripts on the page can't read them.
- Desktop and command-line apps use `mobile`.

## Requests from other websites

- `web` must send `Origin`, and it must be the own host or in `trusted_origins`.
- The own host is `public_origin` if you set it, and nothing from the request then. Without it, it is the `Host` header, or `X-Forwarded-Host` from a trusted proxy. Set `public_origin` in production: then no header that a client or a careless proxy passes on can change what counts as "own".
- `mobile` with an `Origin` or `Sec-Fetch-Site` header is refused. So a script in a web page can't call itself `mobile` and get the tokens in the body.
- `RequireSession` checks the `Origin` for your own pages too, for everything except reading.

## Errors

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/vnd.api+json
Retry-After: 120

{"errors":[{"status":"429","code":"PIN-RATE-LIMITED","title":"Please wait","meta":{"retry_after":120}}]}
```
Programs decide with `code`. `title` follows the language of the person.

| Code | Status | When |
|---|---|---|
| `LOGIN-VALIDATION` | 400 | wrong input, device signature or device time (`meta.server_time`) |
| `LOGIN-INVALID` | 401 | in the first step: wrong password, passkey or device lock, unknown address, or the account state forbids login |
| `LOGIN-CODE-INVALID` | 401 | code by message wrong, used or expired |
| `LOGIN-EXPIRED` | 401 | ticket unknown, used, expired or signed by another device: start again |
| `LOGIN-METHOD-OFF` | 403 | this first step isn't in the config |
| `LOGIN-STEP-UNAVAILABLE` | 403 | a needed step isn't possible for this person, such as no verified email or a removed method. Only after a correct first step |
| `LOGIN-RATE-LIMITED` | 429 | too many tries or requests |
| `LOGIN-BUSY` | 503 | too many logins at the same moment |
| `LOGIN-FAILED` | 500 | our fault |
| `ORIGIN-FORBIDDEN` | 403 | request from another website |
| `PIN-INVALID` | 401 | wrong PIN |
| `PIN-RATE-LIMITED` | 429 | waiting time |
| `PIN-LOCKED` | 401 | this login ended, start again |
| `PIN-VALIDATION` | 400 | new PIN too simple, or wrong length |
| `MFA-INVALID` | 401 | in a later step: wrong authenticator or recovery code, passkey or device lock |
| `MFA-RATE-LIMITED` | 429 | too many wrong MFA codes |
| `MFA-REQUIRED` | 403 | a page of your app needs AAL2 |
| `ACCOUNT-VALIDATION`, `ACCOUNT-NOT-FOUND`, `ACCOUNT-FAILED` | 400, 404, 500 | only from the Go functions for accounts |
| `OIDC-FAILED` | 401 | provider refused, or its answer isn't valid. All `OIDC-` codes come with OIDC, not built yet |
| `OIDC-EMAIL-UNVERIFIED` | 403 | the provider gives no verified email |
| `OIDC-EMAIL-EXISTS` | 409 | the email has an account that can't be joined |
| `OIDC-UNKNOWN` | 403 | no account, and creating is off |
| `SESSION-INVALID` | 401 | not signed in, for any reason |
| `SESSION-FAILED` | 500 | our fault; never treated as signed in |

- `meta.retry_after` is the number of seconds to wait; the `Retry-After` header has the same number. A block that only your app can end has neither.
- Unknown address, wrong password and suspended account look the same, see [What is hidden](security.md#what-is-hidden).
- New codes and fields may appear later. A client treats an unknown code by its status.

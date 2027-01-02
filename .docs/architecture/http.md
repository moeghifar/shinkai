# HTTP conventions

These rules apply to every call. The exact contract is in [openapi.yaml](../openapi.yaml).

## Calls

| Method and path | Does | Page |
|---|---|---|
| `GET /v1/login/options` | what the login page can show | [Login](../modules/login/README.md) |
| `POST /v1/login` | first step | [First step](../modules/login/README.md#first-step) |
| `POST /v1/login/challenge` | sends a code, or sends it again. Later also the text to sign for passkey and device lock | [Next steps](../modules/login/README.md#answers-and-next-steps) |
| `POST /v1/login/step` | one more step | [Next steps](../modules/login/README.md#answers-and-next-steps) |
| `POST /v1/login/setup` | starts adding a PIN or MFA method that is needed but missing | [Adding a method](../modules/login/pin-and-mfa.md#adding-a-missing-pin-or-mfa-method) |
| `GET /v1/session` | who is signed in | [Session](../modules/session/README.md) |
| `POST /v1/session/refresh` | a new access and refresh token, signed by the device | [Session](../modules/session/README.md#refresh) |
| `POST /v1/logout` | ends this session | [Logout](../modules/logout/README.md) |
| `POST /v1/logout/all` | ends every session of this person | [Logout](../modules/logout/README.md#sign-out-everywhere) |

Paths are shown as mounted with `sk.Mount(api.Group("/v1"))`. With Fiber you choose them yourself.

## Requests and answers

| Topic | Rule |
|---|---|
| Request body | `application/json` only, at most 8 KiB (16 KiB for `/v1/login/step`), not compressed, only known fields, each once, in exactly this spelling. `/v1/logout` and `/v1/logout/all` have no body, and read none |
| Answer | plain JSON, `snake_case`. **For a login, only 200 means signed in**; 202 means that something is missing. `/v1/login/setup` answers 204 for a PIN: there is nothing to show. A logout answers 204 |
| Error | JSON:API document, `application/vnd.api+json`, always one error |
| Times, ids | UTC in RFC 3339; UUIDv7 |
| Tokens, keys, signatures | base64url without `=` |
| Headers | always `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin` and a `Content-Security-Policy` that allows nothing, also when your own app sets no security headers. HSTS is the job of your proxy; the standalone service sends it when it does TLS itself |

**Why so strict?** Unknown and repeated fields are where two programs can read the same request differently, for example a firewall and Shinkai.

## Device signature

Every device has its own key pair (ECDSA P-256). The private key stays in WebCrypto, Secure Enclave or Android Keystore. Signatures use SHA-256 and are 64 bytes.

Every call of a login, and every refresh, carries the header `Device-Signature`: the signature over 2 lines.

| Line | What |
|---|---|
| 1 | the name of the call: `shinkai/v1/login` for the first step, then `shinkai/v1/login/step`, `shinkai/v1/login/challenge`, `shinkai/v1/login/setup`. For a refresh: `shinkai/v1/session/refresh` |
| 2 | the SHA-256 of the body exactly as sent, as base64url |

Lines are separated by one line feed, with none at the end. The whole body is signed, so a recorded signature can't be used for another guess, another field or another call. The first step is checked with the key in its own body; every later call with the key of the first step; a refresh with the key of its session, which is the key of the login that made it. A first step is also refused when `device.signed_at` is more than `device_clock_skew` (5 minutes) away from the server, so a recorded one works only for that long, and only with exactly the same body.

## How tokens travel

| | `web` | `mobile` |
|---|---|---|
| Access token | cookie `__Host-shinkai`, `SameSite=Lax` | in the body, then `Authorization: Bearer` |
| Refresh token | cookie `__Host-shinkai-refresh`, `SameSite=Strict` | in the body |

- Both cookies are `HttpOnly` and `Secure`. Scripts on the page can't read them.
- A request with the cookie and a Bearer token at the same time, or with two of either, is not signed in: Shinkai doesn't guess which one counts.
- The refresh token is read only by `/v1/session/refresh` and `/v1/logout`. It is never an access token.
- A refresh sets both cookies again. The access cookie lives until `expires_at`, the refresh cookie until `refresh_until`. A logout removes both, with `Max-Age=0`.
- A token in the address (`?token=`) is never read, by no call.
- Desktop and command-line apps use `mobile`.

## Requests from other websites

- `web` must send `Origin`, and it must be the own host or in `trusted_origins`.
- The own host is `public_origin` if you set it, and nothing from the request then. Without it, it is the `Host` header, or `X-Forwarded-Host` from a trusted proxy. Set `public_origin` in production: then no header that a client or a careless proxy passes on can change what counts as "own".
- `mobile` with an `Origin` or `Sec-Fetch-Site` header is refused. So a script in a web page can't call itself `mobile` and get the tokens in the body.
- `/v1/logout` and `/v1/logout/all` need the `Origin` when the cookies name the session. Cookies without an allowed `Origin` are 403, and nothing is ended.
- `RequireSession` checks the `Origin` for your own pages too when the session comes from the cookie, for everything except reading. A WebSocket is checked as well: it starts as a `GET`, and another website can start one.
- **Forwarded headers count only from a trusted proxy.** `X-Forwarded-For` is read from the right, only as far as trusted proxies wrote it. An entry that can't be read ends the search at the last trusted proxy.
- Shinkai checks the origin but sends no CORS headers. The standalone service sends them for `trusted_origins`; in your own app you set CORS with `AllowCredentials`.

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
| `LOGIN-EXPIRED` | 401 | ticket unknown, used, expired or signed by another device, or the account has changed since: start again |
| `LOGIN-METHOD-OFF` | 403 | this first step isn't in the config |
| `LOGIN-STEP-UNAVAILABLE` | 403 | a needed step isn't possible for this person, such as no verified email or a removed method. Only after a correct first step |
| `LOGIN-RATE-LIMITED` | 429 | too many tries or requests |
| `LOGIN-BUSY` | 503 | too many logins at the same moment. The try isn't counted. `Retry-After` and `meta.retry_after` say when to send the same call again |
| `LOGIN-FAILED` | 500 | our fault |
| `ORIGIN-FORBIDDEN` | 403 | request from another website |
| `PIN-INVALID` | 401 | wrong PIN. With `meta.retry_after` when this wrong PIN started a wait |
| `PIN-RATE-LIMITED` | 429 | waiting time |
| `PIN-LOCKED` | 401 | this login ended, start again |
| `PIN-VALIDATION` | 400 | new PIN too simple, or wrong length |
| `MFA-INVALID` | 401 | in a later step: wrong authenticator or recovery code, passkey or device lock. With `meta.retry_after` when this wrong code started a wait |
| `MFA-RATE-LIMITED` | 429 | too many wrong MFA codes: waiting time. The ticket stays |
| `MFA-LOCKED` | 401 | too many wrong authenticator codes: this login ended, start again |
| `MFA-REQUIRED` | 403 | a page of your app needs AAL2 |
| `ACCOUNT-VALIDATION`, `ACCOUNT-NOT-FOUND`, `ACCOUNT-FAILED` | 400, 404, 500 | only from the Go functions for accounts |
| `OIDC-FAILED` | 401 | provider refused, or its answer isn't valid. All `OIDC-` codes come with OIDC, not built yet |
| `OIDC-EMAIL-UNVERIFIED` | 403 | the provider gives no verified email |
| `OIDC-EMAIL-EXISTS` | 409 | the email has an account that can't be joined |
| `OIDC-UNKNOWN` | 403 | no account, and creating is off |
| `SESSION-INVALID` | 401 | not signed in, for any reason |
| `SESSION-FAILED` | 500 | our fault; never treated as signed in, and never as signed out |
| `SESSION-VALIDATION` | 400 | refresh: wrong input |
| `SESSION-NONCE-OLD` | 409 | refresh from a browser: the signature is right, the nonce is not the one of the cookie. Sign `meta.refresh_nonce` and call again |
| `SESSION-RATE-LIMITED` | 429 | too many refreshes and logouts from this IP address |

- With 429 and with 503 `LOGIN-BUSY`, `meta.retry_after` is the number of seconds to wait; the `Retry-After` header has the same number. A block that only your app can end has neither.
- 401 `PIN-INVALID` and `MFA-INVALID` have the same two when this wrong try started a wait: the next try before that time gets the 429. They come only after a proven first step, so they tell nothing about an address.
- Some answers come from xttp and not from Shinkai, with codes such as `HTTP-429`: unknown paths, a body above Fiber's own limit, and xttp's limit of 100 requests a second per IP. The standalone service switches that last limit off.
- Unknown address, wrong password and suspended account look the same, see [What is hidden](security.md#what-is-hidden).
- New codes and fields may appear later. A client treats an unknown code by its status.

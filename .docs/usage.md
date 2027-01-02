# Using the API: what do I call next?

This page is for whoever builds the login page or the app. It covers the login, and what comes after it: staying signed in and signing out. All fields are in [openapi.yaml](openapi.yaml), all rules on the [login page](modules/login/README.md).

- [Before the first login](#before-the-first-login)
- [The one rule](#the-one-rule)
- [If the state is X, call Y](#if-the-state-is-x-call-y)
- [Why no step can be skipped](#why-no-step-can-be-skipped)
- [What each call is for](#what-each-call-is-for)
- [Examples](#examples)
- [The same loop for every login](#the-same-loop-for-every-login)
- [After the login](#after-the-login)
- [When something is wrong](#when-something-is-wrong)
- [Signing](#signing)

Every scenario with its real requests and answers: [recorded login flows](flows.md).

## Before the first login

1. **Shinkai runs**, as a service or inside your Go app: see the [README](../README.md).
2. **The person exists, and the email or phone is marked as verified.** Otherwise the login answers as for an unknown address. There is no signup call yet. With the service: `shinkai account create --data '{"email":"budi@example.com"}' --verified email`, with the password in `SHINKAI_PASSWORD` or on stdin. In Go: `sk.Account.Create` with `shinkai.WithVerified("email")` and `shinkai.WithPassword(...)`.
3. **The device has a key pair**, and your app can sign with it: see [Signing](#signing).
4. **You know your device type.** A browser is `web`: it sends `Origin`, which must be the address of Shinkai itself (`public_origin`) or in `trusted_origins`. Everything else is `mobile` and must not send `Origin` or `Sec-Fetch-Site`.

## The one rule

You always start with `POST /v1/login`. Then look at the status:

| Status | Meaning | You do |
|---|---|---|
| **200** | signed in | finished |
| **202** | correct so far, something is missing | do what `next` says |
| 4xx, 5xx | not accepted | see [When something is wrong](#when-something-is-wrong) |

**You never decide the next step yourself.** The server knows the config and the account, and tells you in `next`:

```json
{ "ticket": "<43 characters>", "expires_in": 900, "next": { "action": "verify", "methods": ["pin"] } }
```

- `ticket` stands for this unfinished login. Send it with the next call. It isn't a session: it opens nothing in your app.
- `action` is `verify` (the person proves something) or `setup` (the person has to add something first).
- `methods` are the ways to do it. If there are several, the person chooses one.

## If the state is X, call Y

The server keeps the state of each login. You read it from the last answer:

| State | How you see it | You call | Then |
|---|---|---|---|
| **1. Start** | no ticket yet | `/login` | read the answer |
| **2. Code needed** | 202, `verify`, `email_otp` or `phone_otp`, **without `sent`** | **`/challenge`** | state 3 |
| **3. Code asked for** | 202 with `sent` | `/step` with the code. "Send again": `/challenge` | read the answer. With `"sent": false` no new code was sent: wait `resend_after` seconds, then `/challenge` |
| **4. PIN needed** | 202, `verify`, `pin` | `/step` with the PIN | read the answer |
| **5. MFA needed** | 202, `verify`, `mfa_authenticator`, maybe also `recovery_code` | `/step` with the code | read the answer |
| **6. New PIN needed** | 202, `setup`, `pin` | `/step` with the new PIN | read the answer |
| **7. Authenticator missing** | 202, `setup`, `mfa_authenticator` | **`/setup`**, show the QR code, then `/step` with the code from the app | state 8: this is always the last step |
| **8. Signed in** | **200** | your app, `GET /v1/session`, and `/session/refresh` before the access token ends: see [After the login](#after-the-login) | state 1, when the session ends or the person signs out |
| **Ended** | 401 `LOGIN-EXPIRED`, `PIN-LOCKED` or `MFA-LOCKED` | `/login` | start again |

**"Read the answer"** means: a 202 is again one of the states 2 to 7, a 200 is state 8. Which one follows depends on your config and on the person, so don't build a fixed order into your app.

```mermaid
stateDiagram-v2
    state "Something is missing (202, states 2 to 7)" as Missing
    state "Signed in (200)" as SignedIn
    [*] --> Start
    Start --> Missing: login
    Start --> SignedIn: login
    Missing --> Missing: step, challenge or setup
    Missing --> SignedIn: step
    Missing --> Start: ended or too late
    SignedIn --> Start: session ended
```

**What if I call the wrong one?** Nothing happens to the login: you get 400 `LOGIN-VALIDATION`, the state stays the same, and it doesn't count as a wrong code or PIN. It does count as a request for the limit per IP.

| Example | Answer |
|---|---|
| MFA code while the PIN is needed | 400 `LOGIN-VALIDATION` |
| `/setup` when the person already has an authenticator | 400 `LOGIN-VALIDATION` |
| `/step` for a new authenticator, without `/setup` before | 400 `LOGIN-VALIDATION` |
| `/challenge` when no code is needed | 400 `LOGIN-VALIDATION` |
| the same correct step twice, or an old ticket | 401 `LOGIN-EXPIRED` |
| a ticket instead of a session, at `GET /v1/session` | 401 `SESSION-INVALID` |

## Why no step can be skipped

**The state is in the database, not in a cookie and not in the request.** There is nothing in the browser that somebody could change to get further. The ticket is only a random number that finds the row.

At every call with a ticket, the server checks in this order:

| # | Check | Stops |
|---|---|---|
| 1 | the request comes from an allowed website | other websites acting for the person |
| 2 | the ticket exists and isn't too old | made-up and old tickets |
| 3 | the signature is from **the device that started this login**, over this call and this body | stolen tickets, changed requests |
| 4 | the account is still active, and its password, PIN and MFA haven't changed since | logins that should have ended |
| 5 | what is needed **now**, worked out again from the config, the account and the steps done | skipped, repeated or swapped steps |
| 6 | the code or PIN is right, and tries are left | guessing |

After a correct step, checks 4 and 5 run once more with the row locked, and the ticket is replaced. So of 40 equal requests at the same moment only one counts. **A session, and with it the cookies, is only created when nothing is missing anymore.**

| | Ticket, during the login | Cookies, after the login |
|---|---|---|
| Where | in the memory of your page, sent in the body | `__Host-shinkai` and `__Host-shinkai-refresh`, set by the server |
| Can scripts read it? | yes, but it is useless without the key of the device | no (`HttpOnly`) |
| Opens your app? | never | yes |
| Lives | until the next correct step, at most 15 minutes | access: 1 hour. Refresh: until it is used, at most 7 days after the login |

**Why isn't the ticket a cookie?** It isn't needed: the signature protects it already. Without a cookie, another website can't make the browser send it along, and two tabs can't mix up their logins.

**One thing no login can stop:** a bad script on your own login page sees what the person types. See the rules in the [frontend guide](https://github.com/moeghifar/shinkai-web/blob/main/docs/frontend.md#rules-that-keep-it-safe).

These cases are tested against the real service: [steps_test.go](../test/security/steps_test.go) and [web_test.go](../test/security/web_test.go).

## What each call is for

| Call | Use it to | Never needed for |
|---|---|---|
| `POST /v1/login` | start: password, or asking for a code | |
| `POST /v1/login/step` | **send what the person typed**: code, PIN, recovery code | email and password alone |
| `POST /v1/login/challenge` | **send a code**, or send it again | password, PIN, authenticator app |
| `POST /v1/login/setup` | **get the QR code** for a new authenticator app | people who have one already. For a PIN it only answers 204: nothing to show |
| `GET /v1/login/options` | know which login ways are on, before the login | pages with a fixed form |
| `GET /v1/session` | know who is signed in, after the login | |
| `POST /v1/session/refresh` | **stay signed in**: a new access and refresh token, signed by the device | a new login. Never call it to check who is signed in |
| `POST /v1/logout`, `POST /v1/logout/all` | sign out this device, or every device of the person | |

`/challenge` and `/setup` only prepare something. Only `/login` and `/step` can sign somebody in.

## Examples

The config decides which of these you get. The first step always sends `device`, shown only in example 1, and every call is signed, see [Signing](#signing).

### 1. Email and password

Config: `["identifier_password"]`, MFA isn't required, and the person has no authenticator app. **One call.**

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (email, password)
    Shinkai-->>App: 200 signed in
```

```json
{ "method": "identifier_password", "identifier": "budi@example.com", "password": "kopi hitam tanpa gula", "device": { "type": "mobile", "key": "<87 characters>", "signed_at": "2026-12-30T05:37:45Z" } }
```

The 200 for a `mobile` app. On `web` the two tokens are only in the cookies:

```json
{
  "session_id": "01a2c574-5843-74c7-b7cb-6571043670ec",
  "account_id": "01a2c574-5717-7bdc-9eb5-b8e04aa93284",
  "device_type": "mobile",
  "methods": ["identifier_password"],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:46.052446Z",
  "refresh_until": "2027-01-06T05:37:46.052446Z",
  "refresh_nonce": "<43 characters>",
  "access_token": "<43 characters>",
  "refresh_token": "<43 characters>"
}
```

`aal` is 2 after a password and MFA, otherwise 1.

### 2. Code by email, without a password

Config: `["email_otp"]`. `/login` already sends the code.

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (method email_otp, email)
    Shinkai-->>App: 202 verify email_otp, sent true, resend_after 70
    Note over App: the person reads the mail
    App->>Shinkai: POST /login/step (ticket, code)
    Shinkai-->>App: 200 signed in
```

```json
{ "ticket": "<ticket>", "method": "email_otp", "code": "493027" }
```

"Send again" is `POST /v1/login/challenge`. Show the button after `resend_after` seconds:

```json
{ "ticket": "<ticket>", "method": "email_otp" }
```

For `phone_otp`, you can also send `channel`, `sms` or `whatsapp`, to `/login` and `/challenge`. Without it, the first one in the config is used. If `phone_otp` was the first step, "send again" keeps its channel. The answer is 202 with `sent` and `resend_after`. `"sent": false` means it was too early: wait `resend_after` seconds. This can also happen at `/login`, if somebody asked for a code for this address just before. Then this login has no code yet: call `/challenge` after the wait. A new code makes the old one useless.

### 3. Password, then a code by email

Config: `["identifier_password", "email_otp"]`. Here **you** ask for the code, after the password was correct.

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (email, password)
    Shinkai-->>App: 202 verify email_otp, without sent
    App->>Shinkai: POST /login/challenge (ticket, email_otp)
    Shinkai-->>App: 202 sent true, resend_after 70
    App->>Shinkai: POST /login/step (ticket, code)
    Shinkai-->>App: 200 signed in
```

### 4. Password, then a PIN

Config: `["identifier_password", "pin"]`.

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (email, password)
    Shinkai-->>App: 202 verify pin
    App->>Shinkai: POST /login/step (ticket, pin)
    Shinkai-->>App: 200 signed in
```

```json
{ "ticket": "<ticket>", "method": "pin", "pin": "493027" }
```

Somebody without a PIN gets `setup pin` instead. The call is the same, with the PIN they choose. Before that, `next` can ask for a code by email, so that a stolen password isn't enough to set a PIN.

### 5. Password, then the authenticator app

The person already has one. `next` allows a recovery code too, if those are turned on.

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (email, password)
    Shinkai-->>App: 202 verify mfa_authenticator or recovery_code
    App->>Shinkai: POST /login/step (ticket, mfa_authenticator, code)
    Shinkai-->>App: 200 signed in
```

### 6. The longest one: MFA is required, but the person has none

With `mfa.mode: "required"`, and codes by email set up. This happens once for each person. The code by email confirms that it's really them before an authenticator is added.

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (email, password)
    Shinkai-->>App: 202 verify email_otp
    App->>Shinkai: POST /login/challenge
    Shinkai-->>App: 202 sent
    App->>Shinkai: POST /login/step (code from the email)
    Shinkai-->>App: 202 setup mfa_authenticator, NEW ticket
    App->>Shinkai: POST /login/setup (new ticket, mfa_authenticator)
    Shinkai-->>App: 202 secret, otpauth_url
    Note over App: show otpauth_url as a QR code
    App->>Shinkai: POST /login/step (new ticket, code from the app)
    Shinkai-->>App: 200 signed in, with recovery_codes if they are on
```

Show `recovery_codes` now: they never come again.

## The same loop for every login

One loop covers all examples, so a changed config needs no new code. `post` signs and sends; `ask` shows a form.

```js
let res = await post('/v1/login', firstStep)

while (res.status === 202) {
  let { ticket, next, sent } = res.body                // always use the newest ticket
  const method = next.methods.length > 1 ? await ask.choose(next.methods) : next.methods[0]

  if (method.endsWith('_otp') && sent === undefined) {
    await post('/v1/login/challenge', { ticket, method })          // send the code
  }
  if (next.action === 'setup' && method === 'mfa_authenticator') {
    const setup = await post('/v1/login/setup', { ticket, method })
    ask.showQR(setup.body.otpauth_url)
  }

  do {
    const typed = await ask.input(method, next.action)
    res = await post('/v1/login/step', { ticket, method, [method === 'pin' ? 'pin' : 'code']: typed })
  } while (canTryAgain(res))                            // wrong code or PIN: the same ticket still works
}

if (res.status === 200) showApp()
else showError(res)
```

The loop is shortened: `/challenge` and `/setup` can fail too, see below, and `"sent": false` needs a wait and then `/challenge`. For `phone_otp`, `/challenge` can also take the `channel`.

Pages that work: [Shinkai Web](https://github.com/moeghifar/shinkai-web). An example for the command line: [examples/client](../examples/client).

**After the 200:** on `web` the browser keeps the session in cookies that scripts can't read. A `mobile` app gets `access_token` and `refresh_token` and sends `Authorization: Bearer <access_token>`. Keep `refresh_nonce` (web) or `refresh_token` (mobile) for the refresh. If the 200 has `mfa_setup`, tell the person that they'll need MFA from `until` on, or after `logins_left` more logins.

## After the login

| You want | Call | Signed by the device |
|---|---|---|
| know who is signed in | `GET /v1/session` | no |
| stay signed in | `POST /v1/session/refresh`, before `expires_at` | **yes**, as `shinkai/v1/session/refresh` |
| sign out this device | `POST /v1/logout` | no |
| sign out every device of the person | `POST /v1/logout/all` | no |

The access token lasts 1 hour. A refresh gives a new access token and a new refresh token, until `refresh_until`: 7 days after the login by default. Then the person logs in again. All rules: [Session](modules/session/README.md#refresh), [Logout](modules/logout/README.md).

**Refresh, mobile.** The refresh token is in the body, and the body is signed:

```json
{ "refresh_token": "<43 characters>" }
```

The 200 has the same fields as a login. **Store both new tokens at once: the old ones are dead.**

**Refresh, web.** The browser sends the cookie by itself. Your script can't read it, so it signs `refresh_nonce` from the last login or refresh:

```json
{ "refresh_nonce": "<43 characters>" }
```

```js
async function refresh() {
  let res = await post('/v1/session/refresh', { refresh_nonce: nonce })  // signed as shinkai/v1/session/refresh
  if (res.status === 409) {                                               // another tab was first, or the page was reloaded
    nonce = res.body.errors[0].meta.refresh_nonce
    res = await post('/v1/session/refresh', { refresh_nonce: nonce })
  }
  if (res.status === 200) nonce = res.body.refresh_nonce                  // the cookies are set already
  else if (res.status === 401) showLogin()
  return res
}
```

| Answer | What to do |
|---|---|
| 200 | keep the new tokens or the new `refresh_nonce` |
| 409 `SESSION-NONCE-OLD` | `web` only. Sign `meta.refresh_nonce` and call again. This is normal with two tabs and after a reload: a page that knows no nonce sends `{}` and gets one |
| 401 `SESSION-INVALID` | the session is over: show the login |
| 429 `SESSION-RATE-LIMITED` | wait `Retry-After` seconds |
| 500 `SESSION-FAILED`, or no answer at all | send **the same** call again. For 60 seconds the old refresh token still works, so a lost answer costs nothing |

- **Never send a refresh with a wrong or missing signature.** The server then takes the refresh token for stolen and ends the session.
- The device key must be the one of the login. A device that lost its key can't refresh: the person logs in again, as on a new device.
- The nonce is not a secret, but it is worth nothing without the key. Keep it where your page finds it again, or ask for it with `{}`.

**Logout.** No body, no signature.

| | `web` | `mobile` |
|---|---|---|
| Call | `POST /v1/logout` with the cookies and your `Origin` | `POST /v1/logout` with `Authorization: Bearer <refresh_token>`. The access token works too |
| 204 | signed out, and the answer removes both cookies | signed out: forget both tokens |

A 204 also comes when there was no session, so it is safe to call twice. After a 500 the person is **not** signed out: try again. `POST /v1/logout/all` ends every session of the person, on all devices. It needs the access token of a session that works, and answers 401 without one.

## When something is wrong

Every error looks like this, as `application/vnd.api+json`. Decide by `code`; `title` is for people, in their language:

```json
{ "errors": [{ "status": "429", "code": "PIN-RATE-LIMITED", "title": "Please wait before trying the PIN again", "meta": { "retry_after": 120 } }] }
```

| `code` | What to do | Ticket |
|---|---|---|
| `LOGIN-INVALID` | "Email or password is wrong". Ask again | none yet |
| `LOGIN-CODE-INVALID`, `PIN-INVALID`, `MFA-INVALID` | ask again. A code by message allows 5 tries by default, then send a new one. If `PIN-INVALID` or `MFA-INVALID` has `meta.retry_after`, wait that many seconds first | still works |
| `PIN-VALIDATION` | the new PIN is too simple: ask for another one | still works |
| `LOGIN-EXPIRED`, `PIN-LOCKED`, `MFA-LOCKED` | start again with `/login`. After 9 wrong authenticator codes or 4 wrong PINs the login ends | dead |
| any 429 | wait `Retry-After` seconds. Without that header, only your support can help | still works until it expires |
| `LOGIN-BUSY` | send the same call again after `Retry-After` seconds | still works |
| `LOGIN-STEP-UNAVAILABLE` | this person can't do the step, for example without a verified email: show your support | can't go on |
| `LOGIN-VALIDATION` | a mistake in the app, or a device with the wrong time (`meta.server_time`). In the first step also a wrong signature | still works |
| `LOGIN-METHOD-OFF` | this first step isn't in the config: ask `GET /v1/login/options` | none yet |
| `ORIGIN-FORBIDDEN` | the `Origin` doesn't fit: check `public_origin`, `trusted_origins` and the device type | still works |
| `LOGIN-FAILED`, `SESSION-FAILED` | a problem of the server: try again later. Never treat it as signed in | may still work |
| `SESSION-INVALID` | not signed in: start with `/login` | |
| `SESSION-NONCE-OLD` | a refresh from a browser: sign `meta.refresh_nonce` and call again | |
| `SESSION-VALIDATION`, `SESSION-RATE-LIMITED` | a refresh or logout: a mistake in the app, or too many calls from this IP address. Wait `Retry-After` seconds | |
| `MFA-REQUIRED` | a page of your own app asks for a recent MFA proof: log in again. It helps only people who have an authenticator, or if the config requires MFA | |

All codes are in [HTTP conventions](architecture/http.md#errors). Three things that may surprise you:

- A wrong or missing signature in a call **with a ticket** gives `LOGIN-EXPIRED`, not `LOGIN-VALIDATION`. If a fresh ticket is "expired", check your signature first.
- A code that is too old, used up or never asked for gives `LOGIN-CODE-INVALID`, like a wrong one.
- A refresh is the only call where a wrong signature costs more than the call: it ends the session.

Three things people get wrong:

1. **The ticket changes after each correct `/step`.** The old one is dead. `/challenge` and `/setup` keep it.
2. **202 isn't "signed in".** Test for 200, not for "2xx".
3. **A ticket lives for 15 minutes** after the last correct step, and 1 hour in total. `expires_in` says how many seconds are really left.

## Signing

Each device makes one key pair (ECDSA P-256) and keeps it. That is why a stolen ticket is useless on another device.

One rule for all five signed calls: the header `Device-Signature` holds the signature over 2 lines, separated by `\n`.

| Line | What |
|---|---|
| 1 | the name of the call: `shinkai/v1/login`, `shinkai/v1/login/step`, `shinkai/v1/login/challenge`, `shinkai/v1/login/setup` or `shinkai/v1/session/refresh` |
| 2 | the SHA-256 of the body exactly as you send it, as base64url |

So every byte of every body is signed, the password and the first call too. In the first call the body also holds `device`:

| Field | What |
|---|---|
| `type` | `web` or `mobile` |
| `key` | the public key as 65 bytes (`0x04`, x, y), as base64url: 87 characters |
| `signed_at` | the time of the device, RFC 3339. More than 5 minutes away from the server is refused |

The signature is ECDSA with SHA-256 over the 2 lines, with no line feed at the end. Send r and s, 32 bytes each, as base64url: 86 characters. Many libraries give the longer DER form, which is refused. Base64url is always without `=`.

A version for the shell is in the [recorded flows](flows.md#how-a-call-is-signed), one in Go in [device.go](../examples/client/device/device.go).

For the browser, copy [shinkai.js](https://github.com/moeghifar/shinkai-web/blob/main/web/shared/shinkai.js): it does all of this, see the [frontend guide](https://github.com/moeghifar/shinkai-web/blob/main/docs/frontend.md). The rules are in [HTTP conventions](architecture/http.md#device-signature).

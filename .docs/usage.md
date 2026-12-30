# Using the API: what do I call next?

This page is for whoever builds the login page or the app. It covers the login as it works today. All fields are in [openapi.yaml](openapi.yaml), all rules on the [login page](modules/login/README.md).

- [The one rule](#the-one-rule)
- [If the state is X, call Y](#if-the-state-is-x-call-y)
- [Why no step can be skipped](#why-no-step-can-be-skipped)
- [What each call is for](#what-each-call-is-for)
- [Examples](#examples)
- [The same loop for every login](#the-same-loop-for-every-login)
- [When something is wrong](#when-something-is-wrong)
- [Signing](#signing)

Every scenario with its real requests and answers: [recorded login flows](flows.md).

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
| **3. Code asked for** | 202 with `sent` | `/step` with the code. "Send again": `/challenge` | read the answer |
| **4. PIN needed** | 202, `verify`, `pin` | `/step` with the PIN | read the answer |
| **5. MFA needed** | 202, `verify`, `mfa_authenticator`, maybe also `recovery_code` | `/step` with the code | read the answer |
| **6. New PIN needed** | 202, `setup`, `pin` | `/step` with the new PIN | read the answer |
| **7. Authenticator missing** | 202, `setup`, `mfa_authenticator` | **`/setup`**, show the QR code, then `/step` with the code from the app | state 8: this is always the last step |
| **8. Signed in** | **200** | your app, `GET /v1/session` | state 1, when the session ends |
| **Ended** | 401 `LOGIN-EXPIRED` or `PIN-LOCKED` | `/login` | start again |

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
| Lives | until the next correct step, at most 15 minutes | access: 1 hour |

**Why isn't the ticket a cookie?** It isn't needed: the signature protects it already. Without a cookie, another website can't make the browser send it along, and two tabs can't mix up their logins.

**One thing no login can stop:** a bad script on your own login page sees what the person types. See the rules in the [frontend guide](https://github.com/moeghifar/shinkai-web/blob/main/docs/frontend.md#rules-that-keep-it-safe).

These cases are tested against the real service: [steps_test.go](../test/security/steps_test.go) and [web_test.go](../test/security/web_test.go).

## What each call is for

| Call | Use it to | Never needed for |
|---|---|---|
| `POST /v1/login` | start: password, or asking for a code | |
| `POST /v1/login/step` | **send what the person typed**: code, PIN, recovery code | email and password alone |
| `POST /v1/login/challenge` | **send a code**, or send it again | password, PIN, authenticator app |
| `POST /v1/login/setup` | **get the QR code** for a new authenticator app | people who have one already |
| `GET /v1/login/options` | know which login ways are on, before the login | pages with a fixed form |
| `GET /v1/session` | know who is signed in, after the login | |

`/challenge` and `/setup` only prepare something. Only `/login` and `/step` can sign somebody in.

## Examples

The config decides which of these you get. The `device` and the signatures are left out here, see [Signing](#signing).

### 1. Email and password

Config: `["identifier_password"]`, and the person has no authenticator app. **One call.**

```mermaid
sequenceDiagram
    participant App
    participant Shinkai
    App->>Shinkai: POST /login (email, password)
    Shinkai-->>App: 200 signed in
```

```json
{ "method": "identifier_password", "identifier": "budi@example.com", "password": "kopi hitam tanpa gula", "device": { } }
```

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

For `phone_otp`, also send `channel`: `sms` or `whatsapp`. The answer is 202 with `sent` and `resend_after`. `"sent": false` means it was too early: wait `resend_after` seconds. A new code makes the old one useless.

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

The loop is shortened: `/challenge` and `/setup` can fail too, see below. For `phone_otp`, `/challenge` also needs the `channel`.

Pages that work: [Shinkai Web](https://github.com/moeghifar/shinkai-web). An example for the command line: [examples/client](../examples/client).

**After the 200:** on `web` the browser keeps the session in cookies that scripts can't read. A `mobile` app gets `access_token` and `refresh_token` and sends `Authorization: Bearer <access_token>`. Ask `GET /v1/session` who is signed in. The session lasts 1 hour by default. Refresh and logout aren't built yet. If the 200 has `mfa_setup`, tell the person that they'll need MFA from `until` on, or after `logins_left` more logins.

## When something is wrong

| `code` | What to do | Ticket |
|---|---|---|
| `LOGIN-INVALID` | "Email or password is wrong". Ask again | none yet |
| `LOGIN-CODE-INVALID`, `PIN-INVALID`, `MFA-INVALID` | ask again. A code by message allows 5 tries by default, then send a new one | still works |
| `PIN-VALIDATION` | the new PIN is too simple: ask for another one | still works |
| `LOGIN-EXPIRED`, `PIN-LOCKED` | start again with `/login` | dead |
| any 429 | wait `Retry-After` seconds. Without that header, only your support can help | still works until it expires |
| `LOGIN-BUSY` | try the same call again after a moment | still works |
| `LOGIN-STEP-UNAVAILABLE` | this person can't do the step, for example without a verified email: show your support | can't go on |
| `LOGIN-VALIDATION` | a mistake in the app, or a device with the wrong time (`meta.server_time`) | still works |

Three things people get wrong:

1. **The ticket changes after each correct `/step`.** The old one is dead. `/challenge` and `/setup` keep it.
2. **202 isn't "signed in".** Test for 200, not for "2xx".
3. **A ticket lives for 15 minutes** after the last correct step (`expires_in`), and 1 hour in total.

## Signing

Each device makes one key pair and keeps it. That is why a stolen ticket is useless on another device.

One rule for all four calls: the header `Device-Signature` holds the signature over 2 lines, separated by `\n`.

| Line | What |
|---|---|
| 1 | the name of the call: `shinkai/v1/login`, `shinkai/v1/login/step`, `shinkai/v1/login/challenge` or `shinkai/v1/login/setup` |
| 2 | the SHA-256 of the body exactly as you send it, as base64url |

So every byte of every body is signed, the password and the first call too. In the first call the body also holds the public key and the time of the device (`device.signed_at`), and a body older than 5 minutes is refused.

For the browser, copy [shinkai.js](https://github.com/moeghifar/shinkai-web/blob/main/web/shared/shinkai.js): it does all of this, see the [frontend guide](https://github.com/moeghifar/shinkai-web/blob/main/docs/frontend.md). The rules are in [HTTP conventions](architecture/http.md#device-signature).

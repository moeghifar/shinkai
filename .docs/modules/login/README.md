# Module: login

- [The idea](#the-idea)
- [Login options](#login-options)
- [First step](#first-step)
- [Answers and next steps](#answers-and-next-steps)
- [Creating the session](#creating-the-session)
- [Go usage](#go-usage)
- [Queries](#queries)
- [Acceptance tests](#acceptance-tests)

More: [PIN and MFA](pin-and-mfa.md), [OIDC](oidc.md), [codes and notices](../messages/README.md), [error codes](../../architecture/http.md#errors), [settings](../../architecture/configuration.md).

## The idea

Every way to log in uses the same calls:

```mermaid
flowchart LR
    A["POST /v1/login<br/>first step"] --> N{"answer"}
    N -- "200" --> S[signed in]
    N -- "202 verify" --> V["POST /v1/login/step"]
    N -- "202 setup" --> U["POST /v1/login/setup"]
    U --> V
    V --> N
    A -.-> C["POST /v1/login/challenge<br/>send code, or text to sign"] -.-> V
```

| Method and path | Does |
|---|---|
| `GET /v1/login/options` | what the login page can show |
| `POST /v1/login` | first step |
| `POST /v1/login/challenge` | sends a code, or gives the text to sign |
| `POST /v1/login/step` | one more step |
| `POST /v1/login/setup` | starts adding a PIN or MFA method that is required but missing |

- **Only 200 means signed in.** Until then there is a `ticket`, and it gives access to nothing but the next step.
- **The server decides what comes next**, never the app. After each step it looks again at what the account needs now.
- The client only needs to follow `next`.

## Login options

```json
{ "steps": ["identifier_password", "pin"], "mfa": "required" }
```
| Field | Meaning |
|---|---|
| `steps` | all are needed, in this order |
| `mfa` | `optional` (default from `mfa.mode`): asked if the person has a method. `required`: everybody must have one |
| `without_email` | only with `email_otp` or `phone_otp` as a later step: what if the person has no verified address? `refuse` (default) or `skip` |

| You want | `steps` |
|---|---|
| email + password | `["identifier_password"]` |
| email + code | `["email_otp"]` |
| email + password + code | `["identifier_password", "email_otp"]` |
| email + code + PIN | `["email_otp", "pin"]` |
| email + password + PIN | `["identifier_password", "pin"]` |
| OIDC, also with PIN | `["oidc:google"]`, `["oidc:google", "pin"]` |
| passkey, or finger and face | `["mfa_passkey"]`, `["mfa_device_lock"]` |

Then MFA comes on top: one of `mfa.methods`, or a recovery code. A passkey or device lock as first step already counts as MFA.

**Rules checked at start**
- Two options can't have the same first step. With both `password` and `password + pin`, everybody would simply use the weaker one.
- If a PIN or MFA may have to be added and `confirm` is `auto`, `email_otp` or `phone_otp` must be set up. The same for `same_email: "join"` or `new_person: "create"` and `email_otp`.
- Two providers can't share a `redirect_url`.
- `pin` can't be first. `identifier_password` and OIDC can only be first.
- Every method needs its settings. `required` needs at least one method.
- **Warning** if one option has `mfa: "required"` and another way in has neither that nor a passkey or device lock: people could stay without MFA by using the other one.
- **MFA can be switched off only for everything (`mfa.mode: "off"`), not for one option.** Whoever has MFA is asked on every way in. Otherwise the one option without MFA would be the way around it.

**What the login page can show:** `GET /v1/login/options`, the same for everybody, in the order of the config.
```json
{ "first_steps": ["identifier_password", "email_otp", "oidc:google", "mfa_passkey"], "identifiers": ["email", "phone"], "phone_channels": ["whatsapp", "sms"] }
```

## First step

Every first step sends the device:

| Field in `device` | Meaning |
|---|---|
| `type` | `web` or `mobile` |
| `key` | public key, 87 characters. The private key stays in WebCrypto, Secure Enclave or Android Keystore |
| `signed_at` | time on the device; at most `device_clock_skew` away from the server |

The header `Device-Signature` signs the whole body with this key: see [Device signature](../../architecture/http.md#device-signature).

**Password**
```json
{
  "method": "identifier_password",
  "identifier": "budi@example.com",
  "password": "kopi hitam tanpa gula",
  "device": { "type": "web", "key": "<87 characters>", "signed_at": "2026-12-29T03:00:00Z" }
}
```
**The others** send the same `device`, and:

| `method` | Also sends | Answer |
|---|---|---|
| `email_otp` | `identifier`, `locale` (optional) | 202, a code is on its way |
| `phone_otp` | the same and `channel`: `sms` or `whatsapp` | 202, a code is on its way |
| `oidc:google` | nothing | 202 with `redirect_url` |
| `mfa_passkey` | nothing | 202 with `public_key` for the browser |
| `mfa_device_lock` | nothing | 202 with `challenge` to sign |

**What the server does for a password**

| # | Step | If not |
|---|---|---|
| 1 | request from an allowed website. `web` must send `Origin`. `mobile` with an `Origin` or `Sec-Fetch-Site` is refused, so a script in a web page can't get the tokens in the body | 403 `ORIGIN-FORBIDDEN` |
| 2 | JSON, only known fields, each once, at most 8 KiB | 400 `LOGIN-VALIDATION` |
| 3 | the method is the first step of an option | 403 `LOGIN-METHOD-OFF` |
| 4 | device signature and time | 400 `LOGIN-VALIDATION` |
| 5 | request limits per IP | 429 `LOGIN-RATE-LIMITED` |
| 6 | find the account, its `login_version`, and whether the device is known; one query, the same for unknown addresses | go on with a dummy password |
| 7 | limits of wrong tries per IP, and per IP and identifier, not for known devices; then count this try | 429 `LOGIN-RATE-LIMITED` |
| 8 | check the password, always the same work | 401 `LOGIN-INVALID` |
| 9 | `shinkai_account_status` is `active` | 401 `LOGIN-INVALID` |
| 10 | what is still missing? | 202, or continue |
| 11 | create the session ([Creating the session](#creating-the-session)) | 401 `LOGIN-INVALID` |

**Same time for everybody:** no answer of `/login`, `/challenge` and `/step` comes before `min_answer_time` (500 ms), and waiting doesn't use a hashing place. Set it above your slowest password form, for example while imported bcrypt hashes exist. Shinkai measures this at start and warns.

**An account that may not log in** looks the same with every method: a correct first step answers like a wrong one and stays counted, and no code is sent. For a code that is `LOGIN-CODE-INVALID`, otherwise `LOGIN-INVALID`. In later steps, step 7 below ends the login with `LOGIN-EXPIRED`.

A code by message does steps 1 to 5, then always answers 202. The login row keeps the hash of the address, so "send again" and the count work the same without an account. For an unknown address nothing is sent, but the answer, the waiting times and the row are the same. **Until the first step is correct, no answer depends on the account**, also not in `/challenge` and `/step`. An identifier of the wrong kind, such as a phone for `email_otp`, is 400 for everybody.

## Answers and next steps

**Signed in**
```http
HTTP/1.1 200 OK
Set-Cookie: __Host-shinkai=<token>; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax
Set-Cookie: __Host-shinkai-refresh=<token>; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Strict

{
  "session_id": "01a2bd04-0d9a-7e51-9bf4-1aa32cf62ba7",
  "account_id": "01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe",
  "device_type": "web",
  "methods": ["identifier_password", "pin", "mfa_authenticator"],
  "aal": 2,
  "expires_at": "2026-12-29T04:00:00Z",
  "refresh_until": "2027-01-05T03:00:00Z",
  "refresh_nonce": "<43 characters>"
}
```
Mobile gets `access_token` and `refresh_token` in the body and no cookies.

**Something is missing**
```http
HTTP/1.1 202 Accepted

{ "ticket": "<43 characters>", "expires_in": 900, "next": { "action": "verify", "methods": ["mfa_authenticator", "recovery_code"] } }
```
`action` is `verify` (prove one of these) or `setup` (add one of these).

**One more step**
```json
{ "ticket": "<43 characters>", "method": "pin", "pin": "493027" }
```

| `method` | Field | First call `/challenge`? |
|---|---|---|
| `pin` | `pin` | no |
| `mfa_authenticator`, `recovery_code` | `code` | no |
| `email_otp`, `phone_otp` | `code` | yes, sends it. As first step it is already sent; call it for "send again" |
| `mfa_passkey` | `credential` | yes. As first step you have it already |
| `mfa_device_lock` | `credential_id`, `signature` (P-256), `signature_pq` (ML-DSA-65) | yes. As first step you have it already |
| `oidc:<name>` | `code`, `state`, `iss`, and `redirect_url`: where the answer arrived | no |

**Every call with a ticket is signed** with the device key of the first step. The signature is in the header `Device-Signature` and covers 2 lines:
1. the call: `shinkai/v1/login/step`, `shinkai/v1/login/challenge` or `shinkai/v1/login/setup`
2. the SHA-256 of the body, exactly as sent, as base64url

The body holds the ticket, the method and the code or PIN. So a recorded signature can't be used for another guess or another call.

**Challenge**
```json
{ "ticket": "<43 characters>", "method": "email_otp" }
```
Answers 202 with one of: `resend_after`, `public_key`, `challenge`. A challenge to sign works for one try, right or wrong; then ask for a new one. A code by message has 5 tries. If the sending place is still closed, the answer is the same 202 with `"sent": false` and the seconds to wait in `resend_after`; the app calls again then.

**What the server does at each step**

| # | Step | If not |
|---|---|---|
| 1 | origin, JSON, limits per IP | as in [First step](#first-step) |
| 2 | the ticket exists and is not expired | 401 `LOGIN-EXPIRED` |
| 3 | signature of the same device | 401 `LOGIN-EXPIRED` |
| 4 | the method is one of those needed **now** | 400 `LOGIN-VALIDATION` |
| 5 | count the try | 429 |
| 6 | check it. **A passkey, device lock or code must belong to the account of this ticket** and be active | 401, see the codes |
| 7 | in one transaction: lock the login row, then the account, check status and `login_version`, **check again that this method is still needed**, note the step, make a new ticket. The old one is dead | 401 `LOGIN-EXPIRED` |
| 8 | what is still missing? | 202, or create the session |

- The ticket lasts 15 minutes from the last correct step, at most 1 hour in total.
- **`login_version`** goes up with every new password, status, identifier, PIN, MFA method or OIDC link. Every other running login of the account then ends. If a login makes the change itself, it compares the old number, raises it and writes the new one into its own row, all in one transaction. A block or a rehash doesn't raise it. So a removed passkey or an old email can't finish a login.

**Passkey and device lock as first step:** no account is known yet, so it comes from the credential. For passkeys, the `userHandle` must be the same account.

- Passkeys are created with `residentKey: required` and user verification. The user handle is the account id. The backup flags are stored. A sign count that goes backwards is refused and reported.
- A device lock signs the 3 lines `shinkai/v1/device-lock`, `challenge`, `credential_id`. The server chooses the `credential_id` during setup.

## Creating the session

In one transaction, with the login row locked first and then the account row:
1. Check status and `login_version` again, and what is missing. If something is, answer 202 and create nothing.
2. Delete the login row. If it is gone already, stop. A password-only login has no row; it uses the `login_version` it read together with the password.
3. For a join: store the link and fill the empty fields.
4. Find a place: the same device takes its own again, otherwise a free one, otherwise the one of this type that was refreshed longest ago.
5. Store the hashes of the two new tokens, the `methods`, the `aal` and the time of MFA.
6. Queue the notices: `oidc_linked` for a join, `new_device` if the device was not known and `first_login_at` is set. Set it if it is empty.
7. Note the device as known. Clear the counts of the methods used, as in [Limits](../../architecture/security.md#limits).

**AAL** is the strength of a login by NIST:

| AAL | For |
|---|---|
| 2 | a passkey or device lock, or a password together with an authenticator or recovery code |
| 1 | everything else, because NIST doesn't accept codes by email |

- For a device lock, the server has to trust your app that finger, face or phone lock was asked.
- Your app asks for AAL2 with `RequireSession(WithAAL(2))`. It counts for `aal2_max_age`, 24 hours. After that the person stays signed in, but such pages answer 403 `MFA-REQUIRED`. Until the calls for signed-in users exist, a new login is the way to prove MFA again.

## Go usage

| Way | Code |
|---|---|
| xttp | `sk.Mount(api.Group("/v1"))`: all calls |
| Fiber | `app.Post("/masuk", sk.LoginHandler())`, and `OptionsHandler`, `ChallengeHandler`, `StepHandler`, `SetupHandler`: your own paths |
| Direct | `sk.Login.Start(ctx, call)`, then `Challenge`, `Step`, `Setup` |

Every direct call takes a `SignedCall`: the body exactly as the device sent it, its `Device-Signature`, and the client's IP; without the IP the call is refused. Pass the bytes on unchanged, because the signature covers them. [examples/direct](../../../examples/direct/main.go) shows it. The returned error hides the same reasons as HTTP.

## Queries

**1. Count a try, before checking it.** No row back means: blocked now.

| Parameter | Meaning |
|---|---|
| `$1`, `$2` | the method (with `device:` in front for a known device), and the hash |
| `$3` | `tries_per_delay` |
| `$4` | `delays` in seconds |
| `$5` | `final.wait` in seconds; NULL = until `Unlock` |
| `$6` | `reset_after` in seconds |
| `$7` | the time of the database |

For the PIN, `$3` is 1 and `$4` is the written-out list from [PIN](pin-and-mfa.md#pin).

```sql
INSERT INTO shinkai_attempts AS t (kind,lookup_hash,tries,banned_until,updated_at)
VALUES ($1,$2,1,CASE WHEN $3::int=1 THEN $7::timestamptz+make_interval(secs=>($4::float8[])[1]) END,$7)
ON CONFLICT (kind,lookup_hash) DO UPDATE SET (tries,banned_until,updated_at) = (
 SELECT n, CASE WHEN n % $3::int <> 0 THEN NULL
   WHEN n/$3::int <= cardinality($4::float8[]) THEN $7::timestamptz+make_interval(secs=>($4::float8[])[n/$3::int])
   WHEN $5::float8 IS NULL THEN 'infinity' ELSE $7::timestamptz+make_interval(secs=>$5::float8) END, $7::timestamptz
 FROM (SELECT CASE WHEN t.updated_at < $7::timestamptz-make_interval(secs=>$6::float8) THEN 1 ELSE t.tries+1 END AS n) x)
WHERE t.banned_until IS NULL OR t.banned_until<=$7
RETURNING tries, coalesce(banned_until='infinity',false);
```

**2. Give a correct try back.** `$3` is the number this try got in query 1. It takes back only itself, never the block of somebody else's tries.

```sql
UPDATE shinkai_attempts
SET tries = tries - 1, banned_until = CASE WHEN tries = $3 THEN NULL ELSE banned_until END
WHERE kind = $1 AND lookup_hash = $2 AND tries > 0;
```

**3. Note a correct step and replace the ticket.** `$1` old ticket hash, `$2` new one, `$3` the step, `$4` `ticket_ttl` in seconds. No row changed means: somebody else used this ticket first.

```sql
UPDATE shinkai_logins
SET ticket_hash = $2, done = done || $3::text, challenge = NULL, code_at = NULL,
    expires_at = least(now() + make_interval(secs => $4), created_at + interval '1 hour')
WHERE ticket_hash = $1 AND expires_at > now() AND NOT $3::text = ANY(done);
```

**4. Finish the login.** No row back means: already finished or expired, so no session.

```sql
DELETE FROM shinkai_logins WHERE ticket_hash = $1 AND expires_at > now()
RETURNING account_id, login_version;
```

**5. Take a place for the session.** The account row is locked first, so parallel logins can't get more places than allowed. Rows above the limit are deleted before.

| Parameter | Meaning |
|---|---|
| `$1`, `$2`, `$3` | account, device type, places for this type |
| `$4`, `$5`, `$6` | session id, `session_version`, device key |
| `$7`, `$8`, `$9` | hashes of both tokens, `access_ttl` in seconds |
| `$10`, `$11`, `$12` | AAL, methods, whether a code by email was proven |
| `$13` | `max_age` in seconds |

```sql
INSERT INTO shinkai_sessions (account_id, device_type, slot, id, session_version, device_key,
    access_hash, refresh_hash, expires_at, aal, methods, mfa_proved_at, email_proved_at)
SELECT $1, $2, coalesce(
    (SELECT slot FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND device_key = $6 LIMIT 1),
    (SELECT min(g) FROM generate_series(1, $3::int) g WHERE NOT EXISTS (
        SELECT 1 FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND slot = g)),
    (SELECT slot FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2
     ORDER BY access_hash IS NOT NULL AND created_at > now() - make_interval(secs => $13), refreshed_at, slot LIMIT 1)),
    $4, $5, $6, $7, $8, now() + make_interval(secs => $9), $10::smallint, $11::text[],
    CASE WHEN $10::smallint = 2 THEN now() END, CASE WHEN $12::boolean THEN now() END
ON CONFLICT (account_id, device_type, slot) DO UPDATE SET
    id = excluded.id, session_version = excluded.session_version, device_key = excluded.device_key,
    access_hash = excluded.access_hash, refresh_hash = excluded.refresh_hash, previous_refresh_hash = NULL,
    created_at = now(), refreshed_at = now(), expires_at = excluded.expires_at, aal = excluded.aal,
    methods = excluded.methods, mfa_proved_at = excluded.mfa_proved_at, email_proved_at = excluded.email_proved_at;
```

## Acceptance tests

The module is done when these pass over HTTP, with pgx and with Bun:

| # | Test |
|---|---|
| 1 | Each login option works. With any step left out, repeated or swapped, there is no session |
| 2 | The same step 40 times at once is accepted once, and 40 finishes at once give one session |
| 3 | Unknown address, wrong password and suspended account give the same answer, and answer times don't separate them |
| 4 | 40 wrong guesses at once lead to at most as many checks as `throttle` allows |
| 5 | A block for unknown devices never stops a known device or a session |
| 6 | A password change, a suspension or a removed method during a login gives no session |
| 7 | A passkey, code or ticket of another account is refused in every step |
| 8 | A call is refused if its device signature is missing, older than `device_clock_skew`, or made for another call or body |
| 9 | Other content types, unknown, repeated or differently spelled fields, and too large bodies are refused |
| 10 | A request from another website is refused, and so is `mobile` from a web page |
| 11 | A made-up `X-Forwarded-For` doesn't change the counted IP |
| 12 | A database failure or a crash never becomes a login |
| 13 | No log line or event contains a planted address, password, PIN, code or token |
| 14 | Every answer matches [openapi.yaml](../../openapi.yaml) |

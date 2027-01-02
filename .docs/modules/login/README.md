# Module: login

- [The idea](#the-idea)
- [Login options](#login-options)
- [First step](#first-step)
- [Answers and next steps](#answers-and-next-steps)
- [Creating the session](#creating-the-session)
- [Go usage](#go-usage)
- [Queries](#queries)
- [Acceptance tests](#acceptance-tests)

**Built:** `identifier_password`, `email_otp`, `phone_otp`, `pin`, `mfa_authenticator`, `recovery_code`. **Not built yet:** OIDC, `mfa_passkey`, `mfa_device_lock`. A config that names one of these is refused at start, and a request with one is refused too. This page marks them as "planned". See [next release](../../next-release.md).

More: [PIN and MFA](pin-and-mfa.md), [OIDC, planned](oidc.md), [codes and notices](../messages/README.md), [error codes](../../architecture/http.md#errors), [settings](../../architecture/configuration.md).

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
    A -.-> C["POST /v1/login/challenge<br/>send code"] -.-> V
```

| Method and path | Does |
|---|---|
| `GET /v1/login/options` | what the login page can show |
| `POST /v1/login` | first step |
| `POST /v1/login/challenge` | sends a code by message, or sends it again |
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
| `steps` | all are needed, in this order. A missing PIN is added after the other steps |
| `mfa` | `optional` (default from `mfa.mode`): asked if the person has a method. `required`: everybody must have one |
| `without_email` | only with `email_otp` or `phone_otp` as a later step: what if the person has no verified address? `refuse` (default) or `skip` |

| You want | `steps` |
|---|---|
| email + password | `["identifier_password"]` |
| email + code | `["email_otp"]` |
| email + password + code | `["identifier_password", "email_otp"]` |
| email + code + PIN | `["email_otp", "pin"]` |
| email + password + PIN | `["identifier_password", "pin"]` |
| planned: OIDC, also with PIN | `["oidc:google"]`, `["oidc:google", "pin"]` |
| planned: passkey, or finger and face | `["mfa_passkey"]`, `["mfa_device_lock"]` |

Then MFA comes on top: one of `mfa.methods`, or a recovery code. MFA methods can't be written in `steps`.

**Rules checked at start**
- Two options can't have the same first step. With both `password` and `password + pin`, everybody would simply use the weaker one.
- If a PIN or MFA may have to be added and `mfa.confirm` is `auto`, `email_otp` or `phone_otp` must be set up.
- `pin` can't be first. `identifier_password` can only be first. No step twice.
- Every method needs its settings. `required` needs at least one method in `mfa.methods`.
- **Warnings:** one option asks for MFA and another doesn't, so people could stay without MFA by using the other one. A code by message is the only step, without MFA. Codes by phone are the only way in.
- **MFA can be switched off only for everything (`mfa.mode: "off"`), not for one option.** Whoever has MFA is asked on every way in. Otherwise the one option without MFA would be the way around it.

**What the login page can show:** `GET /v1/login/options`, the same for everybody, in the order of the config. It needs no headers, asks no database and counts for no limit.
```json
{ "first_steps": ["identifier_password", "email_otp"], "identifiers": ["email", "phone"], "phone_channels": ["whatsapp", "sms"] }
```
`phone_channels` is `[]` if `phone_otp` isn't set up.

## First step

Every first step sends the device:

| Field in `device` | Meaning |
|---|---|
| `type` | `web` or `mobile` |
| `key` | public key (P-256, uncompressed, 65 bytes), 87 characters. The private key stays in WebCrypto, Secure Enclave or Android Keystore |
| `signed_at` | time on the device, RFC 3339 with a time zone; at most `device_clock_skew` away from the server. If not, the 400 has the time of the server in `meta.server_time` |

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
| `email_otp` | `identifier`, `locale` (optional) | 202 with `sent` and `resend_after` |
| `phone_otp` | the same and `channel` (optional): `sms` or `whatsapp`. Without it, the first one of the config | the same |
| planned: `oidc:google` | nothing | 202 with `redirect_url` |
| planned: `mfa_passkey` | nothing | 202 with `public_key` for the browser |
| planned: `mfa_device_lock` | nothing | 202 with `challenge` to sign |

`identifier` has at most 512 bytes, `password` at most 4,096. A field of another method, such as `channel` with a password, is 400 `LOGIN-VALIDATION`.

**What the server does for a password**

| # | Step | If not |
|---|---|---|
| 1 | request from an allowed website. `web` must send `Origin`. `mobile` with an `Origin` or `Sec-Fetch-Site` is refused, so a script in a web page can't get the tokens in the body | 403 `ORIGIN-FORBIDDEN` |
| 2 | content type `application/json`, no `Content-Encoding`, `Device-Signature` once, at most 8 KiB | 400 `LOGIN-VALIDATION` |
| 3 | JSON, only known fields, each once; `device.type` fits the `Origin` of step 1 | 400 `LOGIN-VALIDATION`, 403 `ORIGIN-FORBIDDEN` |
| 4 | the method is the first step of an option | 403 `LOGIN-METHOD-OFF` |
| 5 | the fields fit the method, then device key, signature and time | 400 `LOGIN-VALIDATION` |
| 6 | all login requests of this IP | 429 `LOGIN-RATE-LIMITED` |
| 7 | find the account, its `login_version`, and whether the device is known; one query, the same for unknown addresses | go on with a dummy password |
| 8 | not for known devices: wrong tries of this IP, and requests of this IP for this identifier | 429 `LOGIN-RATE-LIMITED` |
| 9 | count this try, before anything is checked | 429 `LOGIN-RATE-LIMITED` while blocked |
| 10 | check the password, always the same work. If no place for hashing gets free within `max_wait`, the try is given back, together with a block that it helped to start | 401 `LOGIN-INVALID`, 503 `LOGIN-BUSY` with `Retry-After` |
| 11 | `shinkai_account_status` is `active` | 401 `LOGIN-INVALID` |
| 12 | an old form of hash is stored again in the current form. The login goes on if that fails | |
| 13 | in one transaction: lock the account, check status and `login_version` again, give the try back | 401 `LOGIN-INVALID` |
| 14 | what is still missing? | 202 with a ticket, 403 `LOGIN-STEP-UNAVAILABLE`, or continue |
| 15 | create the session ([Creating the session](#creating-the-session)) | 500 `LOGIN-FAILED` |

- An identifier that fits no login field goes on as an unknown address, so it is 401 and not 400.
- **What a wrong password counts:** one try for the address (or for this device, if it is known) and one failure for the IP. A block of a minute or more for unknown devices is also noted on the account, only to show it. Nothing decides with that note.
- **A right password is free.** For an active account it gives back its own try, in the count of the address (or of this device) and in the requests of this IP for this identifier. So any number of right passwords in a minute pass. It clears nothing: the wrong tries of others stay counted, and a stranger sees no change. A right password for an account that is not active keeps its try, like a wrong one.
- `LOGIN-STEP-UNAVAILABLE` means that the password was right, but a needed step is not possible for this account, for example no verified email.
- The limits per IP are in the memory of each server. A refused request isn't counted there, so the seconds in the answer are true.

**Same time for everybody:** no answer of `/login`, `/challenge`, `/step` and `/setup` comes before `min_answer_time` (500 ms), and waiting doesn't use a hashing place. Only what steps 1 and 2 refuse is answered at once: nothing about a person was asked yet. Set it above your slowest password form, for example while imported bcrypt hashes exist. At start, Shinkai measures the current form and warns.

**An account that may not log in** looks the same with every method: a correct first step answers like a wrong one and stays counted, and no code is sent. For a code that is `LOGIN-CODE-INVALID`, otherwise `LOGIN-INVALID`. After a proven step, the login ends with `LOGIN-EXPIRED`.

**What the server does for a code by message:** steps 1 to 6, then

| # | Step | If not |
|---|---|---|
| 7 | the identifier is of the right kind (an email for `email_otp`) and the `channel` is in the config | 400 `LOGIN-VALIDATION`, for everybody |
| 8 | requests for a code by this IP | 429 `LOGIN-RATE-LIMITED` |
| 9 | find the account, the same query as above | go on without an account |
| 10 | in one transaction: store the login row, take the sending place, start the code ([Messages](../messages/README.md)) | `"sent": false` if the place is closed |
| 11 | answer 202 with a ticket, `sent` and `resend_after` | |

The login row keeps the hash of the address, so "send again" and the count work the same without an account. For an unknown address nothing is sent, but the answer, the waiting times and the row are the same. **Until the first step is correct, no answer depends on the account**, also not in `/challenge` and `/step`.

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
Mobile gets `access_token` and `refresh_token` in the body and no cookies. Two more fields come only sometimes: `recovery_codes` after the first MFA method was added, and `mfa_setup` in the [grace period](pin-and-mfa.md#adding-a-missing-pin-or-mfa-method). The refresh token and `refresh_nonce` are for [`POST /v1/session/refresh`](../session/README.md#refresh).

**Something is missing**
```http
HTTP/1.1 202 Accepted

{ "ticket": "<43 characters>", "expires_in": 900, "next": { "action": "verify", "methods": ["mfa_authenticator", "recovery_code"] } }
```
`action` is `verify` (prove one of these) or `setup` (add one of these). `expires_in` is the number of seconds that the ticket really has left: `ticket_ttl`, or less near the end of the 1 hour that a login may take in total.

**One more step**
```json
{ "ticket": "<43 characters>", "method": "pin", "pin": "493027" }
```

| `method` | Field | First call `/challenge`? |
|---|---|---|
| `pin` | `pin` | no |
| `mfa_authenticator`, `recovery_code` | `code` | no |
| `email_otp`, `phone_otp` | `code` | yes, sends it. As first step it is already sent; call it for "send again" |
| planned: `mfa_passkey` | `credential` | yes. As first step you have it already |
| planned: `mfa_device_lock` | `credential_id`, `signature` (P-256), `signature_pq` (ML-DSA-65) | yes. As first step you have it already |
| planned: `oidc:<name>` | `code`, `state`, `iss`, and `redirect_url`: where the answer arrived | no |

A step has exactly the field of its method. A missing field, or one of another method, is 400 `LOGIN-VALIDATION`. The body of `/step` has at most 16 KiB, the others 8 KiB.

**Every call with a ticket is signed** with the device key of the first step. The signature is in the header `Device-Signature` and covers 2 lines:
1. the call: `shinkai/v1/login/step`, `shinkai/v1/login/challenge` or `shinkai/v1/login/setup`
2. the SHA-256 of the body, exactly as sent, as base64url

The body holds the ticket, the method and the code or PIN. So a recorded signature can't be used for another guess or another call.

**Challenge**
```json
{ "ticket": "<43 characters>", "method": "email_otp" }
```
For `phone_otp`, `channel` is optional: without it the channel of the first step is used again, or the first one of the config. Answers 202 with `sent` and `resend_after`. The ticket stays the same. A code has 5 tries. If the sending place is still closed, the answer is the same 202 with `"sent": false` and the seconds to wait in `resend_after`; the app calls again then.

**What the server does with a ticket.** `/challenge`, `/step` and `/setup` start the same:

| # | Step | If not |
|---|---|---|
| 1 | origin, content type, size | as in [First step](#first-step) |
| 2 | all login requests of this IP | 429 `LOGIN-RATE-LIMITED` |
| 3 | JSON, and the fields fit the method | 400 `LOGIN-VALIDATION` |
| 4 | the ticket exists and is not expired | 401 `LOGIN-EXPIRED` |
| 5 | signature of the same device | 401 `LOGIN-EXPIRED` |
| 6 | the kind of device fits the `Origin` | 403 `ORIGIN-FORBIDDEN` |
| 7 | read the account. After a proven step: status is `active` and `login_version` is unchanged | 401 `LOGIN-EXPIRED` |
| 8 | the method is one of those needed **now**, and the call fits: `verify` for `/challenge`, `setup` for `/setup`, both for `/step` | 400 `LOGIN-VALIDATION` with `/method` |

**Then `/challenge`:** the limit of codes per IP (429), the channel (400), and in one transaction: lock the login row, check that no other request proved a step meanwhile (401 `LOGIN-EXPIRED`), take the sending place, start the code.

**Then `/setup`:** see [Adding a method](pin-and-mfa.md#adding-a-missing-pin-or-mfa-method).

**Then `/step`:**

| # | Step | If not |
|---|---|---|
| 9 | only before the first step is proven, and only for unknown devices: wrong tries of this IP | 429 `LOGIN-RATE-LIMITED` |
| 10 | count the try. A new PIN is not a guess and isn't counted | 429 `LOGIN-RATE-LIMITED`, `PIN-RATE-LIMITED` or `MFA-RATE-LIMITED` |
| 11 | check it. **A code must belong to this login or to the account of this ticket** | 401 `LOGIN-CODE-INVALID`, `PIN-INVALID`, `PIN-LOCKED`, `MFA-INVALID` or `MFA-LOCKED`; 400 `PIN-VALIDATION` for a new PIN; 503 `LOGIN-BUSY` if no place for hashing gets free |
| 12 | in one transaction: lock the login row, then the account, check status and `login_version`, **check again that this method is still needed** | 401 `LOGIN-EXPIRED`; before the first proven step `LOGIN-CODE-INVALID` |
| 13 | use up the code, or store the new PIN or method, then read the account again. Give the try back | 401 `MFA-INVALID` if another request used the code first |
| 14 | what is still missing? | 202 with a new ticket, the old one is dead; 403 `LOGIN-STEP-UNAVAILABLE`; or create the session |

- **Tries are counted outside the transaction,** so the count stays, whatever fails later. One function counts for password, PIN and MFA; a code by message also has its own count per code.
- **The account is locked once in the transaction.** The lock stays until the end, so reading it again after a change needs no second lock.
- **The lock and the read are two statements.** With one, PostgreSQL would show the other tables as they were before the wait for the lock.
- Step 12 asks again what is needed, because two requests can prove two steps at the same moment, or the account got a new method meanwhile.
- Until the first step is proven, every wrong code also counts as one failure of the IP address. A request that is refused with 429, or that fails with 500, counts nothing there: only a wrong answer does.
- A wrong try leaves the ticket as it is. Only `PIN-LOCKED`, `MFA-LOCKED` and `LOGIN-EXPIRED` mean: start again.
- A wrong PIN, authenticator or recovery code that starts a wait says so: `PIN-INVALID` or `MFA-INVALID` with `meta.retry_after`. These steps come only after a proven first step.
- The ticket lasts 15 minutes from the last correct step, at most 1 hour in total.
- **`login_version`** goes up when an identifier is verified, a PIN or MFA method is added or removed, when all sessions are ended, and when the status of the account changes. New passwords and OIDC links will do the same when they are built. Every other running login of the account then ends. If a login makes the change itself, it compares the old number, raises it and writes the new one into its own row, all in one transaction. A block or a rehash doesn't raise it. So a removed method or an old PIN can't finish a login.

### What each call costs

"Shared" means: equal reads at the same time are one query for all of them. A write in the table is always done alone, and nothing is cached except [sessions](../session/README.md#session-cache).

| Call | Shared reads | Alone |
|---|---|---|
| `GET /login/options` | none | none |
| `POST /login`, password | account | count the try. Correct: one transaction. Wrong: one more write only when a block starts |
| `POST /login`, code | account | one transaction: login row, sending place, code |
| `/login/challenge` | login row; account; the address, if there is one to send to | one transaction: lock the login row, sending place, code |
| `/login/step` | login row; account; for an authenticator its secret, for a new PIN the values of the person | count the try (two counts for a code by message), then one transaction if it is correct. If wrong PINs or authenticator codes end the login, or a block of the recovery code starts, one transaction for that and the notice |
| `/login/setup` | login row; account | for an authenticator one transaction; for a PIN nothing |

- What is refused before the ticket or the account is read costs no query: website, JSON, method, first signature, limits per IP.
- A block costs one query more, to read how long it lasts. Then nothing is hashed.
- Passwords and PINs are hashed outside of any transaction, so no database connection is held in that time.
- The reads after the lock are never shared: they decide.

**Planned: passkey and device lock.** As a first step no account is known yet, so it will come from the credential. For passkeys, the `userHandle` must be the same account. A challenge to sign works for one try, right or wrong; then the app asks for a new one.

- Passkeys will be created with `residentKey: required` and user verification. The user handle will be the account id. The backup flags will be stored. A sign count that goes backwards will be refused and reported.
- A device lock will sign the 3 lines `shinkai/v1/device-lock`, `challenge`, `credential_id`. The server will choose the `credential_id` during setup.

## Creating the session

In one transaction, with the login row locked first and then the account row:
1. Check status and `login_version` again, and what is missing. If something is, answer 202 and create nothing.
2. Delete the login row. If it is gone already, stop. A password-only login has no row; it uses the `login_version` it read together with the password.
3. Delete places above `max_devices`. Then find a place: the same device takes its own again, otherwise a free one, otherwise one with a dead session, otherwise the one of this type that was refreshed longest ago.
4. Store the hashes of the two new tokens, the `methods`, the `aal` and the time of MFA. For the [list of devices](../session/README.md#devices) also the `User-Agent`, cut at 200 characters, and a keyed hash of the IP address, both of the call that finished the login.
5. Queue the notice `new_device` if the device was not known and `first_login_at` is set.
6. Set `first_login_at` if it is empty. Count one login of the grace period if it was used.
7. Note the device as known. Clear the counts of the methods used, as in [Limits](../../architecture/security.md#limits).

Planned with OIDC: a join stores the link, fills the empty fields and queues `oidc_linked`, all in this transaction.

**The count of an address is not cleared for an unknown device.** Only this one try is given back. Otherwise a stranger who is guessing would see that somebody logged in.

**AAL** is the strength of a login by NIST:

| AAL | For |
|---|---|
| 2 | a password together with an authenticator or recovery code. Planned: a passkey or device lock |
| 1 | everything else, also a code by message with an authenticator. NIST doesn't accept codes by email |

- Planned device lock: the server will have to trust your app that finger, face or phone lock was asked.
- Your app asks for AAL2 with `RequireSession(WithAAL(2))`. It counts for `aal2_max_age`, 24 hours. After that the person stays signed in, but such pages answer 403 `MFA-REQUIRED`. A refresh doesn't renew it. The calls for signed-in users are not built yet, so a new login is the way to prove MFA again.

## Go usage

| Way | Code |
|---|---|
| xttp | `sk.Mount(api.Group("/v1"))`: all calls, also those for the [session](../session/README.md) and the [logout](../logout/README.md) |
| Fiber | `app.Post("/masuk", sk.LoginHandler())`, and `OptionsHandler`, `ChallengeHandler`, `StepHandler`, `SetupHandler`: your own paths. For sessions: `SessionHandler`, `RefreshHandler`, `LogoutHandler`, `LogoutAllHandler` |
| Direct | `sk.Login.Start(ctx, call)`, then `Challenge`, `Step`, `Setup` |

Every direct call takes a `SignedCall`: the body exactly as the device sent it, its `Device-Signature`, the client's IP, and `Web: true` if the client is a browser whose `Origin` you checked. Without the IP, or if `Web` doesn't fit the type of the device, the call is refused. Pass the bytes on unchanged, because the signature covers them. [examples/direct](../../../examples/direct/main.go) shows it. The returned error hides the same reasons as HTTP.

## Queries

These are the statements of the default store for PostgreSQL. **Times:** `now()` is the start of the transaction, so it is too old after waiting for a lock. What decides uses `clock_timestamp()`. `now()` stays only where an index needs it, or where an older time is just stricter.

**1. Count a try, before checking it.** No row back means: blocked now. Then a second query reads how long.

| Parameter | Meaning |
|---|---|
| `$1`, `$2` | the method (with `device:` in front for a known device), and the hash |
| `$3` | `tries_per_delay` |
| `$4` | `delays` |
| `$5` | `final.wait`; NULL = until `Unlock` |
| `$6` | `reset_after` |
| `$7` | `lock_after`; 0 = never |
| `$8` | the account, for a count of an account or of a known device: the row is deleted with it. NULL for the count of an address |

For the PIN, `$3` is 1 and `$4` is the written-out list from [PIN](pin-and-mfa.md#pin). The authenticator has a written-out list too, see [Wrong codes](pin-and-mfa.md#wrong-codes). `BLOCK` stands for the same text in both places:

```sql
-- BLOCK: when the block of try n ends, counted from time c
CASE WHEN $7::int > 0 AND n >= $7::int THEN 'infinity'
    WHEN n % $3::int <> 0 THEN NULL
    WHEN n / $3::int <= cardinality($4::interval[]) THEN c + ($4::interval[])[n / $3::int]
    WHEN $5::interval IS NULL THEN 'infinity' ELSE c + $5::interval END

INSERT INTO shinkai_attempts AS t (kind, lookup_hash, tries, banned_until, updated_at, reset_at, account_id)
SELECT $1, $2, n, BLOCK, c, c + $6::interval, $8::uuid FROM (SELECT clock_timestamp() AS c, 1 AS n) x
ON CONFLICT (kind, lookup_hash) DO UPDATE SET (tries, banned_until, updated_at, reset_at) = (
    SELECT n, BLOCK, c, c + $6::interval
    FROM (SELECT clock_timestamp() AS c, CASE
        WHEN t.updated_at < clock_timestamp() - $6::interval THEN 1
        WHEN t.tries >= 2000000000 THEN t.tries - $3::int + 1 -- can't overflow, and keeps blocking
        ELSE t.tries + 1 END AS n) x)
WHERE t.banned_until IS NULL OR t.banned_until <= clock_timestamp()
RETURNING tries, coalesce(banned_until = 'infinity', false),
    CASE WHEN isfinite(banned_until) THEN banned_until - updated_at ELSE interval '0' END;
```

**2. Give a try back.** `$3` is the number this try got in query 1. A correct try takes back only itself, and its own block if it started one, never the block of somebody else's tries: then `$8` is false.

A try that ended as `LOGIN-BUSY` was never checked. For it `$8` is true, and `$4` to `$7` are the rule of query 1 (`tries_per_delay`, `delays`, `final.wait`, `lock_after`). Count and block then become what they would be if this try had never come: the block is calculated again for one try less, from the time of the newest counted try. A block that was only reached because of the unchecked try goes, and the next checked wrong try starts it again. So the block comes with the 10th **checked** password: not earlier, and never later, and no wait gets shorter than the checked tries have earned. Only passwords and PINs use it. No try is counted during a block, so the newest counted try is the one that started it. The counts of codes by message can grow during a block, so they never use it.

```sql
UPDATE shinkai_attempts t
SET tries = t.tries - 1,
    banned_until = CASE WHEN t.tries = $3 THEN NULL
        WHEN $8::boolean THEN (SELECT BLOCK FROM (SELECT t.tries - 1 AS n, t.updated_at AS c) x) -- BLOCK of query 1, with $4 to $7
        ELSE t.banned_until END,
    reset_at = CASE WHEN t.tries = 1 THEN clock_timestamp() ELSE t.reset_at END
WHERE kind = $1 AND lookup_hash = $2 AND tries > 0;
```

**3. Lock the login row.** PostgreSQL doesn't check a condition again if the row was only locked, so the end is compared after the lock.

```sql
WITH l AS MATERIALIZED (SELECT * FROM shinkai_logins WHERE ticket_hash = $1 FOR UPDATE)
SELECT * FROM l WHERE expires_at > clock_timestamp(); -- the code names the columns
```

**4. Note a correct step and replace the ticket.** `$1` old ticket hash, `$2` new one, `$3` the step, `$4` and `$5` the account and its `login_version`, `$6` `ticket_ttl`. No row changed means: somebody else used this ticket first. The time that comes back is `expires_in`.

```sql
UPDATE shinkai_logins
SET ticket_hash = $2, done = done || $3::text, account_id = $4, login_version = $5, challenge = NULL, code_at = NULL,
    setup_factor = NULL, expires_at = least(clock_timestamp() + $6::interval, created_at + interval '1 hour')
WHERE ticket_hash = $1 AND expires_at > clock_timestamp() AND NOT $3::text = ANY(done)
    AND (account_id IS NULL OR account_id = $4)
RETURNING expires_at - clock_timestamp();
```

**5. Finish the login.** No row deleted means: already finished or expired, so no session.

```sql
DELETE FROM shinkai_logins WHERE ticket_hash = $1 AND expires_at > clock_timestamp();
```

**6. Take a place for the session.** The account row is locked first, so parallel logins can't get more places than allowed. Rows above the limit are deleted before.

| Parameter | Meaning |
|---|---|
| `$1`, `$2`, `$3` | account, device type, places for this type |
| `$4`, `$5`, `$6` | session id, `session_version`, device key |
| `$7`, `$8`, `$9` | hashes of both tokens, `access_ttl` |
| `$10`, `$11`, `$12` | AAL, methods, whether a code by email was proven |
| `$13` | `max_age` |
| `$14`, `$15` | `User-Agent`, keyed hash of the IP address |

```sql
INSERT INTO shinkai_sessions (account_id, device_type, slot, id, session_version, device_key, access_hash, refresh_hash,
    created_at, refreshed_at, expires_at, aal, methods, mfa_proved_at, email_proved_at, user_agent, last_ip_hash)
SELECT $1, $2, coalesce(
    (SELECT slot FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND device_key = $6 AND slot <= $3::int
     ORDER BY slot LIMIT 1),
    (SELECT min(g) FROM generate_series(1, $3::int) g WHERE NOT EXISTS (
        SELECT 1 FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND slot = g)),
    (SELECT slot FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND slot <= $3::int
     ORDER BY access_hash IS NOT NULL AND created_at > c - $13::interval, refreshed_at, slot LIMIT 1)),
    $4, $5, $6, $7, $8, c, c, c + least($9::interval, $13::interval), $10::smallint, $11::text[],
    CASE WHEN $10::smallint = 2 THEN c END, CASE WHEN $12::boolean THEN c END, nullif($14::text, ''), $15::bytea
FROM (SELECT clock_timestamp() AS c) x
ON CONFLICT (account_id, device_type, slot) DO UPDATE SET
    id = excluded.id, session_version = excluded.session_version, device_key = excluded.device_key,
    access_hash = excluded.access_hash, refresh_hash = excluded.refresh_hash, previous_refresh_hash = NULL,
    created_at = excluded.created_at, refreshed_at = excluded.refreshed_at, expires_at = excluded.expires_at, aal = excluded.aal,
    methods = excluded.methods, mfa_proved_at = excluded.mfa_proved_at, email_proved_at = excluded.email_proved_at,
    user_agent = excluded.user_agent, last_ip_hash = excluded.last_ip_hash
RETURNING id, account_id, device_type, methods, aal, mfa_proved_at, created_at, refreshed_at, expires_at, created_at;
```

## Acceptance tests

The module is done when these pass over HTTP with pgx, the only store that is built. Bun is planned, and so are the passkeys in test 7:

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

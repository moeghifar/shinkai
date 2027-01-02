# Security

The protection rules that all modules share. Attacks, remaining risks and tests are in the [security review](../review.md).

- [Algorithms](#algorithms)
- [Keys](#keys)
- [How data is stored](#how-data-is-stored)
- [Passwords](#passwords)
- [Identifiers](#identifiers)
- [Limits](#limits)
- [What is hidden](#what-is-hidden)
- [Safety rules for the code](#safety-rules-for-the-code)
- [Security testing](#security-testing)

## Algorithms

| For | Method |
|---|---|
| New passwords and PINs | PBKDF2-SHA256, 600,000 rounds, 16 random bytes salt, then encrypted. By config also PBKDF2-SHA384 or scrypt |
| Imported passwords | Argon2id and bcrypt can be read. After a correct password they are stored again in the current form, only if the stored hash is still the one that was checked |
| Encryption | AES-256-GCM. Bound to table, field and account, so a value can't be moved to another row |
| Finding an email or phone | HMAC-SHA256 with the lookup key |
| Tickets, tokens | 32 random bytes; only the SHA-256 is stored |
| Codes by message | 6 digits by default, calculated with HMAC-SHA256 from a server key, the purpose, the hash of the address, a salt of 32 random bytes and the time. Neither the code nor a hash of it is stored ([Messages](../modules/messages/README.md)) |
| Authenticator app | RFC 6238, 30 seconds. The current code and the one before; each works once |
| Recovery codes | 128 random bits each; only the HMAC is stored |
| Device signature | ECDSA P-256 with SHA-256, 64 bytes |
| Device lock, not built yet | P-256 **and** ML-DSA-65 over the same text; both must be correct |
| Passkey, not built yet | WebAuthn with user verification |
| OIDC, not built yet | code flow with PKCE S256, `state`, `nonce` |
| Comparing secrets | in constant time. Tokens, tickets and recovery codes are found in the database by their hash |

We don't write our own encryption, OIDC checks or passkey checks.

## Keys

| Key | Where | Can it be replaced? |
|---|---|---|
| master key, 32 random bytes | your secret manager or environment, **never in the database** | yes: set the new one, and the old one as `PreviousMasterKey` (`SHINKAI_PREVIOUS_MASTER_KEY` in the standalone service). At the next start the data keys are encrypted again with the new one |
| `encrypt` | `shinkai_keys`, encrypted with the master key | yes, with `Account.Rekey` (later). Nobody needs a new password |
| `otp`, for codes by message | the same | yes, but there is no function for it yet. Codes on their way would stop working |
| `lookup`, for finding addresses | the same | **no.** Some hashes can't be calculated again from what is stored. A second one would hide accounts, so it is refused at start |

- Each encrypted value names its key, so old and new keys work side by side. A trigger in the database refuses to delete any key.
- Keys are read once, at start.
- Every HMAC starts with its own purpose name, so a hash for one use never fits another. The length stands in front of every part, so two different lists of parts never give the same hash.
- Store the master key away from the database and its backups. Stored together, it protects nothing.
- **If every copy of the master key is lost, all logins are lost.**
- A wrong master key stops the start.

## How data is stored

| Value | Stored as |
|---|---|
| email, phone and all other values of a person | AES-256-GCM, bound to table, field and account |
| email or phone, to find it | HMAC-SHA256 with the lookup key |
| password, PIN | hash, then encrypted |
| tickets, access and refresh tokens | SHA-256 |
| **code by message** | **not stored.** Only its salt and time, see [Messages](../modules/messages/README.md) |
| recovery code; later also the user id at a provider | HMAC-SHA256 |
| authenticator secret, address in a queue | encrypted |
| device key | public key; for known devices only its SHA-256 |
| browser name of a session (`User-Agent`) | text, without control characters, cut at 200 characters. Only for the [list of devices](../modules/session/README.md#devices) |
| IP address of a session | HMAC-SHA256 with the lookup key. The address itself is never stored |

"Bound to" means: a value copied into another row can't be opened there. Because addresses are hashed for searching, only the full address can be searched.

## Passwords

- **New password:** 15 characters or more by default, at most 256 bytes, no rules about symbols. Unicode is normalised (NFC) first, and characters are counted, not bytes. Refused: common passwords from a built-in list of about 22,000 (11,000 of them with 15 characters or more), your `blocklist`, the `service_name`, simple patterns such as `abcabcabcabcabc` or `1234567890123456`, and passwords that contain one of the person's own values (4 characters or more). These rules count for new passwords only, so imported ones still work at login.
- These rules follow NIST SP 800-63B-4: no forced change, no "one symbol, one number".

| Algorithm | For new passwords |
|---|---|
| PBKDF2-SHA256, 600,000 rounds | **default** |
| PBKDF2-SHA384, scrypt | by config |
| Argon2id, bcrypt | no; only read, for imported users |

- After a correct password, an older form is stored again in the current one. Nobody is signed out.
- bcrypt reads only 72 bytes. A longer password is accepted but not stored again, because the ignored part may contain a typo.
- The number of passwords and PINs hashed at once is limited. Who waits longer than `max_wait` (2 seconds) gets `LOGIN-BUSY`.

## Identifiers

- **Email:** trimmed, lowercase, ASCII, at most 254 characters. ASCII is checked before the letters are made small, because that step turns a few other letters into ASCII ones. **Phone:** `0812-3456-7890` becomes `+6281234567890`, if the field has `"country": "62"`. **Username:** lowercase.
- An identifier is matched against `identity.identifiers` in order. The first match decides its field.
- **Email and phone work for login only after they are verified.** `Account.Create` counts them as **not** verified, unless your app says `WithVerified("email")`. Later it calls `Account.Verify`. Otherwise someone could register your email first and wait for you to join their account. Usernames and other texts have nothing to prove: they work at once.
- Unverified values reserve nothing. The first account to verify gets the value.

## Limits

**Wrong tries, stored in PostgreSQL.** Every method has its own count, so a blocked password doesn't block the code by email.

| Method | Counted per | Block |
|---|---|---|
| `identifier_password`, `email_otp`, `phone_otp` | identifier | after 10 wrong: 10 minutes, see the config; later 24 hours |
| `mfa_authenticator` | account | after 3 wrong: 10 seconds; the 9th ends the login; after 27: 24 hours. See [Wrong codes](../modules/login/pin-and-mfa.md#wrong-codes) |
| `recovery_code` | account | after 5 wrong: 10 minutes, then 1 hour, then 24 hours |
| `pin` | account | see [PIN](../modules/login/pin-and-mfa.md#pin) |
| passkey, device lock, OIDC (not built yet) | only the IP | nothing to guess |

`throttle` means: after `tries_per_delay` wrong tries comes the next time in `delays`. When the list is used up, `final` applies again and again. `lock` instead of `wait` lasts until your app calls `Unlock`; the answer is the same 429, but without `retry_after`. **After `lock_after` wrong tries in a row (default 100, as NIST asks) the method is locked in the same way**, whatever `final` says. Only people on a new device are locked: a known device has its own count. `Unlock` ends it; `"lock_after": 0` switches it off. **What clears a count:** a complete login clears only the counts of the methods it **used**. On a known device these are the counts of that device. On a new device it is the count of the PIN or MFA; the count of the address only loses this one try, because a stranger who is guessing would otherwise see that somebody logged in. A correct step in a login that is never finished also takes back just that one try, and only if the account may log in: for a suspended account the try stays counted, so a correct password looks like a wrong one. The count also starts at zero after `reset_after` without a try.

- **Every try is counted before it is checked.** During a block, even the correct answer is refused (one exception: the first try of a code by message after a proven step, [Messages](../modules/messages/README.md)), and tries don't make it longer. That exception still counts its wrong tries, so they end at `lock_after` too.
- **A busy server doesn't block early.** A try that ends as `LOGIN-BUSY` was counted but never checked. It is taken back so that count and block are what they would be without it: a block that was only reached because of it goes, and the next checked wrong try starts it again. So the block comes with the 10th checked password: not before it, and never after it. See [login, query 2](../modules/login/README.md#queries).
- **Hanging up doesn't help.** After too many wrong PINs or authenticator codes, the login is ended and the notice is queued even if the client closes the connection.
- **A known device has its own count for every method**, in the same steps. So a stranger, or someone with your password, can't block your own phone. Known means: in `shinkai_devices`, used for a login in the last 90 days. The clean-up deletes older ones. Each known device counts alone. `ResetPIN`, `ResetMFA` and [sign out everywhere](../modules/logout/README.md#sign-out-everywhere) empty the list.
- **Planned, not built yet:** a new password and a suspension will empty the list too, and signing a device out remotely will remove that device. A new password will also end the password block, but PIN and MFA blocks only if the change was confirmed by more than the old password. So a person who reacts to an attack isn't locked out by it.
- **State `locked`:** when a block of 1 minute or more starts for unknown devices, `locked_until` and `lock_reason` of the account say so, and `OnEvent` reports `locked`. This is only for display: **no login and no session looks at it.** The block itself is in the counts above, only for that method and only for unknown devices.

**Requests, in memory per server**

| Counted per | Limit |
|---|---|
| IP | 100 login requests a minute, all steps together, 10 of them asking for a code |
| IP, only wrong first steps | 50 in 10 minutes; doesn't stop known devices. Only a wrong answer counts, not a request that was refused with 429 or that failed |
| IP and identifier, only first steps with a password | 3 a minute; doesn't stop known devices. A right password for an active account gives its own request back, so right passwords never use the limit up. Wrong ones stay counted |
| IP | 300 refreshes and logouts a minute (`refresh_per_ip`) |
| IP | 10 events a minute for session tokens that are unknown or have ended. The requests are still answered; only the events stop, so a flood can't fill your log |
| server | passwords and PINs hashed at once; who waits longer than 2 seconds gets `LOGIN-BUSY` with `Retry-After`. One IP can use at most a quarter of the places, at least one |

A quarter of the hashing places is kept for known devices, at least one. With only one place (1 or 2 processors) everybody shares it. A quarter of the messages per minute is kept for codes to known devices and after a correct step. IPv6 counts per /64, and also per /48 with 10 times the limit. The limit for wrong ones doesn't stop known devices, so others in the same network can't block your phone that way. The 100 requests a minute count for everybody. At most 150,000 counters, 25,000 for each of the six kinds, so a flood of one kind can't push out another. When a kind is full, those used least often and longest ago go first. A very large flood from many networks can push out a quiet counter; the counts in PostgreSQL still hold then. The window slides and is approximate: in the worst case twice the limit fits into one span. A refused request isn't counted. Behind a proxy, `trusted_proxies` must be set: `X-Forwarded-For` is read from the right, and only trusted proxies are skipped.

## What is hidden

- Unknown address, wrong password and an account that may not log in give the same answer, after the same work, never before `min_answer_time`. For an unknown address the server checks the password against a hash that nothing matches. One exception: an imported password form that is slow for this `min_answer_time` can show that the address has an account, until the first login. `Create` logs a warning then.
- Codes: the answer, the waits and the row are the same for unknown addresses. Nothing is sent.
- Until the first step is correct, no answer depends on the account.
- `show.response` and `show.log` reveal the reason. Both are off by default. **`show.response` tells anyone which addresses have an account**, so use it only for internal tools.
- `OnEvent` gets the exact result of every login call, for your audit log. A session check makes an event only when something failed or was refused, not for every visitor who isn't signed in. A token that is unknown or has ended gives one, at most 10 a minute for one IP address. Every refresh and every logout gives one; a refresh with a wrong device key names the account. Events and logs never contain a password, PIN, code, token, nonce or address. Events hold the account id and the IP; the log has them only with `show.log`.
- **One sign can't be avoided:** after a correct password, asking for the next step shows that the password was right.

## Safety rules for the code

| Area | Rule |
|---|---|
| Requests | exactly `application/json`; at most 8 KiB, 16 KiB for `/v1/login/step`; unknown, repeated or differently written fields (`Password`) are refused |
| Answers | always `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy: same-origin` and a `Content-Security-Policy` that allows nothing, also when your own app sets no security headers. HSTS is the job of your proxy; the standalone service sends it when it does TLS itself |
| Crashes | caught in handlers, login calls, session checks, refreshes, the worker, the clean-up and `OnEvent`; the answer is `LOGIN-FAILED` or `SESSION-FAILED`. Only the type of the crash is logged, because its value may hold input. A crash in your own page behind `RequireSession` is yours, and the functions for accounts don't catch any |
| Direct Go calls | a missing IP is refused; the errors of the login hide the same reasons as HTTP. The functions for accounts return the exact reason: they are only for your own code and staff |
| Database | the standalone service refuses a remote database without `sslmode=verify-full`, unless `SHINKAI_DB_INSECURE` is on. Give the running service a user without rights to change tables |
| Keys | a missing or wrong master key, or one that is a pattern (all zero, repeated, counting): no start. A new data key is needed after 2^31 encryptions, that is about 1 billion accounts. **Not built yet**, and nothing counts them: it comes with `Rekey` |
| Imported hashes | cost limits before any work: PBKDF2 5,000,000 rounds, scrypt `ln` 18, Argon2id 256 MiB, bcrypt 14. All hashes at once use at most half of the memory limit (`GOMEMLIMIT` or the container), but one can always run |
| Numbers in the config | each has a smallest and largest value |
| Logs and events | one event per result, with the exact reason; no line breaks from outside; secrets print `[redacted]`. In the event line of a login call, a database error stands only with its code unless `show.log` is on, because its text can quote values |
| Outside servers | time and size limit, no open transaction while waiting. Redirects are not followed: they would carry the code and the API key somewhere else. The text of their answers is never logged, because it often repeats the address |
| OpenAPI page, metrics, profiling | off by default |
| Backups | keep the master key elsewhere; after a restore, delete all sessions, known devices, running logins and codes, and make new recovery codes. Passwords and suspensions are old again too: repeat the changes since the backup, from your event log |

## Security testing

| Level | What runs |
|---|---|
| every change | tests of the touched rules, login rules with random input, code scan |
| every pull request and every push to `main`, in CI | `gofmt`, `go vet`, the tests of the packages with the race detector, the tests in `test/`, known holes in libraries, secret scan, building the image |
| weekly, not set up yet | fuzzing, attacks on the running service |
| before a release | all rules, tests from `openapi.yaml`, browsers with a virtual passkey, a fake OIDC provider, a red team session, and a tester from outside |

- The rules follow OWASP ASVS 5.0, NIST SP 800-63B-4, RFC 9700 and WebAuthn Level 3.
- Tests run only against own test systems with made-up data.
- A finding counts only if it can be repeated, a harmless control case behaves differently, and the proof is in the database. "200 OK" is not proof.
- No release with an open critical or high finding.
- What has been tested so far is in the [review](../review.md#tests).

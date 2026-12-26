# Security

This page holds the protection rules that all modules share.

- [How data is stored](#how-data-is-stored)
- [The secret key](#the-secret-key)
- [Passwords](#passwords)
- [Requests from other sites](#requests-from-other-sites)
- [Client IP](#client-ip)
- [Request limit](#request-limit)
- [What is hidden](#what-is-hidden)
- [Logs and events](#logs-and-events)
- [Security testing](#security-testing)

## What we protect against

| Attack | Main defence |
|---|---|
| Someone steals the database or a backup | Emails, IPs and password hashes are encrypted with a key that is not in the database |
| Guessing one person's password | [Bans per email](../modules/login/README.md#failed-logins-and-bans), counted over all IPs and servers |
| Trying many accounts from one place | [Request limit](#request-limit) per IP |
| Finding out who has an account | Same answer, same bans and same work for unknown emails. [One indirect sign remains](#what-is-hidden) |
| Overloading the server with expensive logins | A maximum number of passwords hashed at once, and a maximum share per IP |
| Another website acting for a signed-in user | Login and logout refuse requests from other sites, plus `SameSite=Lax` on the cookie. `RequireSession` relies on `SameSite` only, [see below](#requests-from-other-sites) |
| SQL injection | Fixed SQL texts with parameters only |
| Secrets in logs | Types that print as `[redacted]`, and driver errors that are hidden by default |

**Outside its reach:** a stolen device, a password the user gives away, or an attacker who controls the running server.

## How data is stored

| Value | Before storing | Stored as |
|---|---|---|
| Email, to find it | trim, lowercase | HMAC-SHA256 of the kind, a zero byte and the value |
| Email, to read it | trim, lowercase | AES-256-GCM, bound to `identifier:<account id>:email` |
| Password | NFC normalisation, then PBKDF2 or scrypt | the hash, encrypted with AES-256-GCM, bound to `password:<account id>` |
| Session token | 32 random bytes; the client gets 43 characters | SHA-256 |
| IP and browser name | none | AES-256-GCM, bound to `session:<session id>` |

- "Bound to" means that an encrypted value copied into another row can't be opened there.
- All ciphers and hash functions come from mainecoon and Go's standard library. Shinkai's own code writes, reads and compares the stored password text, so that part is fuzz-tested.
- **IP and browser name are stored but can't be read back in v1.** They are meant for a later "your devices" list.
- Because emails are hashed for searching, only the **full** address can be searched. "Everyone at example.com" is not possible.

## The secret key

- 32 random bytes with a version number: `Keys.Set[1]`.
- Two separate keys are derived from it with HKDF-SHA256: `shinkai/v1/encrypt` and `shinkai/v1/lookup`. So the key for searching can't decrypt anything.
- `Key`, `LoginInput`, `LoginResult` and `AccountInput` print as `[redacted]`.

**Keep it safe**
- Store it away from the database and its backups, for example in a secret manager. Stored together, it protects nothing.
- Back it up. **If every copy is lost, nobody can log in and the emails can't be read.**
- Keep an old key for as long as you keep database backups made with it.
- To change it, follow the procedure in [Rekey](../modules/account/README.md#rekey).

## Passwords

### Rules for a new password

They follow NIST SP 800-63B-4, section 3.1.1.2, and apply when an account is created or a password is changed. **Login does not check them**, so a longer `MinLen` or a new `Blocklist` never locks out existing users. Lowering `MaxLen` does: login refuses anything longer.

| NIST says | Shinkai |
|---|---|
| at least 15 characters without a second factor | `MinLen` 15 |
| count each Unicode code point as one character | yes |
| allow at least 64 characters | up to 256 bytes, enough for any 64 characters |
| no rules like "one symbol, one number" | none, and no option for it |
| no regular forced change | none |
| refuse common passwords | built-in list, your `Blocklist`, the email, the part before `@`, and `ServiceName`; letter case ignored |
| say why it was refused | `meta.reason`: `too_short`, `too_long`, `blocked` or `invalid_text` |
| normalise text with NFC | when setting and when checking |

`MinLen` can go down to 8, but below 15 it no longer follows NIST. `New` then logs a warning.

### How a password is stored

```mermaid
flowchart LR
    A[password] --> B["normalise<br/>NFC"] --> C["hash with random salt<br/>PBKDF2 or scrypt"] --> D["encrypt with your key<br/>AES-256-GCM"] --> E[(database)]
```

1. The password becomes a text such as `$pbkdf2-sha256$i=600000$salt$hash`, with 16 random bytes of salt.
2. That text is **encrypted with your secret key**, bound to the account. This is always on and can't be switched off. NIST recommends an extra step with a secret key.
3. So a stolen database alone gives an attacker nothing to test guesses against.

### Hashing options

| `Password.Hash` | Default cost | Allowed | Time* | Memory | NIST-approved |
|---|---|---|---|---|---|
| **`PBKDF2SHA256`** (default) | 600,000 iterations | 600,000 to 5,000,000 | 63 ms | almost none | yes |
| `PBKDF2SHA384` | 220,000 iterations | 220,000 to 5,000,000 | about 59 ms | almost none | yes |
| `Scrypt` | N 131,072 and P 1 | N 32,768 to 262,144 (power of 2), P 1 to 8, N x P at least 98,304 | 166 ms | 128 MiB | no |

*One login on one core of a Ryzen 9 9950X3D; the SHA384 time is scaled from a run with 210,000 iterations. Small servers are slower. Minimums follow the OWASP Password Storage Cheat Sheet, read on 24 December 2026. It has no value for SHA-384, so the one for SHA-512 is used.

```go
import shinkai "github.com/moeghifar/shinkai/pkg"

// How passwords are stored. Pick one for Config.Password.Hash; leaving it empty gives the first.
// Changing it later is safe: old passwords keep working and are upgraded at the next login.
var (
	nistDefault = shinkai.Hash{Algorithm: shinkai.PBKDF2SHA256, Iterations: 600_000}
	nistSHA384  = shinkai.Hash{Algorithm: shinkai.PBKDF2SHA384, Iterations: 220_000}
	memoryHard  = shinkai.Hash{Algorithm: shinkai.Scrypt, N: 1 << 17, P: 1} // 128 MiB per login, not NIST-approved
)

func WithHash(cfg shinkai.Config) (*shinkai.Shinkai, error) {
	cfg.Password.Hash = nistSHA384
	return shinkai.New(cfg)
}
```

- **Changing the option is safe.** Old passwords keep working and are stored again after the next successful login. Nobody is signed out.
- During such a change, accounts that are not yet upgraded answer at a different speed than unknown emails. This can reveal that they exist.
- Stored values outside the allowed range are refused before any work, so a manipulated database can't make a login endlessly slow.
- Argon2id is deliberately not offered. mainecoon's password package still contains its code, but Shinkai never calls it.
- bcrypt is not offered, because it reads only 72 bytes.
- "NIST-approved" is about the algorithm. It is not a FIPS 140 certificate for Shinkai.

### Protecting the server from too much hashing

Hashing is slow on purpose, so many logins at once could block the whole server.

- At most `MaxParallel` passwords are hashed at once.
- A login waits up to `MaxWait` for a free place and then gets `LOGIN-BUSY`.
- One IP may use a quarter of the places.
- With scrypt, the number is also lowered to fit `GOMEMLIMIT`.

## Requests from other sites

With cookies, a browser sends the session along by itself, so another website could try to act for the user.

- Login and logout compare the `Origin` header with the request's own host and refuse a difference.
- `RequireSession` does **not** compare it. `SameSite=Lax` stops other sites, but not other subdomains of your own domain. If you don't trust every subdomain, check the origin in your own handlers for now. The [design review](../review.md#proposed-changes) proposes building this in.
- If a proxy rewrites the `Host` header, or your page and API use different hosts, login is refused with `LOGIN-FORBIDDEN`.

## Client IP

- Without `TrustedProxies`, the address of the connection is used. Headers are ignored, so nobody can fake an IP.
- With `TrustedProxies`, `X-Forwarded-For` is read from the right, skipping trusted proxies.

> **Behind a proxy you must set `TrustedProxies`.** Otherwise all users share one IP and its limit.

## Request limit

- Default: 1000 login requests per minute per IP. Every well-formed login request counts, successful or not.
- IPv6 addresses count per /64 network, because one customer usually controls a whole /64.
- Each rule has its own counter.
- Counters are in memory, so three servers allow three times as many. For a shared count, provide your own `RateLimit.Limiter`.

It works next to the bans, and both have a different job:

| | Request limit | [Bans](../modules/login/README.md#failed-logins-and-bans) |
|---|---|---|
| Counts | all login requests | failed logins in a row |
| Per | IP | email |
| Stored | in memory, per server | in PostgreSQL, over all servers |
| Protects | the server | one person's account |

## What is hidden

Two separate switches, both **off by default**:

- `Show.Response`: may the client see the exact reason?
- `Show.Log`: may the log contain it?

| What really happened | Client sees, off | Client sees, on |
|---|---|---|
| Email not found | 401 `LOGIN-INVALID` | 404 `LOGIN-NOT-FOUND` |
| Wrong password | 401 `LOGIN-INVALID` | the same |
| Account disabled | 401 `LOGIN-INVALID` | the same |
| Database failed | 500 `LOGIN-FAILED` | 503 `LOGIN-INFRA` |
| Unexpected error | 500 `LOGIN-FAILED` | 500 `LOGIN-UNEXPECTED` |

- The Go error you get back never contains the hidden cause, so passing it on by accident leaks nothing.
- An unknown email also costs the same work: a real hash is calculated against a dummy password. The switches don't change that.
- **One indirect sign remains.** A successful login clears the failed-login count. Someone who keeps making wrong tries can notice that a ban comes later than expected, and conclude that a real person signed in.
- **`Show.Response` tells anyone which emails are registered.** Use it only for internal tools.
- A common choice for production is `Show{Response: false, Log: true}`.

## Logs and events

| | `Show.Log` off (default) | `Show.Log` on |
|---|---|---|
| Failed login in the log | hidden reason and a general category, such as `database` | exact reason, account id and cause |

- Passwords, tokens, keys and emails are never logged, whatever the switches say.
- Mistakes in your own code, such as a missing IP, are always named in the log.
- `OnEvent` always receives the exact result, for your audit log: `Action`, `Reason` (empty = success), `AccountID`, `IP` and `Err`. A crash inside your function can't break a login.

## Security testing

Every feature is tested against a fixed set of security rules, currently 128, so the same test can be repeated after each change.

| Run | When | Time limit |
|---|---|---|
| quick | every new feature | 10 minutes |
| weekly | every week | 60 minutes |
| deep | every two weeks | 1 day |

- Tests run only against local or own test systems, with made-up data.
- The most important rules appear as **acceptance tests** in each module.
- No schedule is active yet, because there is no code to test.

# Standards: what Shinkai follows, and what is open

Checked on 2026-12-30 against the code, by ourselves. **Nobody outside has assessed it.** So we say "follows the rules of", never "complies with" or "certified".

Standards read: OWASP ASVS 5.0, NIST SP 800-63B-4, the OWASP Cheat Sheets (CSRF, XSS, Session, Authentication, Password Storage, MFA, HTTP Headers, REST), and for the planned OIDC part RFC 9700, RFC 7636 (PKCE), RFC 9207 and OpenID Connect Core.

- [Topic by topic](#topic-by-topic)
- [Common questions](#common-questions)
- [Where we are below a standard](#where-we-are-below-a-standard)
- [Your config can lower it](#your-config-can-lower-it)

## Topic by topic

| Topic | What the standards ask | What Shinkai does | Status |
|---|---|---|---|
| **Requests from other websites (CSRF)** | a state-changing request must come from your own page | `Origin` must be `public_origin` or in `trusted_origins`; only `application/json`; `SameSite` cookies; a `mobile` call with `Origin` or `Sec-Fetch-Site` is refused; every login call and every refresh is signed by the device. A logout has no body and no signature: it needs the `Origin` and the cookies | met |
| **Scripts in pages (XSS)** | never run text from users | the API answers only JSON, with `nosniff`, `Content-Security-Policy: default-src 'none'` and no text from the request in an answer, except a request id of letters, digits, `.`, `_` and `-`. Cookies are `HttpOnly` | met for the API. Your own pages are yours |
| **Headers** | HSTS, no sniffing, no framing, no caching of secrets | `no-store`, `nosniff`, CSP, `frame-ancestors 'none'`, `Referrer-Policy: no-referrer`, `Cross-Origin-Resource-Policy` on every answer. HSTS when the service does TLS itself | met |
| **TLS** | everything encrypted | TLS in the service or in your proxy. A warning when it listens without TLS outside the local machine. A database on another machine needs `sslmode=verify-full` | met; without TLS it warns, it does not refuse |
| **Passwords** | 15 characters as the only step, no symbol rules, long ones allowed, a blocklist | at least 15 characters, at most 256 bytes, Unicode normalised, about 22,000 common passwords and your own list refused | met, except the points below |
| **Password storage** | slow salted hash | PBKDF2-SHA256 with 600,000 rounds, by config also PBKDF2-SHA384 or scrypt; the hash is encrypted again with a key that is not in the table | met (ASVS 11.4.2) |
| **Wrong tries** | slow down, then disable after 100 in a row | counted before the check, per method; growing waits; wrong PINs and authenticator codes also end the login; lock at `lock_after` (100). A device you used before has its own count | met |
| **Codes by message** | random, short life, few tries, limited sending | 6 digits, 10 minutes by email and 5 by phone, 5 tries per code, one sending place per address with waits from 70 s to 1 h | met |
| **Authenticator app** | TOTP, a code works once, small time window | 30 s, one step back, each code once, secret encrypted | met |
| **Recovery codes** | random, stored as hashes, one use | 10 codes, hashed, each once | met; no new set yet |
| **Who has an account** | the same answer for known and unknown | same status, same text, same minimum time, same mail behaviour, by default | met |
| **Sessions** | random tokens, not guessable, ended on the server, an end after a fixed time and after a time without use | opaque random tokens, stored only as hashes, `__Host-` cookies, `HttpOnly`, `Secure`, a limit of devices. Logout and sign out everywhere delete the session. A refresh needs the key of the device and replaces both tokens. `max_age` (7 days) ends every session, `idle_timeout` one that is not refreshed | met; `idle_timeout` is as long as `max_age` until you lower it |
| **Data at rest** | protect personal data and secrets | addresses, hashes and MFA secrets encrypted (mainecoon); found by keyed hash; codes are never stored | met; the data key can't be changed yet |
| **Input** | strict parsing | only known JSON fields, each once, size limits, no other content type or encoding | met |
| **Logs** | no secrets, every security event | no password, code or token in logs; every login, refresh and logout result is an event for your audit function, and so is a token that is unknown or has ended, at most 10 a minute for one IP address | met |
| **Config** | safe defaults, no silent weakening | wrong settings stop the start; weaker ones than NIST or ASVS give a warning | met |
| **Supply chain** | pinned and checked dependencies, a way to report | images and actions pinned by hash, `go mod verify`, govulncheck, gitleaks, Dependabot, [SECURITY.md](../SECURITY.md) | partly: no SBOM, no signed release |
| **OIDC and PKCE** | PKCE S256, `state`, `nonce`, exact redirect, `iss` | planned exactly so, see [OIDC](modules/login/oidc.md) | not built |
| **Phishing-resistant method** | offered where MFA is required (NIST AAL2) | planned as passkey | not built |

## Common questions

**Where is the CSRF token?** There is none, on purpose. A CSRF token protects forms that a browser sends by itself. Shinkai accepts no form: only JSON, and a page of another website can't send JSON with our `Origin`. On top, the cookies are `SameSite`, and every login call carries a signature that only the key of this browser can make. This is the "verifying origin" defence of the OWASP CSRF sheet, with two more layers.

**Where is the XSS filter?** The API never builds HTML. It repeats nothing you sent except a request id (`X-Request-ID`), and only if that has nothing but letters, digits, `.`, `_` and `-`. So there is nothing to filter. The headers stop a browser from treating an answer as a page.

**Where is PKCE?** PKCE protects the redirect of an OAuth or OIDC login. Shinkai has no redirect today. When login with Google and other providers is built, PKCE with S256 is required, see [OIDC](modules/login/oidc.md).

**Why PBKDF2 and not Argon2id?** A decision of the owner. PBKDF2 with 600,000 rounds meets ASVS, and the hash is encrypted again, so a stolen table without the master key can't be attacked at all. scrypt can be chosen.

## Where we are below a standard

The numbers stay when a gap is closed, so 1, 9 and 15 are gone.

| # | Gap | Standard | Plan |
|---|---|---|---|
| 2 | no password change or reset | ASVS 6.2.2, 6.2.3, 6.4.3 | see [next release](next-release.md) |
| 3 | no phishing-resistant method; so no "AAL2 by NIST" | NIST 2.2.2; ASVS 6.3.3 | passkey |
| 4 | a code by email can be the only step | NIST 3.1.3.1 says email is no authenticator | today a warning; a setting that must allow it |
| 5 | no check against leaked passwords | ASVS 6.2.12 | optional hook |
| 6 | new passwords are refused for patterns and for containing your own data | NIST 3.1.1.2: compare whole values only | small change |
| 7 | no step-up, the list of sessions is a Go function without an HTTP call, nobody can add MFA after login | ASVS 6.3.3, 7.4.3, 7.5 | account and settings calls |
| 8 | used recovery codes are not replaced | NIST 4.2.1.1 | new code at use, new set in settings |
| 10 | notices go to one address | NIST 4.6 asks for two | your app also tells the person with `OnEvent` |
| 11 | the data key can't be changed, and its uses aren't counted | ASVS 11.3.4 | `Rekey` |
| 12 | session cookies outlive the browser | NIST 5.1 | small change |
| 13 | no SBOM, no signed release, no outside test | ASVS 15.1; good practice | before the first release |
| 14 | the device signature is our own protocol, not DPoP or DBSC | none broken; a standard is easier to trust | watch DBSC |
| 16 | the stored browser name and the hash of the IP address of a session are personal data that the login doesn't need | data minimisation | they are only for the list of devices, see [Session](modules/session/README.md#devices) |

## Your config can lower it

Shinkai warns at start, and goes on, when you set:

- MFA proof older than 24 hours (`session.aal2_max_age`)
- codes that live longer than 10 minutes, or authenticator codes longer than 2 minutes
- a password shorter than 15 as the only step
- a code by email as the only step
- detailed error answers (`show.response`), which tell who has an account
- no TLS outside the local machine
- `lock_after` at 0 (never lock) or above 100

No warning comes for sessions that live long: `session.max_age` up to 30 days, and `session.idle_timeout` as long as that.

Read the warnings of every start. They are the difference between this page and your installation.

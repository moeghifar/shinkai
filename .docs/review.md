# Security review

The login was attacked on paper from every position: nothing, only the email, the password, the mailbox, an unlocked phone, a copy of the database, or an own account. Several rounds were done without knowing the earlier findings, and compared with OWASP ASVS 5.0, NIST SP 800-63B-4, RFC 9700, RFC 9207 and WebAuthn Level 3. In total 54 weak spots were found, and a last reading of these pages found 20 more gaps and mistakes. Most are fixed in this design. The rest is listed under [What stays a risk](#what-stays-a-risk).

**This doesn't replace a test by someone outside.** That is still needed before going live.

- [Attack by attack](#attack-by-attack)
- [What stays a risk](#what-stays-a-risk)
- [Tests](#tests)
- [The first review](#the-first-review)

## Attack by attack

OIDC isn't built yet: its answers here are the plan.

| Attack | Answer |
|---|---|
| Guess a password | 10 tries, then blocks, and a lock after 100 in a row; counted before the check, over all servers |
| Try one password on many accounts | limits per IP; every wrong try is an event for your monitoring. A large botnet is slowed, not stopped |
| Guess a code | 5 tries per code, and blocks per address after 10 wrong ones, no matter how many codes; locked after 100 in a row; bound to the login that asked |
| Find out who has an account | same answers, work and waiting times; details only after a correct first step |
| Skip a step, or change their order | the server computes what is next; the client can't send it |
| Use a stolen ticket | useless without the device key, dead after one step |
| Change or replay a recorded request | the device signs the whole body of every call; a first step is also refused after 5 minutes |
| Log someone in to the attacker's account | Origin check, and the device key of the start is needed at the end. With OIDC also `state` |
| Swap OIDC codes or providers | planned: PKCE, `nonce`, exact `iss` and `aud`, own redirect address per provider |
| Take over by email at OIDC | planned: only verified emails, own MFA and a code by email; one link per provider and account |
| Trick the server into calling other addresses | SMTP and API addresses come only from the config; TLS always, no redirects |
| Overload with hashing | limited places and waiting time; limits before hashing |
| Fill the tables | limits per IP and minute, at most two sending rows per address, deleted after 1 day; logins end after at most 1 hour; counts of wrong tries end after `reset_after`. The clean-up runs every hour. A lock stays until `Unlock` |
| Mail bombing | codes: one sending place per address, waits up to 1 hour, at most 28 mails a day from strangers. Notices: one an hour and 10 a day for each kind, only to the account's own address, only after a correct first step |
| Put own text into our mails | nothing typed by a person is in a mail; no link is built from the request; line breaks in headers are refused |
| Hide a notice by causing many others | each notice has its own limit; too many are delayed, not dropped |
| Steal the database | personal data, secrets and hashes are encrypted; tokens are hashes; of codes there is nothing |
| Swap encrypted values in the database | bound to table, field and account |
| Read logs | no passwords, PINs, codes, tokens or personal data |
| Keep a session after a password change | `session_version` ends all sessions, `login_version` all running logins. The reset of PIN or MFA raises both. The call to change a password isn't built yet; with the session cache, on other servers within `cache.session_ttl` |

## What stays a risk

These are known and accepted.

| Risk | Why it stays | What helps |
|---|---|---|
| **Phishing** of password, code, PIN and authenticator code | a fake page can pass them on in real time | passkeys. They are the only method here that a fake page can't use |
| **Mailbox taken over** | with `email_otp` as first step, the mailbox is the account | MFA, or a PIN |
| **A stranger keeps the `open` place busy** | they only need your address. On a **new** device you may then wait up to 1 hour for a code by email, and until the next day for one by SMS. Known devices and codes after a correct password are not affected | offer a second way to log in |
| **Cost of SMS** | somebody with a list of 10,000 real customer numbers can cause 50,000 messages a day | a spending limit at your SMS provider; ask for a password first |
| **Guessing codes over many accounts**, if a code is the only step | the limits are per address and per IP; a large attack spreads over both | MFA or a PIN as second step; `digits: 8` makes it 100 times harder |
| **Notices go to one mailbox** | NIST wants at least two addresses. Whoever reads the mailbox can delete the notice | your app also tells the person, with `OnEvent` |
| **The lookup key can't be replaced** | OIDC links and recovery codes can't be calculated again from what is stored | it is encrypted with the master key |
| **A stranger can lock a method for new devices** | NIST wants a method disabled after 100 wrong tries in a row, and `lock_after` does that. Somebody who only knows your address can reach 100 in about 4 days for the password, and in about 7 days for a code by message. Known devices keep working | `Unlock`, or `"lock_after": 0` if you prefer waits that never end |
| **Two logins at once share the count of the authenticator** | when the 9th wrong code ends one login, another open login of the same account goes on with try 10 without a wait. The number of guesses stays the same: 27, then 3 a day | nothing to do |
| **A block can come too early on an overloaded server** | a password try that ends as `LOGIN-BUSY` is taken back, but a block that it helped to start stays. So a block can come before the 10th checked password. It is too strict, never too loose | known devices have their own count and some hashing places of their own; `Unlock` |
| **PIN with a code by email** | by NIST, 6 digits are not a password | add MFA |
| **Provider taken over**, with `join` (OIDC, not built yet) | it can open accounts with an email in `trusted_email_domains` | `refuse`, or MFA for everybody |
| **Password thief before the person set up MFA**, account without email | nothing else is left to check | require MFA from the first login; have an email |
| **Someone blocks a method for new devices** | wrong tries must block. Only an email is needed to block the password there | another way to log in; known devices keep working |
| **Large attack from many addresses** | hashing costs time; login gets slow for new devices | protection in front of the server |
| **SMS** | numbers can be taken over | prefer email or passkeys |
| **Imported slow password hashes** | an unknown address is checked in your current form. Until the first login, a slow imported form (bcrypt 12 and up) answers later when several requests come at once | a warning at import; a longer `min_answer_time`; the first login stores the current form |
| **Someone can write to the database** | they can add a session for any account; a token is only a hash there | a database user only for Shinkai |
| **Running server or master key taken over** | it must read the data to work | keep the key in a secret manager |
| **Infected or unlocked phone** | it is the person's device | short sessions, PIN in the app |
| **Botnet with stolen passwords** | few tries from each IP | MFA; watch the events |
| **An ended session still works for a moment**, with `cache.session_ttl` above `0s` | other servers have it in memory, for 60 seconds at most | `0s`, the default |
| **Libraries** | mainecoon has no outside audit; Go's own mail and HTTP code | updates suggested every week; a scan for known holes at every pull request |

## Tests

The Go tests are in the repository and need only Go and a PostgreSQL 18 in `SHINKAI_TEST_DSN`. They passed on GitHub on 2026-12-30, without the slow ones.

| Where | What it does |
|---|---|
| `pkg/*_test.go` | the rules and the SQL, on a real database. A random test plays many configs, accounts and orders of steps: none skipped a step, MFA or the code before a setup |
| [`test/e2e`](../test/e2e/README.md) | starts the real service and goes through all 46 login options over HTTP: complete, with every step left out, repeated, swapped, and sent 40 times at once. Every answer is compared with [openapi.yaml](openapi.yaml). Also: a killed service, two services on one database, a database that goes away, 39 wrong configs, all examples |
| `test/security` | attacks the real service: guessing, known and unknown addresses by answer and time, swapped steps and tickets of others, changes in the middle of a login, web pages of others, stolen and swapped database rows, floods. `SHINKAI_SECURITY_FULL=1` adds the slow ones, such as 30 days of PIN guesses |
| `test/load` | measures speed: `go run ./test/load -dsn <dsn>` |
| `test/scale` | measures many accounts, up to 100 million, see [Performance](performance.md#many-accounts) |
| `test/flows` | records the [login flows](flows.md) with a real mail server and authenticator app. Needs Docker |

**Not tested**
- real mail, SMS and WhatsApp providers, real browsers and phones, a real proxy in front
- codes by phone in the security test (the end-to-end test has them)
- answer times over a real network, a database on another machine
- a tiny lean in the answer time when 7 logins arrive at once: about 0.06 ms of 500 ms between a known and an unknown address, in the same direction in every run, but within chance in each (120 samples, z about 1). Seeing it would take on the order of a thousand rounds against one address, and wrong tries are locked after 100
- everything that isn't built: OIDC, passkey, device lock, refresh, logout, Bun

**Must be done when these are built**
- a passkey of another account in every step; passkeys with real browsers, device lock with real phones
- a fake OIDC provider: wrong signature, `none`, wrong `iss`, `aud`, `nonce`, `state`, old token, unverified email

**Speed**, measured on 2026-12-29: one server and PostgreSQL 18 on the same machine (32 threads), 100,000 accounts, 10 database connections

| What | Result |
|---|---|
| session checks | 71,000 a second, 99% within 5 ms. With 40 connections 101,000 |
| password logins | 275 a second. Each takes 501 ms, because no answer comes earlier than `min_answer_time`; the hash itself needs 64 ms |
| password and PIN | 1.0 second for both calls |
| session checks while logins run without end | 99% within 3 ms |
| 2,048 logins at once | 272 a second succeed, 64% get `LOGIN-BUSY` |
| codes by email | handed to the mail server after 7 ms; 541 a second in a burst |
| memory | 28 MiB at the start, 48 MiB after 8 minutes of steady work, 275 MiB with 4,096 open connections |

A test by someone outside before going live is still needed. Reviews from inside the project don't replace it.

## The first review

In December 2026 an earlier version of this design was reviewed. What became of the proposals:

| Proposal | Now |
|---|---|
| a stranger can keep someone locked out | known devices have their own counts |
| `RequireSession` accepts requests from other subdomains | it checks the `Origin` |
| a key change can lose blocks | the lookup key stays, so counts keep their place |
| a session can survive a password change at a stricter isolation level | every transaction sets `READ COMMITTED` |
| a server with a wrong key tells everyone "wrong password" | it refuses to start |
| `Migrate` doesn't know the installed version | `shinkai_migrations` |
| 1000 logins a minute per IP is loose | 100, and 50 wrong ones in 10 minutes |
| clients could treat every success as signed in | only 200 is, unfinished is 202 |
| remove the caches, and the stored IP and browser name | removed. A session cache came back as a setting, off by default |
| finding accounts by email | built: `Accounts.Find` |
| checking the old password, sign out everywhere, admin commands | in the [account module](modules/account/README.md) or later |

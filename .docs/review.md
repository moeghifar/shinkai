# Security review

The login was attacked on paper from every position: nothing, only the email, the password, the mailbox, an unlocked phone, a copy of the database, or an own account. Several rounds were done by AI agents that did not know the earlier findings, and compared with OWASP ASVS 5.0, NIST SP 800-63B-4, RFC 9700, RFC 9207 and WebAuthn Level 3. In total 54 weak spots were found, and a last reading of these pages found 20 more gaps and mistakes. Most are fixed in this design. The rest is listed under [What stays a risk](#what-stays-a-risk).

**This doesn't replace a test by someone outside.** That is still needed before going live.

- [Attack by attack](#attack-by-attack)
- [What stays a risk](#what-stays-a-risk)
- [Tests](#tests)
- [The first review](#the-first-review)

## Attack by attack

| Attack | Answer |
|---|---|
| Guess a password | 10 tries, then blocks; counted before the check, over all servers |
| Try one password on many accounts | limits per IP; reported when many accounts fail. A large botnet is slowed, not stopped |
| Guess a code | 5 tries per code, and blocks per address after 10 wrong ones, no matter how many codes; bound to the login that asked |
| Find out who has an account | same answers, work and waiting times; details only after a correct first step |
| Skip a step, or change their order | the server computes what is next; the client can't send it |
| Use a stolen ticket | useless without the device key, dead after one step |
| Log someone in to the attacker's account | Origin check, `state`, and the device key of the start is needed at the end |
| Swap OIDC codes or providers | PKCE, `nonce`, exact `iss` and `aud`, own redirect address per provider |
| Take over by email at OIDC | only verified emails, own MFA and a code by email; one link per provider and account |
| Trick the server into calling other addresses | provider, SMTP and API addresses come only from the config; `https`, no redirects |
| Overload with hashing | limited places and waiting time; limits before hashing |
| Fill the tables | limits per IP and minute, at most two sending rows per address, deleted after 1 day, logins deleted after at most 1 hour |
| Mail bombing | codes: one sending place per address, waits up to 1 hour, at most 28 mails a day from strangers. Notices: one an hour and 10 a day for each kind, only to the account's own address, only after a correct first step |
| Put own text into our mails | nothing typed by a person is in a mail; no link is built from the request; line breaks in headers are refused |
| Hide a notice by causing many others | each notice has its own limit; too many are delayed, not dropped |
| Steal the database | personal data, secrets and hashes are encrypted; tokens are hashes; of codes there is nothing |
| Swap encrypted values in the database | bound to table, field and account |
| Read logs | no passwords, PINs, codes, tokens or personal data |
| Keep a session after a password change | `session_version` ends all sessions and running logins |

## What stays a risk

These are known and accepted.

| Risk | Why it stays | What helps |
|---|---|---|
| **Phishing** of password, code, PIN and authenticator code | a fake page can pass them on in real time | passkeys. They are the only method here that a fake page can't use |
| **Mailbox taken over** | with `email_otp` as first step, the mailbox is the account | MFA, or a PIN |
| **A stranger keeps the `open` place busy** | they only need your address. On a **new** device you may then wait up to 1 hour for a code by email, and until the next day for one by SMS. A code you already have keeps working; known devices and codes after a correct password are not affected | offer a second way to log in |
| **Cost of SMS** | somebody with a list of 10,000 real customer numbers can cause 50,000 messages a day | a spending limit at your SMS provider; ask for a password first |
| **Guessing codes over many accounts**, if a code is the only step | the limits are per address and per IP; a large attack spreads over both | MFA or a PIN as second step; `digits: 8` makes it 100 times harder |
| **Notices go to one mailbox** | NIST wants at least two addresses. Whoever reads the mailbox can delete the notice | your app also tells the person, with `OnEvent` |
| **The lookup key can't be replaced** | OIDC links and recovery codes can't be calculated again from what is stored | it is encrypted with the master key |
| **Blocks end by themselves** | NIST wants a login method disabled after 100 wrong tries in a row; ours waits 24 hours each time | `"final": { "action": "lock" }` |
| **PIN with a code by email** | by NIST, 6 digits are not a password | add MFA |
| **Provider taken over**, with `join` | it can open accounts with an email in `trusted_email_domains` | `refuse`, or MFA for everybody |
| **Password thief before the person set up MFA**, account without email | nothing else is left to check | require MFA from the first login; have an email |
| **Someone blocks a method for new devices** | wrong tries must block. Only an email is needed to block the password there | another way to log in; known devices keep working |
| **Large attack from many addresses** | hashing costs time; login gets slow for new devices | protection in front of the server |
| **SMS** | numbers can be taken over | prefer email or passkeys |
| **Running server or master key taken over** | it must read the data to work | keep the key in a secret manager |
| **Infected or unlocked phone** | it is the person's device | short sessions, PIN in the app |
| **Botnet with stolen passwords** | few tries from each IP | MFA; watch the events |
| **Libraries** | mainecoon has no outside audit; Go's own mail and HTTP code | updates, weekly scan |

## Tests

**Done, in a throwaway version**

| Tested | Result |
|---|---|
| random configs, accounts and orders of steps | about 375,000 logins ended in a session. None skipped a step, MFA, or the code before a join, new account or setup |
| bad configs | all 16 refused |
| address exists but no code can be sent | setup refused |
| correct step in an unfinished login | takes back only itself, never a block |
| who is it at OIDC | all 12 cases as in the table |
| same step 40 times at once | 1 accepted |
| finishing 40 times at once | 1 session |
| password change, suspension or expiry during a login | no session |
| PIN with new logins in between, 30 days, best possible timing | 360 guesses, so 12 a day |
| passkey of another account | not found |
| two logins set the first PIN at once | 1 wins, the other ends |
| old password stored again after a change | refused |
| code by message: 2,000 requests at once; asking every 10 seconds for a day; a stranger asks while you wait; right code sent 4 times at once; 40 wrong at once; 13 honest logins in 26 minutes | 1 row, 1 mail; 28 mails; your code still works; 1 accepted; none, and the code is dead; all work |
| stranger uses up the tries of the address; owner logs in while a stranger watches the waits; late worker; most guesses a day | your code still works; no difference seen; refused; 34 in the test |
| notices: 30 events at once, an event while sending, a late worker, limit reached, a change rolled back | one mail with all 30; nothing lost; not sent twice; delayed, other notices not held back; none |
| earlier: one mail for 30 requests at once, SMTP and API errors, authenticator and hash forms against known examples, session limits | all passed |

These test the rules and the SQL. **Not tested:** anything over HTTP, real mail and SMS providers, the warnings at start, the language check, the signature over the whole body, the order of the limits per IP, the count that stays for suspended accounts, the start checks for `notices`, retries until `ttl`, `min_answer_time`, the limits in memory, real OIDC, real passkeys.

**Must be done while building, because nothing has been tested over HTTP yet**
- the whole flow of each option in [Login options](modules/login/README.md#login-options), with every step left out, repeated, swapped and sent 40 times at once
- answer and time for known and unknown addresses
- the limits and blocks of [Limits](architecture/security.md#limits), and the acceptance tests of every page
- a passkey and a code of another account in every step
- a fake OIDC provider: wrong signature, `none`, wrong `iss`, `aud`, `nonce`, `state`, old token, unverified email
- passkeys with real browsers, device lock with real phones
- cookies, Origin, repeated and unknown JSON fields, large bodies
- random input for every parser; scans for known weak libraries

A test by someone outside before going live is still needed. Reviews by AI agents don't replace it.

## The first review

In December 2026 an earlier version of this design was compared with 17 open-source servers and 18 Go libraries. What became of its proposals:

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
| remove the caches, and the stored IP and browser name | removed |
| finding accounts by email, checking the old password, sign out everywhere, admin commands | in the [account module](modules/account/README.md) or later |

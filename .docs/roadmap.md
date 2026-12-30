# Roadmap: the checklist

What comes next, in order. Tick a box when its tests pass, not when the code exists. What is built today is in [Features](features.md).

**The goal.** First usable (phases 1 to 3), then level with the other login projects (4 and 5), then ahead of them (6). [Shinkai and the others](comparison.md) says where we stand.

**Rules for every item**

1. The page in `.docs` is written before the code, and [openapi.yaml](openapi.yaml) with it.
2. Every item gets tests in three places: the package, the whole flow over HTTP ([test/e2e](../test/e2e)) and attacks ([test/security](../test/security)).
3. A new call follows the rules that exist: strict JSON, `Origin` check, `Device-Signature` over the whole body, same answer for known and unknown, counted before checked.
4. Safe by default. A weaker setting gives a warning at start.
5. Fewer calls and fewer settings win. If the server can decide it, the client doesn't have to.

- [Phase 0: this branch](#phase-0-this-branch)
- [Phase 1: stay signed in, sign out](#phase-1-stay-signed-in-sign-out)
- [Phase 2: help a person](#phase-2-help-a-person)
- [Phase 3: people manage themselves](#phase-3-people-manage-themselves)
- [Phase 4: passkeys](#phase-4-passkeys)
- [Phase 5: other providers and other frameworks](#phase-5-other-providers-and-other-frameworks)
- [Phase 6: ahead of the others](#phase-6-ahead-of-the-others)
- [Release gate](#release-gate)
- [Always](#always)

## Phase 0: this branch

- [x] Login with password, code, PIN, authenticator app, recovery codes, in steps from the config
- [x] Session check, cookies for web, tokens for mobile
- [x] Limits, hidden accounts, encryption, device signature on every call
- [x] Speed: shared reads, optional cache, measured to 100 million accounts
- [x] Docs: usage, frontend, recorded flows, standards, comparison
- [ ] Pull request opened, and the checks on GitHub green for the first time
- [ ] Private vulnerability reporting switched on in the repository settings

## Phase 1: stay signed in, sign out

One design: all three share the session row and the device key. Outline: [Session](modules/session/README.md), [Logout](modules/logout/README.md).

- [ ] **Refresh** `POST /v1/session/refresh`: new tokens without a new login, signed by the device key
  - [ ] the old refresh token works once; a wrong key ends the session and gives an event
  - [ ] two tabs and a reloaded page are not theft: the right key with an old nonce gets the new nonce and tries again
  - [ ] a lost answer can be repeated within `retry_window`
  - [ ] never later than login + `max_age`; the MFA time is not renewed
  - [ ] `session.idle_timeout`: no refresh after this long without one
  - [ ] limit per IP (`rate_limit.refresh_per_ip`), index for the previous token
  - [ ] 40 refreshes at once leave one working pair
- [ ] **Logout** `POST /v1/logout`: ends this session by access **or** refresh token, clears both cookies, 204 also without a session
- [ ] **Sign out everywhere** `POST /v1/logout/all` and `Session.EndAll` in Go
- [ ] **Lost device key** (browser data cleared, new phone): written down and tested. The session is dead, the device counts as new
- [ ] `shinkai.js`: refresh by itself, one tab at a time (`navigator.locks`), `logout()`
- [ ] Session check and attack tests also run with the session cache on
- [ ] An unknown or ended token gives an event, limited per IP

Done when: a person stays signed in for 7 days, can sign out for real, and a stolen refresh token is useless without the device.

## Phase 2: help a person

- [x] `Accounts.Find`: the account of a proven email, phone or username, in Go
- [ ] **Account control** in Go and as commands: `Get`, `SetPassword`, `Suspend`, `Activate`, `Close`, `end-sessions`, `reset-pin`, `reset-mfa`
  - [ ] every change ends sessions and running logins, also when it races with a login, step or refresh
  - [ ] addresses and passwords come from stdin, never from a flag
  - [ ] after closing, no readable value of the person is left in any table
- [ ] **Forgotten password** `POST /v1/password/reset` and `/finish`
  - [ ] always the same answer; it signs nobody in and never removes PIN or MFA
  - [ ] code guesses here and in the login share one count
  - [ ] it also ends the lock after 100 wrong tries
- [ ] **Notices** for a changed password and a closed account
- [ ] **Leaked-password hook**: your app may check a new password against a breach service
- [ ] New passwords: compare whole values with the person's data, not parts; no pattern rule beyond the blocklist

Done when: the support desk can handle "I forgot my password" and "my account was stolen" without SQL.

## Phase 3: people manage themselves

One idea keeps it small: a sensitive change needs a **login not older than 10 minutes**, with MFA if the person has it. No second "confirm it's you" flow.

- [ ] **Step-up**: prove a step again inside a session, without a full new login
- [ ] **Add and remove MFA** while signed in; with `mfa.mode: optional` people can finally enrol
- [ ] **New recovery codes**; one new code when one was used
- [ ] **Change password**, **change PIN**, **change email or phone** with a code to the new address and a notice to the old one
- [ ] **My devices**: list, sign one out
- [ ] **Signup** `POST /v1/signup` and `/finish`, off by default
  - [ ] known and unknown addresses can't be told apart before the code
  - [ ] nothing about a stranger is stored before the code is right
  - [ ] the config lists which fields a person may set
- [ ] **Table updates**: numbered steps, safe to run again, tested from every older version
- [ ] **API made smaller**
  - [ ] only the calls your config uses are mounted
  - [ ] a code is sent by itself after a correct step; `/challenge` only for "send again"
  - [ ] `/setup` only for the authenticator app
  - [ ] `next` says what to ask for: field name and number of digits
- [ ] Default of `max_devices` decided (today 1 web and 1 mobile)
- [ ] Old known devices are deleted after 90 days

Done when: a public site can run on Shinkai without its own account code.

## Phase 4: passkeys

The only method that a fake login page can't use. Without it there is no "AAL2 by NIST".

- [ ] **Passkey** (WebAuthn) as first step and as second step
  - [ ] user verification required; counter and backup flags stored
  - [ ] add, name and remove passkeys in the settings calls
  - [ ] `shinkai.js` does the browser part
- [ ] **Device lock**: fingerprint, face or phone PIN unlocks a key in the phone's hardware, with attestation
- [ ] **Reference code for mobile**: Kotlin and Swift for the device key and the signature (raw `r||s`, 65-byte key)
- [ ] A config can require a phishing-resistant method

Done when: [Standards](compliance.md) gap 3 is closed.

## Phase 5: other providers and other frameworks

- [ ] **Login with Google and other OIDC providers**: PKCE S256, `state`, `nonce`, exact redirect address, `iss` checked; joining with an existing account only by a proven email and only if the config allows it
- [ ] **Login and consent app for [Ory Hydra](https://github.com/ory/hydra)**, so that Shinkai accounts can sign in to other apps. Hydra set to require PKCE
- [ ] **`net/http` handlers**, so that every Go project can mount Shinkai
- [ ] **Bun** as a second store
- [ ] **Webhooks** for events, signed; or a stored event log
- [ ] **Hook in front of the first step** for a CAPTCHA or another proof
- [ ] **Admin API** for the standalone service, off by default, with its own key
- [ ] More languages for messages

## Phase 6: ahead of the others

Things most projects don't have, or keep for a paid edition.

**Keys and data**

- [ ] `Rekey`: change the data key without downtime; count its uses
- [ ] Master key from a KMS or HSM (AWS, GCP, Vault, OpenBao)
- [ ] Export and delete everything of one person, as a command
- [ ] An event log where a removed or changed line can be detected

**Sessions**

- [ ] Sessions bound to a key in hardware where the browser has [DBSC](https://w3c.github.io/webappsec-dbsc/); follow DPoP (RFC 9449) for the mobile tokens, so the device signature becomes a standard one
- [ ] Refresh answers a network change or a new country with a step-up, by a hook your app fills

**Attacks**

- [ ] Warning when many accounts are attacked at once (one password tried on many addresses)
- [ ] A growing delay as an alternative to the lock, with numbers that show the same guess budget
- [ ] Waits that follow the real speed of the server, not a fixed number
- [ ] Notices to a second address

**Proof**

- [ ] A test that plays random configs and call orders for hours and never finds a skipped step (it exists; make it part of every release)
- [ ] Fuzzing of every parser in CI
- [ ] The load test in CI, failing when a number drops by more than 10%
- [ ] SBOM, signed images and releases, builds that can be repeated bit by bit
- [ ] An outside security test before each major release, published
- [ ] A way to pay people who report holes

**Easier to use**

- [ ] A ready login page to copy, in plain HTML and for React
- [ ] `shinkai doctor`: checks config, proxy headers, TLS, mail sending and clock, and says what to fix
- [ ] A guide for moving from another system, with password hashes

## Release gate

Before the first version number. No new features.

- [ ] Phases 1 and 2 done; phase 3 at least table updates
- [ ] Chrome, Firefox and Safari; an Android and an iOS app; a real proxy; a real mail and SMS provider
- [ ] A backup restored once with the master key from another place; the master key changed once
- [ ] Sessions cleaned up when they end
- [ ] Attack tests, also the slow ones, run by themselves every week
- [ ] A security test by somebody outside, with no open serious finding
- [ ] [Standards](compliance.md) read again: every gap closed or explained
- [ ] SBOM and a signed image

## Always

- Every change updates the page in `.docs`, [openapi.yaml](openapi.yaml) and the [recorded flows](flows.md) (`test/flows/run.sh`).
- A new risk goes to [What stays a risk](review.md#what-stays-a-risk). A closed one is removed there.
- Numbers in [Performance](performance.md) are measured again after a change of the hot path.
- [Shinkai and the others](comparison.md) is read again every half year: the others move too.

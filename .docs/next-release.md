# Next release: the checklist

What comes next, and what must be true before it is released. What works today is in [Features](features.md).

**Goal:** a person stays signed in for 7 days and can sign out for real. Until then people log in again after an hour, and Shinkai is only for trying out.

**Rules for every item**

1. The page in `.docs` is written before the code, and [openapi.yaml](openapi.yaml) with it.
2. Every item gets tests in three places: the package, the whole flow over HTTP ([test/e2e](../test/e2e)) and attacks ([test/security](../test/security)).
3. A new call follows the rules that exist: strict JSON, `Origin` check, `Device-Signature` over the whole body, same answer for known and unknown, counted before checked.
4. Tick a box when its tests pass, not when the code exists.

## Stay signed in, sign out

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
- [ ] Session check and attack tests also run with the session cache on
- [ ] An unknown or ended token gives an event, limited per IP

Done when: a person stays signed in for 7 days, can sign out for real, and a stolen refresh token is useless without the device.

## Small things found on the way

- [ ] A try that ends as `LOGIN-BUSY` also ends the block it helped to start, see [the risks](review.md#what-stays-a-risk)
- [ ] `LOGIN-BUSY` tells the client when to try again (`Retry-After`)
- [ ] A warning at start when `lock_after` is 0 or above 100
- [ ] Suspending an account ends its sessions for good, also when it is activated again
- [ ] Counters that are blocked for ever are deleted with their account
- [ ] `expires_in` never says more than the login really has left (1 hour in total)
- [ ] "Send again" uses the language of the account, also when the first code was refused by the wait
- [ ] Before the first proven step, only a wrong answer counts as a failure of the IP address, not a 429 or a database error

## Release gate

Before anybody uses Shinkai for real people. This is more than the next release.

- [ ] Everything above, forgotten password, account control (suspend, close, set a password)
- [x] [Updates of the tables](architecture/database.md#updating-the-tables)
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

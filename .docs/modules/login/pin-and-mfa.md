# Login: PIN and MFA

- [PIN](#pin)
- [MFA methods](#mfa-methods)
- [Wrong codes](#wrong-codes)
- [When is MFA asked?](#when-is-mfa-asked)
- [Adding a missing PIN or MFA method](#adding-a-missing-pin-or-mfa-method)
- [Acceptance tests](#acceptance-tests)

**Not built yet:** passkey and device lock. They are marked as "planned" here and refused at start. See [next release](../../next-release.md).

## PIN

A PIN can be a later step of a login option, such as `["identifier_password", "pin"]`. It is never the first step.

| Wrong PIN | What happens |
|---|---|
| 1st, 2nd, 3rd | 401 `PIN-INVALID` with `meta.retry_after`, then wait 1 second, 2 minutes, 5 minutes. A try during the wait: 429 `PIN-RATE-LIMITED` |
| 4th | this login ends: 401 `PIN-LOCKED`. **Log in again from the first step** |
| 8th | the same |
| 12th | the same, and no PIN is accepted for 24 hours: 429 `PIN-RATE-LIMITED` |

- The 4th wrong PIN ends the login also if the client hangs up, and the person gets the notice `step_blocked`. Sessions stay.
- **A new login alone does not clear the count.** Only one completed with the correct PIN does, or 24 hours without a try. Otherwise a thief with the password could log in again and again and try every PIN. A correct PIN in a login that isn't finished gives back only its own try.
- So at most 12 guesses a day for all unknown devices together. Each known device has its own count with the same steps. `new_logins` is how often a new login gives another round. For the count, the list of delays is written out: `1s, 2m, 5m, 0, 1s, 2m, 5m, 0, 1s, 2m, 5m`, one try per delay, then `final`. The 0 is there because the login has just ended, so no wait is needed. The login ends at every 4th wrong try.
- Signed-in devices stay signed in: wrong PINs during a login may come from a thief. Planned: wrong PINs **inside** the app will sign everybody out. The PIN calls of the app are not built yet.
- PIN and password are both something you know. So a PIN does not replace MFA and gives AAL1.
- Refused as a new PIN with 400 `PIN-VALIDATION`: wrong length (`min_length` to `max_length`, 6 by default), 123456, 111111, other PINs that many people use, a birthday stored in the profile, and digits that are part of the person's own values. This is not counted as a wrong try, and the ticket stays.
- Checking a PIN needs a place for hashing, like a password. If none gets free in time, the answer is 503 `LOGIN-BUSY` with `Retry-After`, and the try is given back as if it had never come.
- Forgotten PIN: your app calls `Account.ResetPIN`, and the next login asks for a new one if the option needs it.

## MFA methods

| Method | How it is checked | Why it can't be used twice |
|---|---|---|
| `mfa_authenticator` | 6-digit code of an authenticator app (RFC 6238), the current one and the one before | the time step of the last used code is noted; this code and older ones are refused |
| `recovery_code` | 10 codes of 128 random bits, shown once. Spaces, dashes and small letters don't matter | marked as used |
| planned: `mfa_passkey` | WebAuthn with finger, face or device PIN, always required | the text to sign works once |
| planned: `mfa_device_lock` | P-256 **and** ML-DSA-65 signature over the same text; both must be correct | the text to sign works once |

- Authenticator codes use SHA-1 by default, because many apps ignore the others. SHA-256 and SHA-512 by config.
- The codes of all accepted times are always compared, so the time of the answer tells nothing.
- The QR code holds only the name of your service, never an address or name of the person.
- **A code is used up together with the step.** A recovery code is first marked as used in a transaction that is rolled back: only that tells whether it is right. The real use comes in the transaction of the login. So a login that fails for another reason doesn't cost a code.
- **Planned, device lock:** the P-256 key will be in the phone's hardware and open with finger, face or phone lock. The ML-DSA-65 key will be stored encrypted by it. It protects against future quantum computers.
- A fake login page can pass on every method that is built today. Only the planned passkey will stop that.

## Wrong codes

`mfa_authenticator` and `recovery_code` have one count each, per account, and a known device has its own. So the other method can still be used while one waits.

**Authenticator.** 3 wrong codes, 10 seconds, 3 rounds, then the login ends:

| Wrong code | What happens |
|---|---|
| 1st, 2nd | 401 `MFA-INVALID` |
| 3rd, 6th | 401 `MFA-INVALID` with `meta.retry_after`, then wait 10 seconds. A try during the wait: 429 `MFA-RATE-LIMITED`, and the ticket stays |
| 9th | this login ends: 401 `MFA-LOCKED`. **Log in again from the first step.** The next login goes on at try 10, without a wait |
| 18th | the same |
| 27th | the same, and no code is accepted for 24 hours: 429 `MFA-RATE-LIMITED` |
| every 3rd after that | the login ends, and 24 hours again |

- The login ends also if the client hangs up, and the person gets the notice `step_blocked`. There is no notice for the waits of 10 seconds. Sessions stay.
- **A new login alone does not clear the count.** Only one completed with the correct code does, or `reset_after` (7 days) without a try. The right password of a new login clears nothing.
- So at most 27 guesses a day for all unknown devices together, and 3 more on every later day. Each known device has its own count with the same steps.
- `new_logins` is how often a new login gives another round, as for the PIN. For the count, the list of delays is written out: `10s, 10s, 0, 10s, 10s, 0, 10s, 10s`, 3 tries per delay, then `final`. The login ends at every 9th wrong code, and after the list at every 3rd.
- The first code of a new authenticator is counted in the same way, so wrong codes end that login too.
- Two logins at once share the count. When one of them ends at the 9th wrong code, the other can go on with try 10.

**Recovery code.** A wrong one is 401 `MFA-INVALID`. After 5 wrong ones no code is checked for 10 minutes, after 10 for 1 hour, then for 24 hours after every 5 more: 429 `MFA-RATE-LIMITED`. The wrong code that starts a wait has `meta.retry_after`, and the person gets the notice `step_blocked`. Wrong recovery codes never end the login.

## When is MFA asked?

| `mfa` of the option, or `mfa.mode` | Person has a method | Person has none |
|---|---|---|
| `off` (only for everything) | not asked. Planned: an OIDC join will ask | signed in |
| `optional` | must use it | signed in |
| `required` | must use it | adds one now, before the session exists |

- Whoever has MFA is asked on every way in.
- Planned: a passkey or device lock as first step will count as MFA.
- If the person's method was removed from the config, the login is refused with 403 `LOGIN-STEP-UNAVAILABLE`. Only your app can help, with `Account.ResetMFA`.

## Adding a missing PIN or MFA method

If an option needs a PIN or MFA and the person has none, the login asks for it **before** the session exists. So a new account does this in its very first login.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Shinkai
    C->>S: first step: password
    S-->>C: 202 verify email_otp (only if there is a verified email)
    C->>S: challenge, then step with the code
    S-->>C: 202 setup mfa_authenticator
    C->>S: POST /v1/login/setup
    S-->>C: secret for the QR code
    C->>S: step with the first code
    S-->>C: 200 signed in, and 10 recovery codes
```

**Confirming first, `mfa.confirm`**

| Value | Meaning |
|---|---|
| `auto` (default) | a verified email exists: a code by email is needed. Otherwise a verified phone: a code by phone. No verified address: the steps just done are enough. **An address exists, but no code can be sent: refused** with 403 `LOGIN-STEP-UNAVAILABLE`, never skipped |
| `login` | the steps just done are always enough |

A code by message in the same login already counts. Why this step? A stolen password alone must not be enough to add a PIN or MFA method.

**Setup**
```json
{ "ticket": "<43 characters>", "method": "mfa_authenticator" }
```

The answer is 202, or 204 for a PIN. The ticket stays the same. A method that is not needed now is 400 `LOGIN-VALIDATION`.

| `method` | Answer | Finish with `/v1/login/step` |
|---|---|---|
| `mfa_authenticator` | `secret`, `otpauth_url` | first `code` |
| planned: `mfa_passkey` | `public_key` | `credential` |
| planned: `mfa_device_lock` | `challenge`, `credential_id` | `credential_id`, `public_key`, `public_key_pq`, `signature`, `signature_pq` |
| `pin` | nothing, 204 | `pin` with the new PIN |

**What the server does:** the checks of every call with a ticket ([1 to 8](README.md#answers-and-next-steps)). For a PIN that is all, and nothing is stored: `/setup` can also be left out. For an authenticator it makes a new secret, and in one transaction it locks the login row and the account, checks again that a method is still missing (401 `LOGIN-EXPIRED`), stores the secret encrypted as a `pending` row, and notes this row in the login. Calling `/setup` again makes a new secret, and only the newest one works. Old pending rows are deleted by the hourly clean-up.

- A PIN is set first, then the MFA method.
- If the person already has a method, setup is never offered. They must use it. Adding a second one is done later, signed in.
- The new method belongs to this one login until it is proven. An authenticator waits as a `pending` row. Planned: a passkey or device lock will be stored only with the finishing step, because its public key arrives there. Two logins at once can't finish each other's setup. The first one raises `login_version`, which ends the other.
- Recovery codes are made with the first MFA method and shown once, in the 200 answer. MFA is always the last thing added, so this step always ends the login. If that answer is lost, the method itself still works. Calls to make new codes while signed in are not built yet.
- **The person is told by email** when a PIN or MFA method is added, or a recovery code is used ([Messages](../messages/README.md)). Shinkai also reports it to `OnEvent`.
- **Existing users:** with `migration.since`, accounts created before that date may still log in without MFA until 14 days after that date, or for 5 logins, whichever ends first. The date is fixed, so a forgotten account doesn't stay open for years. The 200 answer then has `"mfa_setup": { "until": "…", "logins_left": 4 }`. New accounts have no grace period.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Over 30 days, with new logins in between, no more than 12 wrong PINs a day are checked |
| 2 | Wrong PINs in a login end only that login, never a session |
| 3 | An authenticator code or recovery code works once, also when sent many times at once. Over new logins, no more than 27 wrong authenticator codes are checked before 24 hours pass |
| 4 | The examples of RFC 6238 give the right codes |
| 5 | Planned: one correct and one wrong signature of a device lock are refused |
| 6 | A method is never added without the code by message when an address exists. If it can't be sent, setup is refused |
| 7 | Two logins that add a method at once: one wins, the other ends |
| 8 | Setup is never offered to someone who has a method |
| 9 | The grace period ends for everybody on the fixed date |

# Login: PIN and MFA

- [PIN](#pin)
- [MFA methods](#mfa-methods)
- [When is MFA asked?](#when-is-mfa-asked)
- [Adding a missing PIN or MFA method](#adding-a-missing-pin-or-mfa-method)
- [Acceptance tests](#acceptance-tests)

## PIN

A PIN can be a later step of a login option, such as `["identifier_password", "pin"]`. It is never the first step.

| Wrong PIN | What happens |
|---|---|
| 1st, 2nd, 3rd | 401 `PIN-INVALID`, then wait 1 second, 2 minutes, 5 minutes. A try during the wait: 429 `PIN-RATE-LIMITED` |
| 4th | this login ends: 401 `PIN-LOCKED`. **Log in again from the first step** |
| 8th | the same |
| 12th | the same, and no PIN is accepted for 24 hours: 429 `PIN-RATE-LIMITED` |

- **A new login alone does not clear the count.** Only one completed with the correct PIN does, or 24 hours without a try. Otherwise a thief with the password could log in again and again and try every PIN.
- So at most 12 guesses a day for all unknown devices together. `new_logins` is how often a new login gives another round. For the count, the list of delays is written out: `1s, 2m, 5m, 0, 1s, 2m, 5m, 0, 1s, 2m, 5m`, one try per delay, then `final`. The login ends at every 4th wrong try.
- Signed-in devices stay signed in: wrong PINs during a login may come from a thief. Wrong PINs **inside** the app sign everybody out. That part comes with the PIN calls of the app.
- PIN and password are both something you know. So a PIN does not replace MFA and gives AAL1.
- Refused as a new PIN: 123456, 111111, a birthday stored in the profile and similar.
- Forgotten PIN: your app calls `Account.ResetPIN`, and the next login asks for a new one.

## MFA methods

| Method | How it is checked | Why it can't be used twice |
|---|---|---|
| `mfa_authenticator` | 6-digit code of an authenticator app (RFC 6238), the current one and the one before | the last used code is noted |
| `mfa_passkey` | WebAuthn with finger, face or device PIN, always required | the text to sign works once |
| `mfa_device_lock` | P-256 **and** ML-DSA-65 signature over the same text; both must be correct | the text to sign works once |
| `recovery_code` | 10 codes, shown once | marked as used |

- Authenticator codes use SHA-1 by default, because many apps ignore the others. SHA-256 and SHA-512 by config.
- **Device lock:** the P-256 key is in the phone's hardware and opens with finger, face or phone lock. The ML-DSA-65 key is stored encrypted by it. It protects against future quantum computers.
- Only a passkey can't be tricked by a fake login page.

## When is MFA asked?

| `mfa` of the option, or `mfa.mode` | Person has a method | Person has none |
|---|---|---|
| `off` (only for everything) | not asked, except at an OIDC join | signed in |
| `optional` | must use it | signed in |
| `required` | must use it | adds one now, before the session exists |

- Whoever has MFA is asked on every way in.
- A passkey or device lock as first step already counts as MFA.
- If the person's method was removed from the config, the login is refused. Only your app can help, with `Account.ResetMFA`.

## Adding a missing PIN or MFA method

If an option needs a PIN or MFA and the person has none, the login asks for it **before** the session exists. So a new account does this in its very first login.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Shinkai
    C->>S: first step: password
    S-->>C: 202 verify email_otp (only if there is a verified email)
    C->>S: challenge, then step with the code
    S-->>C: 202 setup mfa_authenticator or mfa_passkey
    C->>S: POST /v1/login/setup
    S-->>C: secret for the QR code
    C->>S: step with the first code
    S-->>C: 200 signed in, and 10 recovery codes
```

**Confirming first, `mfa.confirm`**

| Value | Meaning |
|---|---|
| `auto` (default) | a verified email exists: a code by email is needed. Otherwise a verified phone: a code by phone. No verified address: the steps just done are enough. **An address exists, but no code can be sent: refused**, never skipped |
| `login` | the steps just done are always enough |

A code by message or a passkey in the same login already counts.

**Setup**
```json
{ "ticket": "<43 characters>", "method": "mfa_authenticator" }
```

The answer is 202, or 204 for a PIN. The ticket stays the same.

| `method` | Answer | Finish with `/v1/login/step` |
|---|---|---|
| `mfa_authenticator` | `secret`, `otpauth_url` | first `code` |
| `mfa_passkey` | `public_key` | `credential` |
| `mfa_device_lock` | `challenge`, `credential_id` | `credential_id`, `public_key`, `public_key_pq`, `signature`, `signature_pq` |
| `pin` | nothing, 204 | `pin` with the new PIN |

- A PIN is set first, then the MFA method.
- If the person already has a method, setup is never offered. They must use it. Adding a second one is done later, signed in.
- The new method belongs to this one login until it is proven. An authenticator waits as a `pending` row. A passkey or device lock is stored only with the finishing step, because its public key arrives there. Two logins at once can't finish each other's setup. The first one raises `login_version`, which ends the other.
- Recovery codes are made with the first MFA method of any kind and shown once, in the 200 answer. If that answer is lost, the method itself still works. New codes come with the calls for signed-in users. Making new codes deletes the old ones.
- **The person is told by email** when a PIN, MFA method or OIDC link is added, or a recovery code is used ([Messages](../messages/README.md)). Shinkai also reports it to `OnEvent`.
- **Existing users:** with `migration.since`, accounts created before that date may still log in without MFA until 14 days after that date, or for 5 logins, whichever ends first. The date is fixed, so a forgotten account doesn't stay open for years. The 200 answer then has `"mfa_setup": { "until": "…", "logins_left": 4 }`. New accounts have no grace period.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Over 30 days, with new logins in between, no more than 12 wrong PINs a day are checked |
| 2 | Wrong PINs in a login end only that login, never a session |
| 3 | An authenticator code, recovery code, challenge or signature works once, also when sent many times at once |
| 4 | The examples of RFC 6238 give the right codes |
| 5 | One correct and one wrong signature of a device lock are refused |
| 6 | A method is never added without the code by message when an address exists. If it can't be sent, setup is refused |
| 7 | Two logins that add a method at once: one wins, the other ends |
| 8 | Setup is never offered to someone who has a method |
| 9 | The grace period ends for everybody on the fixed date |

# Module: account

**Built:** the functions marked "yes". The others are only an outline, see [next release](../../next-release.md).

Go functions for your own signup page, admin page or command. There are no HTTP calls for them.

> **Your code must check who is allowed to call these functions.** Shinkai does not.

| Function | Does | Built |
|---|---|---|
| `Create` | adds a person. Options: `WithVerified`, `WithPassword`, `WithPasswordHash` for imports, `WithLocale` | yes |
| `Verify` | marks an email or phone as proven. Before that, it doesn't work for login | yes |
| `Unlock` | ends every block after wrong tries, for all methods and all known devices | yes |
| `ResetPIN` | removes the PIN; the next login asks for a new one if the option needs it | yes |
| `ResetMFA` | removes all MFA methods and recovery codes | yes |
| `Find` | the account id for a proven email, phone or username, written in full. For your own staff only: its error tells whether an address has an account | yes |
| `Get` | reads a person by id | not yet |
| `Update` | changes values, checked against your schema | not yet |
| `SetPassword` | sets a new one without asking for the old | not yet |
| `CheckPassword`, `ChangePassword` | checks the old password first, with the same limits as a login | not yet |
| `Suspend`, `Activate`, `Deactivate`, `Close` | changes the [status](../../architecture/database.md#tables) | not yet |
| `LinkOIDC`, `UnlinkOIDC` | manages provider logins | not yet |
| `Delete` | removes a person and their data | not yet |
| `Rekey` | moves stored data to the newest encryption key | not yet |

The service has three of them as commands: `shinkai account create`, `verify` and `unlock`.

## What the built functions do

Each one runs in one transaction and gives one event. The password is hashed before the transaction starts, because hashing takes time.

| Function | Step by step |
|---|---|
| `Create` | checks the values against `identity.schema`; at least one login field is needed. Checks a new password against the rules, or whether a ready hash has a form Shinkai can read. Encrypts everything, then writes account, values and login fields with one statement |
| `Verify` | marks the field as proven and raises `login_version`, with one statement |
| `Unlock` | locks the account, then deletes the counts of the account, of its proven addresses and of every known device |
| `ResetPIN` | the same for the PIN only, removes the PIN, forgets the known devices, ends all sessions |
| `ResetMFA` | the same for authenticator and recovery codes, removes them, forgets the known devices, ends all sessions |
| `Find` | cleans the typed value, then one query. No transaction, no event |

- A pending authenticator of a running login is not deleted by `ResetMFA`: deleting it would lock its login after the account, and that is the wrong order. The login ends because `login_version` went up, so nobody can finish it.
- Counts are locked in one fixed order before they are deleted, so two calls can't block each other.
- An imported hash that is slow to check gives a warning in the log. Until the first login of that person, answer times could show that the address has an account.

| Error | When |
|---|---|
| `ACCOUNT-VALIDATION` | a value, password or option isn't valid. The pointer names the field |
| `ACCOUNT-NOT-FOUND` | no such account, or no such field in `Verify` |
| `ErrTaken` | another account has already proven the same value. Only from `Verify`, and from `Create` with a proven field |
| `LOGIN-BUSY` | `Create`: no place for hashing got free in time |
| `ACCOUNT-FAILED` | the database failed |

## What ends sessions and logins

| Change | Sessions | Running logins | Known devices |
|---|---|---|---|
| `ResetPIN`, `ResetMFA` | all end | all end | forgotten |
| [`Session.EndAll`](../logout/README.md#sign-out-everywhere), `POST /v1/logout/all` | all end | all end | forgotten |
| [`Session.End`](../logout/README.md), `POST /v1/logout` | this one ends | stay | stay |
| a new `status` or `status_until`, set with SQL | all end, for good | all end | stay |
| identifier verified, PIN or MFA method added | stay | the others end | stay |
| planned: new password | all end | all end | forgotten |
| planned: `Suspend` | all end | all end | forgotten |
| planned: OIDC link changed | stay | the others end | stay |

There is no function for the status yet. If you set `status` or `status_until` with your own SQL, a trigger in the database ends every session and every running login of the account in the same statement, for good: they don't work again when the account is `active` again. The sessions are deleted, and the known devices stay. See [Database](../../architecture/database.md#tables).

## Rules

- Emails and phones from `Create` count as **not verified**, unless you say `WithVerified("email")`. Usernames and other texts have nothing to prove: they work at once.
- "This email already has an account" reveals that it exists. Don't show it on a public signup page; send a mail instead.
- `Create` checks the whole set of values against your schema. `Update` will do the same. Errors name the field, never the value.
- After the planned `Delete`, database backups will still contain the person until you delete those.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Creating one email many times at once: only one account can verify it |
| 2 | Weak passwords are refused with the reason |
| 3 | A copy of the database contains no readable address, token, code or password, and no password hash that can be tested without the key |
| 4 | An encrypted value copied into another row can't be opened |
| 5 | An unverified email or phone never logs in |

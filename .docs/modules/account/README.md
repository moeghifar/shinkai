# Module: account

> Outline, except the functions marked "login". They are built with the login.

Go functions for your own signup page, admin page or command. There are no HTTP calls for them.

> **Your code must check who is allowed to call these functions.** Shinkai does not.

| Function | Does | Built with |
|---|---|---|
| `Create` | adds a person; also with a ready password hash, for imports | login |
| `Verify` | marks an email or phone as proven. Before that, it doesn't work for login | login |
| `Unlock` | ends the blocks after wrong tries | login |
| `ResetPIN` | removes the PIN; the next login asks for a new one if the option needs it | login |
| `ResetMFA` | removes all MFA methods and recovery codes | login |
| `Get`, `Find` | reads a person by id, or by their full email or phone | later |
| `Update` | changes values, checked against your schema | later |
| `SetPassword` | sets a new one without asking for the old | later |
| `CheckPassword`, `ChangePassword` | checks the old password first, with the same limits as a login | later |
| `Suspend`, `Activate`, `Deactivate`, `Close` | changes the [status](../../architecture/database.md#tables) | later |
| `LinkOIDC`, `UnlinkOIDC` | manages provider logins | later |
| `Delete` | removes a person and their data | later |
| `Rekey` | moves stored data to the newest encryption key | later |

## What ends sessions and logins

| Change | Sessions | Running logins | Known devices |
|---|---|---|---|
| new password | all end | all end | forgotten |
| suspended | all end | all end | forgotten |
| other status change | all end | all end | stay |
| PIN or MFA reset | see below | all end | forgotten |
| identifier, PIN, MFA method or OIDC link changed | stay | the others end | stay |

Whether `ResetMFA` and `ResetPIN` also end all sessions is settled when the functions are built; ending them is the safer choice.

## Rules

- Emails and phones from `Create` count as **not verified**, unless you say `WithVerified("email")`. Usernames and other texts have nothing to prove: they work at once.
- "This email already has an account" reveals that it exists. Don't show it on a public signup page; send a mail instead.
- Every write checks the whole set of values against your schema. Errors name the field, never the value.
- After `Delete`, database backups still contain the person until you delete those.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Creating one email many times at once: only one account can verify it |
| 2 | Weak passwords are refused with the reason |
| 3 | A copy of the database contains no readable address, token, code or password, and no password hash that can be tested without the key |
| 4 | An encrypted value copied into another row can't be opened |
| 5 | An unverified email or phone never logs in |

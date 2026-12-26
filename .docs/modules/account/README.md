# Module: account

Login needs accounts, so this module creates and manages them. It has **no HTTP endpoint in v1**. Your own admin page, signup page or command calls it.

> **Your code must check who is allowed to call these functions.** Shinkai does not.

> **All functions need the account id.** v1 has no function to find an account by email yet, so store the id that `Create` returns. The [design review](../../review.md#proposed-changes) proposes adding one.

| Function | Does | Signs out every device |
|---|---|---|
| [Create](#create) | adds a person with an email and a password | |
| [Get](#get) | reads the email, status and creation time | |
| [SetPassword](#setpassword) | sets a new password, ends a ban | yes |
| [SetStatus](#setstatus) | disables or enables an account | yes |
| [Unban](#unban) | ends a ban | |
| [Delete](#delete) | removes a person and their data | yes |
| [Rekey](#rekey) | moves all data to a new secret key | |

## Go usage

```go
import (
	"context"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

func Accounts(ctx context.Context, sk *shinkai.Shinkai) error {
	acc, err := sk.Account.Create(ctx, shinkai.AccountInput{
		Email: "budi@example.com", Password: "kopi hitam tanpa gula",
	})
	if err != nil {
		return err // ACCOUNT-TAKEN, or ACCOUNT-VALIDATION with the reason
	}
	if acc, err = sk.Account.Get(ctx, acc.ID); err != nil { // acc.Email is readable again
		return err
	}
	// each of these signs out every device
	if err := sk.Account.SetPassword(ctx, acc.ID, "teh manis hangat sekali"); err != nil {
		return err
	}
	if err := sk.Account.SetStatus(ctx, acc.ID, shinkai.Disabled); err != nil {
		return err
	}
	return sk.Account.Delete(ctx, acc.ID)
}

// Maintenance: run Purge every hour, and Rekey after switching Keys.Active.
func Maintenance(ctx context.Context, sk *shinkai.Shinkai) error {
	if _, err := sk.Session.Purge(ctx); err != nil {
		return err
	}
	res, err := sk.Account.Rekey(ctx)
	if err != nil {
		return err
	}
	if res.Remaining == 0 {
		// the old key can now be removed from Keys.Set
	}
	return nil
}
```

## Create

**Objective:** add a person with an email and a password.

**Call:** `Create(ctx, AccountInput{Email, Password})` returns `AccountInfo{ID, Email, Status, CreatedAt}`.

**Settings:** `Password.*`, `ServiceName`.

**Logic**
1. Clean and check the email, as at [login](../login/README.md#logic).
2. Check the password against the [rules](../../architecture/security.md#rules-for-a-new-password).
3. Hash it and encrypt it; encrypt the email.
4. In one transaction: lock the email's hashes, check that the email is free, insert the account and the email.
5. Clear failed logins that were counted for this email before.

**Queries**

1\. Lock, once per lookup hash, in sorted order. This stops two servers from creating the same email at the same moment, also during a key change.

```sql
SELECT pg_advisory_xact_lock($1);
```

2\. Is the email taken?

```sql
SELECT EXISTS (SELECT 1 FROM shinkai_identifiers WHERE kind = $1 AND lookup_hash = ANY($2::bytea[]));
```

3\. Insert the account

```sql
INSERT INTO shinkai_accounts (id, password_hash, key_version) VALUES ($1, $2, $3);
```

4\. Insert the email

```sql
INSERT INTO shinkai_identifiers (kind, lookup_hash, value_encrypted, key_version, account_id)
VALUES ($1, $2, $3, $4, $5);
```

**Errors**

| Code | When |
|---|---|
| `ACCOUNT-VALIDATION` | wrong email, or a refused password with `meta.reason` and `meta.min_length` |
| `ACCOUNT-TAKEN` | the email already has an account |
| `ACCOUNT-FAILED` | something failed on our side |

> `ACCOUNT-TAKEN` reveals that an email exists. Don't show it on a public signup page; send an email instead.

## Get

**Objective:** get the readable email, the status and the creation time.

**Call:** `Get(ctx, id)` returns `AccountInfo`.

**Logic**
1. Read the account.
2. Read its emails through the cache ([shared query](../../architecture/database.md#shared-queries)) and decrypt them.

**Queries**

```sql
SELECT id, status, password_hash, password_version, created_at
FROM shinkai_accounts WHERE id = $1;
```

**Errors:** `ACCOUNT-NOT-FOUND`, or `ACCOUNT-FAILED` if the database failed or no configured key opens the email.

## SetPassword

**Objective:** set a new password. **Signs out every device** and ends a ban.

**Call:** `SetPassword(ctx, id, newPassword)`

**Settings:** `Password.*`, `ServiceName`.

**Logic**
1. Read the account, to compare the password with the email.
2. Check the password against the [rules](../../architecture/security.md#rules-for-a-new-password), then hash and encrypt it.
3. In one transaction: store it, raise the password version, delete all sessions.
4. Clear failed logins and bans.

**Queries**, next to the [shared ones](../../architecture/database.md#shared-queries)

```sql
UPDATE shinkai_accounts
SET password_hash = $2, key_version = $3, password_version = password_version + 1, updated_at = now()
WHERE id = $1;
```

**Errors:** `ACCOUNT-VALIDATION` with the reason, `ACCOUNT-NOT-FOUND`, `ACCOUNT-FAILED`.

**Good to know**
- Shinkai does not ask for the old password. Your page should. In v1 the only way to check one is a full `sk.Login.Do`, which also starts a session.
- A login running at the same moment with the old password fails, because the password version changed.

## SetStatus

**Objective:** block a person, or let them back in. Any status change **signs out every device**.

**Call:** `SetStatus(ctx, id, shinkai.Disabled)` or `shinkai.Active`

**Logic:** in one transaction, change the status and delete all sessions.

**Queries**, next to the [shared one](../../architecture/database.md#shared-queries)

```sql
UPDATE shinkai_accounts SET status = $2, updated_at = now() WHERE id = $1;
```

**Errors:** `ACCOUNT-VALIDATION` for any other status, `ACCOUNT-NOT-FOUND`, `ACCOUNT-FAILED`.

A disabled person sees "Email or password is incorrect", the same as for a wrong password.

## Unban

**Objective:** let someone log in again after too many failed logins.

**Call:** `Unban(ctx, id)`. In the standalone service: `shinkai account unban`.

**Logic**
1. Read the account's email.
2. Delete its failed-login count, for every configured key.

**Queries:** "Read the encrypted emails" and "Forget failed logins" from the [shared queries](../../architecture/database.md#shared-queries).

**Errors:** `ACCOUNT-NOT-FOUND`, `ACCOUNT-FAILED`.

**Good to know**
- Works for short, 1-day and permanent bans, on all servers at once.
- It needs an account. A ban on an email without an account ends when an account is created for it. A temporary ban also ends by itself.

## Delete

**Objective:** remove a person and their data.

**Call:** `Delete(ctx, id)`

**Logic:** delete the account. Its emails and sessions go with it (`ON DELETE CASCADE`).

**Queries**

```sql
DELETE FROM shinkai_accounts WHERE id = $1;
```

**Errors:** `ACCOUNT-NOT-FOUND`, `ACCOUNT-FAILED`.

**Good to know**
- This can't be undone.
- Database backups still contain the person until you delete those backups.
- A failed-login count for the email may stay for up to 30 days, as a hash without the readable email. A permanent ban stays until an account is created for that email again.

## Rekey

**Objective:** move all stored data to a new secret key, so the old one can be removed. **Nobody has to reset a password.**

**Call:** `Rekey(ctx)` returns `RekeyResult{Changed, Failed, Remaining}`.

**Procedure**

```mermaid
flowchart LR
    A["1. add key 2<br/>to every server"] --> B["2. set Active to 2<br/>on every server"] --> C["3. run Rekey"] --> D{"Remaining = 0?"}
    D -- no --> C
    D -- yes --> E["4. remove key 1"]
```

1. Add key 2 to `Keys.Set` on every server. `Active` stays 1.
2. Set `Active` to 2 on every server.
3. Run `Rekey`. It can be stopped and run again.
4. Run it until `Remaining` is 0, then remove key 1. Sessions made with key 1 also count until they expire, at most `Session.TTL`.

Steps 1 and 2 must be separate. Otherwise one server could write with a key that another server doesn't know yet.

**Logic**
1. Read emails under another key, 500 at a time. Encrypt and hash them with the new key, and copy their bans.
2. Read password hashes under another key, 500 at a time. Encrypt them with the new key.
3. Count what is left.

A row that no key can open is skipped, logged and counted in `Failed`.

**Queries**, next to "Store the same password in a new form" from the [shared ones](../../architecture/database.md#shared-queries)

1\. Emails still on another key

```sql
SELECT kind, lookup_hash, value_encrypted, key_version, account_id
FROM shinkai_identifiers
WHERE key_version <> $1 AND (kind, lookup_hash) > ($2, $3::bytea)
ORDER BY kind, lookup_hash LIMIT $4;
```

2\. Copy a ban to the new hash

```sql
INSERT INTO shinkai_attempts (kind, lookup_hash, tries, bans, banned_until, updated_at)
SELECT kind, $3, tries, bans, banned_until, updated_at
FROM shinkai_attempts WHERE kind = $1 AND lookup_hash = $2
ON CONFLICT (kind, lookup_hash) DO NOTHING;
```

3\. Move one email

```sql
UPDATE shinkai_identifiers
SET lookup_hash = $3, value_encrypted = $4, key_version = $5
WHERE kind = $1 AND lookup_hash = $2;
```

4\. Password hashes still on another key

```sql
SELECT id, password_hash, key_version FROM shinkai_accounts
WHERE key_version <> $1 AND id > $2
ORDER BY id LIMIT $3;
```

5\. What is left

```sql
SELECT (SELECT count(*) FROM shinkai_identifiers WHERE key_version <> $1)
     + (SELECT count(*) FROM shinkai_accounts WHERE key_version <> $1)
     + (SELECT count(*) FROM shinkai_sessions WHERE key_version <> $1 AND expires_at > now());
```

**Errors:** `ACCOUNT-FAILED` if the database failed. Run it again.

**If a key leaked**
- Don't wait for the sessions: remove the old key once emails and passwords have moved. Sessions keep working, because only their stored IP and browser name need the key.
- If the thief may also have a copy of the database, let users set new passwords. The new key can't protect an old copy.

**Good to know**
- Bans of emails without an account are lost when the old key is removed.
- **Known gap:** a ban that starts after `Rekey` has moved an email, but before the old key is removed, is lost when the old key is removed. Confirmed in the prototype. To keep the gap small, remove the old key soon after the last `Rekey`.
- Tested while people were changing their passwords: every current password worked afterwards, and every old one was refused.

## Acceptance tests

| # | Test |
|---|---|
| 1 | Creating one email many times at once gives exactly one account, also during a key change |
| 2 | Passwords that are too short, too long, common, or equal to the email or service name are refused with the reason |
| 3 | A copy of the database contains no readable email, IP, token or password, and no password hash that can be tested without the key |
| 4 | An encrypted value copied into another row can't be opened |
| 5 | No session survives a password change or a disabled account, also when a login runs at the same moment |
| 6 | `Unban` ends every kind of ban |
| 7 | After `Delete`, no email or session of that person is left |
| 8 | After `Rekey` with `Remaining` 0 and `Failed` 0, everything works with only the new key |
| 9 | One unreadable row doesn't stop `Rekey` |

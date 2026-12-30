# Database

PostgreSQL 18. The schema is in [shinkai_bootstrap.sql](../shinkai_bootstrap.sql), with a comment on every column that needs one. All names start with `shinkai_`, so the tables can live next to your own.

## Tables

```mermaid
erDiagram
    shinkai_accounts ||--|| shinkai_identity : "has values"
    shinkai_accounts ||--o{ shinkai_identifiers : "logs in with"
    shinkai_accounts ||--o{ shinkai_factors : "has MFA methods"
    shinkai_accounts ||--o{ shinkai_recovery_codes : has
    shinkai_accounts ||--o{ shinkai_oidc_links : "is linked to"
    shinkai_accounts ||--o{ shinkai_devices : "used before"
    shinkai_accounts ||--o{ shinkai_sessions : "is signed in on"
    shinkai_accounts |o--o{ shinkai_logins : "is logging in"
    shinkai_accounts |o--o{ shinkai_otp : "gets codes"
    shinkai_accounts ||--o{ shinkai_notices : "gets notices"
```

| Table | One row is | Found by |
|---|---|---|
| `shinkai_migrations` | an installed schema version | `version` |
| `shinkai_keys` | a key, encrypted with the master key. Other tables name it in `key_id`, without a foreign key: else every new account would lock the same row. A trigger refuses to delete any key, because its data would be lost | `id` |
| `shinkai_accounts` | one person: status, password, PIN | `id` |
| `shinkai_identity` | all values of a person, each encrypted | `account_id` |
| `shinkai_identifiers` | one login field of a person | `(field, lookup_hash)`, only when verified |
| `shinkai_sessions` | one place for a signed-in device | `access_hash`, `refresh_hash` |
| `shinkai_attempts` | wrong tries of one address, account or device | `(kind, lookup_hash)` |
| `shinkai_factors` | one MFA method of a person | `account_id`, `credential_lookup` |
| `shinkai_recovery_codes` | one recovery code | `(account_id, code_hash)` |
| `shinkai_otp` | the sending place of one address. **Never a code** | `(lookup_hash, lane)` |
| `shinkai_notices` | one kind of notice to one address | `(lookup_hash, name)` |
| `shinkai_oidc_links` | which provider login belongs to which account. Not used yet | `(issuer, subject_hash)` |
| `shinkai_logins` | one login that is not finished yet | `ticket_hash` |
| `shinkai_devices` | a device that logged in before | `(account_id, device_key_hash)` |

- `shinkai_attempts` and `shinkai_otp` also have rows for addresses without an account. Otherwise a missing block would reveal that nobody has this address.
- **Two version numbers** in `shinkai_accounts`: a session or a running login works only while its number is still the one of the account. `ResetPIN` and `ResetMFA` raise `session_version`, which ends all sessions. They also raise `login_version`, and so do `Verify`, a new PIN and a new authenticator: that ends the other running logins. The planned functions for a new password or status will raise both.
- **Status** is what people decide. Blocks after wrong tries are in `shinkai_attempts`. `locked_until` is only for display, so a block that ends can never lift a suspension. To show the state `locked`: the status is `active` and `locked_until` is in the future.
- **There is no function for the status yet**, so you change it with your own SQL. Raise `session_version` and `login_version` in the same `UPDATE`. Without that, the sessions stop only while the status forbids them: old ones that haven't expired work again when a suspension ends.
- After such a change, running servers with a [session cache](../modules/session/README.md#session-cache) notice it after `cache.session_ttl` at the latest.

| `status` | Set by | Login and sessions |
|---|---|---|
| `active` | normal | yes |
| `pending` | your app: invited, not started | no |
| `suspended` | your app, with a reason and maybe an end | no, until the end |
| `deactivated` | the person paused the account | no |
| `closing` | deletion was asked for | no; deleted on the date in `status_until` |

## Creating the tables

| You use | You do |
|---|---|
| pgx | `shinkai.Migrate(ctx, pool)`. Applies the file once, can be called again safely, also by several servers at once |
| the standalone service | `shinkai db up`, with a database user that may create tables |
| Bun | not built yet |
| other tools | copy `shinkai_bootstrap.sql` into your migrations |

- The file has no `BEGIN` or `COMMIT`, so it works inside your tool's own transaction. Run by hand a second time, it only gives errors and changes nothing.
- Later changes will come as numbered files; today there is only version 1. The bootstrap file always has the full schema for new installs.
- `Migrate` refuses a PostgreSQL older than 18, and a schema that is newer than the program.

## Rules for queries

| # | Rule | Why |
|---|---|---|
| 1 | SQL is fixed text with `$1` parameters, never put together from input | no SQL injection |
| 2 | Name the columns, never `SELECT *` | a new column breaks nothing |
| 3 | The database never receives a readable email, password, token, code or key | a stolen database or query log reveals little |
| 4 | Use the clock of the database for every expiry, wait and block. The clock of the server counts only for the device time, authenticator codes and the grace period for MFA | servers with different clocks still agree |
| 5 | Every try is counted before it is checked, in one statement | many guesses at once don't help |
| 6 | Changes that belong together share one transaction | no half-finished state |
| 7 | Put the condition inside the write and check whether a row changed | two requests at once can't both win |
| 8 | Lock in one order: login, account, sending place | requests can't block each other |
| 9 | Every transaction starts explicitly at `READ COMMITTED`. Leave `default_transaction_isolation` of the pool at this value too | a stricter one would still see the account as it was before waiting for its lock, and single statements would fail when many requests touch one row |
| 10 | No open transaction while waiting for an outside server | a slow mail server can't block the database |
| 11 | Bun, when it is built, must pass the same tests as pgx | you can switch |

**What the queries must know about PostgreSQL**
- `now()` is the start of the transaction, so it is too old after waiting for a lock. Everything that decides uses `clock_timestamp()`. `now()` stays only where an index needs a fixed value and an older time is only stricter.
- An account is locked first and read in a second statement. In one statement, the other tables would still be read as they were before the wait.
- PostgreSQL doesn't check a condition again if a row was only locked and not changed. So the end of a running login is compared after its lock.
- Several counts are locked in a fixed order, so two requests can't block each other.
- The workers for messages take rows with `FOR UPDATE SKIP LOCKED`: several servers can share one queue without waiting for each other.

## Cleaning up

`Purge` runs every hour. The standalone service does it itself; as a package, `sk.Run(ctx)` does it.

| Deleted | When |
|---|---|
| running logins | after they expire |
| pending MFA methods | 1 hour after they were made, when no running login uses them any more |
| rows for codes and notices | 1 day after their last use |
| counts of wrong tries | after `reset_after` without a try, never during a block. A block that only `Unlock` ends is never deleted |
| sessions | 31 days after the login, because no session lives longer than 30. Resetting the PIN or MFA deletes them at once |
| accounts in `closing` | on their date, together with the counts of their verified addresses. An address that is blocked at that moment keeps its count, so that deleting an account can't end a block. Counts of the account itself hold no personal data and go after `reset_after` |

Rows are deleted 1,000 at a time (accounts 100), and a row in use is skipped until the next hour. So the clean-up never holds many locks. Expired rows never work, even if nobody cleans up.

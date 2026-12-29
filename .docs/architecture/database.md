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
| `shinkai_keys` | a key, encrypted with the master key. Other tables name it in `key_id`, without a foreign key: else every new account would lock the same row. A trigger refuses to delete keys | `id` |
| `shinkai_accounts` | one person: status, password, PIN | `id` |
| `shinkai_identity` | all values of a person, each encrypted | `account_id` |
| `shinkai_identifiers` | one login field of a person | `(field, lookup_hash)`, only when verified |
| `shinkai_sessions` | one place for a signed-in device | `access_hash`, `refresh_hash` |
| `shinkai_attempts` | wrong tries of one address, account or device | `(kind, lookup_hash)` |
| `shinkai_factors` | one MFA method of a person | `account_id`, `credential_lookup` |
| `shinkai_recovery_codes` | one recovery code | `(account_id, code_hash)` |
| `shinkai_otp` | the sending place of one address. **Never a code** | `(lookup_hash, lane)` |
| `shinkai_notices` | one kind of notice to one address | `(lookup_hash, name)` |
| `shinkai_oidc_links` | which provider login belongs to which account | `(issuer, subject_hash)` |
| `shinkai_logins` | one login that is not finished yet | `ticket_hash` |
| `shinkai_devices` | a device that logged in before | `(account_id, device_key_hash)` |

- `shinkai_attempts` and `shinkai_otp` also have rows for addresses without an account. Otherwise a missing block would reveal that nobody has this address.
- **Two version numbers** in `shinkai_accounts`: `session_version` goes up with a new password or status and ends all sessions. `login_version` also goes up when an identifier, PIN, MFA method or OIDC link changes, and ends the other running logins.
- **Status** is what people decide. Blocks after wrong tries are in `shinkai_attempts`. `locked_until` is only for display, so a block that ends can never lift a suspension.
- **If you change the status with your own SQL**, running servers with a [session cache](../modules/session/README.md#session-cache) notice it after `cache.session_ttl` at the latest.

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
| Bun | `shinkaibun.RegisterMigration(migrations)`, not built yet |
| other tools | copy `shinkai_bootstrap.sql` into your migrations |

- The file has no `BEGIN` or `COMMIT`, so it works inside your tool's own transaction. Run by hand a second time, it stops with an error and changes nothing.
- Later changes will come as numbered files; today there is only version 1. The bootstrap file always has the full schema for new installs.
- A Bun rollback never deletes the tables.

## Rules for queries

| # | Rule | Why |
|---|---|---|
| 1 | SQL is fixed text with `$1` parameters | no SQL injection |
| 2 | Name the columns, never `SELECT *` | a new column breaks nothing |
| 3 | The database never receives a readable email, password, token, code or key | a stolen database or query log reveals little |
| 4 | Use the clock of the database for every time | servers with different clocks still agree |
| 5 | Every try is counted before it is checked, in one statement | many guesses at once don't help |
| 6 | Changes that belong together share one transaction | no half-finished state |
| 7 | Put the condition inside the write and check whether a row changed | two requests at once can't both win |
| 8 | Lock in one order: login, account, sending place | requests can't block each other |
| 9 | Every transaction starts explicitly at `READ COMMITTED` | a stricter default could let a session survive a password change |
| 10 | No open transaction while waiting for an outside server | a slow mail server can't block the database |
| 11 | pgx and Bun pass the same tests | you can switch |

## Cleaning up

`Purge` runs every hour. The standalone service does it itself; as a package, `sk.Run(ctx)` does it.

| Deleted | When |
|---|---|
| running logins, with the pending methods they started | after they expire |
| rows for codes and notices | 1 day after their last use |
| counts of wrong tries | after `reset_after` without a try, never during a block |
| sessions | 31 days after the login, because no session lives longer than 30. Resetting the PIN or MFA deletes them at once |
| accounts in `closing` | on their date, together with the counts of their addresses. Counts of the account itself hold no personal data and go after `reset_after` |

Expired rows never work, even if nobody cleans up.

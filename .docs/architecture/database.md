# Database

PostgreSQL 18. The schema is in [shinkai_bootstrap.sql](../shinkai_bootstrap.sql), always at the newest version, with a comment on every column that needs one. All names start with `shinkai_`, so the tables can live next to your own.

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
| `shinkai_sessions` | one place for a signed-in device, with the browser name and a keyed hash of the IP address for the [list of devices](../modules/session/README.md#devices). A session that ended is deleted | `access_hash`, `refresh_hash`, `previous_refresh_hash` |
| `shinkai_attempts` | wrong tries of one address, account or device. A count of an account or of a known device names the account in `account_id` and is deleted with it | `(kind, lookup_hash)` |
| `shinkai_factors` | one MFA method of a person | `account_id`, `credential_lookup` |
| `shinkai_recovery_codes` | one recovery code | `(account_id, code_hash)` |
| `shinkai_otp` | the sending place of one address. **Never a code** | `(lookup_hash, lane)` |
| `shinkai_notices` | one kind of notice to one address | `(lookup_hash, name)` |
| `shinkai_oidc_links` | which provider login belongs to which account. Not used yet | `(issuer, subject_hash)` |
| `shinkai_logins` | one login that is not finished yet | `ticket_hash` |
| `shinkai_devices` | a device that logged in before | `(account_id, device_key_hash)` |

- `shinkai_attempts` and `shinkai_otp` also have rows for addresses without an account. Otherwise a missing block would reveal that nobody has this address.
- **Two version numbers** in `shinkai_accounts`: a session or a running login works only while its number is still the one of the account. `ResetPIN`, `ResetMFA` and sign out everywhere raise `session_version`, which ends all sessions. They also raise `login_version`, and so do `Verify`, a new PIN and a new authenticator: that ends the other running logins. A new status raises both, in the database itself. The planned function for a new password will raise both too.
- **Status** is what people decide. Blocks after wrong tries are in `shinkai_attempts`. `locked_until` is only for display, so a block that ends can never lift a suspension. To show the state `locked`: the status is `active` and `locked_until` is in the future.
- **There is no function for the status yet**, so you change it with your own SQL, such as `UPDATE shinkai_accounts SET status = 'suspended' WHERE id = $1`. The trigger `shinkai_accounts_status` does the rest in the same statement, for every change of `status` or `status_until`: it raises `session_version` and `login_version` and deletes the sessions of the account. **So a new status ends the sessions and the running logins for good.** Nothing works again when the account is `active` again, also not when a suspension ends by itself at `status_until`.
- After such a change, running servers with a [session cache](../modules/session/README.md#session-cache) notice it after `cache.session_ttl` at the latest.

| `status` | Set by | Login and sessions |
|---|---|---|
| `active` | normal | yes |
| `pending` | your app: invited, not started | no |
| `suspended` | your app, with a reason and maybe an end | no login until the end. The sessions are gone for good |
| `deactivated` | the person paused the account | no |
| `closing` | deletion was asked for | no; deleted on the date in `status_until` |

## Creating the tables

| You use | You do |
|---|---|
| pgx | `shinkai.Migrate(ctx, pool)`. Installs the tables or updates older ones, can be called again safely, also by several servers at once |
| the standalone service | `shinkai db up`, with a database user that may create tables. `shinkai db status` shows what it would do and changes nothing |
| Bun | not built yet |
| other tools | a new install: copy `shinkai_bootstrap.sql` into your migrations. An update: copy the files in `pkg/updates` that you don't have yet, in order, and after each one `INSERT INTO shinkai_migrations (version) VALUES (<its number>)` |

- The files have no `BEGIN` or `COMMIT`, so they work inside your tool's own transaction. The bootstrap file run by hand a second time only gives errors and changes nothing.
- `Migrate` refuses a PostgreSQL older than 18, and tables that are newer than the program.

## Updating the tables

The tables have a version number. `shinkai_migrations` has one row for every version that was installed, and the highest one counts. Today the newest version is 3.

| File | What it is |
|---|---|
| `pkg/shinkai_bootstrap.sql` | the full schema at the newest version, for a new install. [shinkai_bootstrap.sql](../shinkai_bootstrap.sql) here is a copy |
| `pkg/updates/0002.sql`, `0003.sql`, ... | one file per version: what changes an install of the version before into this one |

Both are inside the program. `Migrate` and `shinkai db up` look at the installed version and do the least that is needed:

| Installed | What happens |
|---|---|
| no tables | the bootstrap file |
| an older version | every update file after it, in order |
| the version of the program | nothing |
| a newer version | an error: update the program. Nothing is changed |

- **All or nothing.** The whole update runs in one transaction. If any file fails, the database is exactly as before, at the old version, and the old program keeps working. Fix the cause and run it again.
- **One at a time.** A lock in the database lets only one `Migrate` work. The others wait and then find nothing to do.
- **The same result.** A test installs version 1 as it was released, updates it from every older version, and compares tables, columns, types, defaults, constraints, indexes, triggers and functions with a new install. They must be equal. The same test checks that the two copies of the bootstrap file are equal.

| Version | Change | While it runs |
|---|---|---|
| 1 | the first schema | |
| 2 | `shinkai_sessions` gets `user_agent` and `last_ip_hash`, both empty | `shinkai_sessions` is locked and read once: about 0.4 seconds for every million sessions |
| 3 | for refresh, logout and the clean-up: indexes on `shinkai_sessions (previous_refresh_hash)`, `(refreshed_at)` and `shinkai_devices (last_login_at)`; `shinkai_attempts` gets `account_id` with its index; the trigger that ends the sessions when the status changes | logins, refreshes and wrong tries wait while the indexes of their table are built; session checks go on. Not measured on large tables yet: expect seconds for every million rows. Counts that exist keep an empty `account_id`: they are not deleted with their account, only by `Unlock` or after `reset_after` |

What to know when you run a service:

1. **Update the tables before you start the new program.** `shinkai serve` and the `account` commands refuse to start when the tables are older or newer than the program, and the message names `shinkai db up`. A service that already runs is not stopped.
2. **The old program can keep running during the update and after it,** as long as the release notes don't say otherwise. But it can't be started again: a program that is older than the tables refuses. So replace all servers soon after the update, and back up the database before it, because there is no way back to an older version.
3. **Locks.** A changed table is locked until the update is done, and the calls that need it wait. The table above says how long. If the update can't get a table within 5 seconds, because a long query of somebody else holds it, it stops with an error and changes nothing. Run it again.
4. **The user.** `db up` needs the user that may create tables. If your running user gets its rights table by table, give it the rights on a new table after the update. It must be able to read `shinkai_migrations`.
5. With your own Go program: call `Migrate` at every start before `New`, or once per release from a separate step. `shinkai.SchemaVersions(ctx, pool)` returns the installed version and the one the program needs, to check at start without changing anything. `New` itself does not check the version.

To add a version, in one change: edit `pkg/shinkai_bootstrap.sql` (new columns at the end of their table, and the new number in its `INSERT`), copy it to `.docs`, and add the next numbered file in `pkg/updates`. The test fails until the three agree.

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
| counts of wrong tries | after `reset_after` without a try, never during a block. A block that only `Unlock` ends goes only with its account |
| sessions | `max_age` after the login. Earlier if the access token has ended and the last refresh is longer ago than `idle_timeout`. Logout, a refresh with a wrong device key, a reset of PIN or MFA and a new status delete them at once |
| known devices | 90 days after their last login |
| accounts in `closing` | on their date, together with every count of the account and of its known devices, and with the counts of their verified addresses. An address whose block still runs at that moment keeps its count until the block is over, so that deleting an account can't end a running block. A block for ever goes with the account: nobody could unlock it any more |

Rows are deleted 1,000 at a time (accounts 100), and a row in use is skipped until the next hour. So the clean-up never holds many locks. Expired rows never work, even if nobody cleans up.

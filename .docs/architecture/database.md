# Database

Shinkai targets PostgreSQL 18, the version it was tested on. Older versions may work, but the full test suite has not run on them. All tables start with `shinkai_`, so they can live next to your own.

## Tables

```mermaid
erDiagram
    shinkai_accounts ||--o{ shinkai_identifiers : "has emails"
    shinkai_accounts ||--o{ shinkai_sessions : "is signed in on"
    shinkai_accounts {
        uuid id PK
        text status
        text password_hash "encrypted"
        bigint key_version
        integer password_version
    }
    shinkai_identifiers {
        text kind PK
        bytea lookup_hash PK
        text value_encrypted
        uuid account_id FK
    }
    shinkai_sessions {
        uuid id PK
        uuid account_id FK
        bytea token_hash UK
        timestamptz expires_at
    }
    shinkai_attempts {
        text kind PK
        bytea lookup_hash PK
        integer tries
        integer bans
        timestamptz banned_until
    }
```

| Table | One row is | Found by |
|---|---|---|
| `shinkai_accounts` | one person | `id` |
| `shinkai_identifiers` | one email of an account; phone and username later become new `kind` values | `(kind, lookup_hash)` |
| `shinkai_sessions` | one signed-in device | `token_hash` |
| `shinkai_attempts` | failed logins and bans of one email, with or without an account | `(kind, lookup_hash)` |

`shinkai_attempts` has no link to an account on purpose. Emails without an account are counted too, otherwise a missing ban would reveal that the account doesn't exist.

Columns that need an explanation:

| Column | Meaning |
|---|---|
| `password_version` | goes up with every new password. A login that started before the change can no longer create a session |
| `key_version` | which secret key encrypted this row. Needed to [change the key](../modules/account/README.md#rekey) |
| `kind` | the type of identifier: `email` in v1 |
| `lookup_hash` | keyed hash of the email, used for searching |
| `value_encrypted` | the readable email, encrypted |
| `token_hash` | SHA-256 of the session token. The token itself is never stored |
| `client_encrypted` | IP and browser name of the session, encrypted |
| `tries` | failed logins since the last ban |
| `bans` | number of bans so far |
| `banned_until` | empty = not banned, `infinity` = permanent |

## Schema

The same text as in [shinkai_bootstrap.sql](../shinkai_bootstrap.sql):

```sql
-- shinkai_bootstrap.sql: full Shinkai schema for a new install.
-- Needs Postgres 18. Safe to run more than once.

CREATE TABLE IF NOT EXISTS shinkai_accounts (
    id               uuid        PRIMARY KEY,
    status           text        NOT NULL DEFAULT 'active',
    password_hash    text        NOT NULL, -- the hash, encrypted with your key
    key_version      bigint      NOT NULL,
    password_version integer     NOT NULL DEFAULT 1,
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT shinkai_accounts_status_check CHECK (status IN ('active', 'disabled'))
);

CREATE TABLE IF NOT EXISTS shinkai_identifiers (
    kind            text        NOT NULL,
    lookup_hash     bytea       NOT NULL,
    value_encrypted text        NOT NULL,
    key_version     bigint      NOT NULL,
    account_id      uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, lookup_hash),
    CONSTRAINT shinkai_identifiers_hash_check CHECK (octet_length(lookup_hash) = 32)
);
CREATE INDEX IF NOT EXISTS shinkai_identifiers_account_idx ON shinkai_identifiers (account_id);

CREATE TABLE IF NOT EXISTS shinkai_sessions (
    id               uuid        PRIMARY KEY,
    account_id       uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    token_hash       bytea       NOT NULL UNIQUE,
    client_encrypted text        NOT NULL,
    key_version      bigint      NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL,
    CONSTRAINT shinkai_sessions_hash_check CHECK (octet_length(token_hash) = 32)
);
CREATE INDEX IF NOT EXISTS shinkai_sessions_account_idx ON shinkai_sessions (account_id);
CREATE INDEX IF NOT EXISTS shinkai_sessions_expires_idx ON shinkai_sessions (expires_at);

-- Failed logins per email, also for emails without an account.
-- banned_until: NULL = not banned, 'infinity' = permanent.
CREATE TABLE IF NOT EXISTS shinkai_attempts (
    kind         text        NOT NULL,
    lookup_hash  bytea       NOT NULL,
    tries        integer     NOT NULL,
    bans         integer     NOT NULL,
    banned_until timestamptz,
    updated_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, lookup_hash),
    CONSTRAINT shinkai_attempts_hash_check CHECK (octet_length(lookup_hash) = 32)
);
CREATE INDEX IF NOT EXISTS shinkai_attempts_updated_idx ON shinkai_attempts (updated_at);
```

## Creating the tables

One file serves every tool:

| You use | You do |
|---|---|
| pgx | `shinkai.Migrate(ctx, pool)` |
| Bun | `shinkaibun.RegisterMigration(migrations)` |
| goose | copy `shinkai_bootstrap.sql` into your migrations and add `-- +goose Up` as the first line |
| Flyway, psql or others | copy `shinkai_bootstrap.sql` into your migrations |

**With Bun**

```go
import (
	"context"

	"github.com/uptrace/bun"
	"github.com/uptrace/bun/migrate"

	shinkai "github.com/moeghifar/shinkai/pkg"
	shinkaibun "github.com/moeghifar/shinkai/pkg/bun"
)

func WithBun(ctx context.Context, db *bun.DB, keys shinkai.Keys) (*shinkai.Shinkai, error) {
	migrations := migrate.NewMigrations() // your existing list
	shinkaibun.RegisterMigration(migrations)

	m := migrate.NewMigrator(db, migrations)
	if err := m.Init(ctx); err != nil {
		return nil, err
	}
	if _, err := m.Migrate(ctx); err != nil {
		return nil, err
	}
	return shinkai.New(shinkai.Config{Store: shinkaibun.New(db), Keys: keys})
}
```

- Safe to run again.
- With `shinkai.Migrate`, several servers may start at the same moment, because it takes a database lock; tested with 10. Other tools must do their own locking. In Bun, use the migrator's `Lock`. Running the raw file several times in parallel on an empty database can fail.
- The file has no `BEGIN` or `COMMIT`, so it works inside your tool's own transaction. With `psql`, use `-1`.
- A Bun rollback never deletes the tables. Otherwise one wrong command could delete every account.
- Later changes come as numbered files. The bootstrap file always has the full schema for new installs.
- `Migrate` returns the plain database error.

## Query rules

| # | Rule | Why |
|---|---|---|
| 1 | SQL is a fixed text with `$1` parameters. Never build SQL from variables | no SQL injection |
| 2 | Name the columns, never `SELECT *` | a new column breaks nothing |
| 3 | The database never receives a readable email, password, token or IP | a stolen database or query log reveals little |
| 4 | Use the database clock, `now()`, for every expiry and ban | servers with different clocks still agree. Exception: a session served from the cache is checked against the server's clock |
| 5 | Search by hash with `= ANY(...)`, one hash per configured key | works while a key is being changed |
| 6 | Changes that belong together share one transaction | no half-finished state |
| 7 | Put the condition inside the write (`WHERE password_version = ...`) and check whether a row changed | two requests at once can't both win |
| 8 | Read and delete in batches: at most 500 rows when changing a key, 1000 when cleaning up, with `SKIP LOCKED` for deletes | no long locks |
| 9 | Every search uses an index | checked with 50,000 accounts for the two busiest reads: finding an account and checking a session. Exception: `Rekey` scans whole tables |
| 10 | Clear the cache after every write that changes a cached value | see [Cache](#cache) |
| 11 | pgx and Bun must behave the same and pass the same tests | you can switch |

**Isolation level:** transactions must run at `READ COMMITTED`, PostgreSQL's default. If your database is set to `REPEATABLE READ` or stricter, a session created at the same moment as a password change can survive it.

Bun writes escaped values into the SQL text itself. Its query logs can therefore show hashes and encrypted values, but nothing readable.

## Shared queries

Most queries are in the module that uses them. These four are used by more than one.

**Read the encrypted emails of an account.** Used to [read](../modules/account/README.md#get) an account, [change a password](../modules/account/README.md#setpassword) and [unban](../modules/account/README.md#unban).

```sql
SELECT kind, lookup_hash, value_encrypted, key_version, account_id
FROM shinkai_identifiers WHERE account_id = $1 ORDER BY kind, created_at;
```

**Sign out every device of an account.** Used to [change a password](../modules/account/README.md#setpassword) and [change the status](../modules/account/README.md#setstatus), in the same transaction as the change.

```sql
DELETE FROM shinkai_sessions WHERE account_id = $1;
```

**Forget failed logins and end a ban.** Used after a successful [login](../modules/login/README.md#logic), and when an account is created, gets a new password or is unbanned. `$2` has one hash per configured key.

```sql
DELETE FROM shinkai_attempts WHERE kind = $1 AND lookup_hash = ANY($2::bytea[]);
```

**Store the same password in a new form.** Used by [login](../modules/login/README.md#logic) after the hash settings changed, and when [changing the key](../modules/account/README.md#rekey). Sessions stay. `$2` is the old stored value: if the password was changed in the meantime, nothing happens.

```sql
UPDATE shinkai_accounts SET password_hash = $3, key_version = $4
WHERE id = $1 AND password_hash = $2;
```

The Bun store does the same work with Bun's query builder, and raw SQL for the two hardest statements. Creating a session takes it two queries in one transaction instead of one. Both stores must pass the same tests.

## Cache

Three reads are kept in the server's memory for a very short time: finding an account at login, checking a session, and reading an account's emails. The cache is built on otter/v2.

| Rule | Detail |
|---|---|
| Lifetime | 1 second after the value was read. Using it does not extend it |
| "Not found" is kept too | otherwise unknown emails would answer more slowly |
| Database errors are never kept | |
| A write clears the cache | on the same server, immediately |
| Contents | encrypted and hashed values only |

**What this means with several servers**

| Event | Same server | Other servers |
|---|---|---|
| Logout, new password, account disabled | immediate | the old session may work for up to 1 more second |
| Login with the old password | refused | refused, because creating a session always asks the database |
| Login with the new password | works | may be refused for up to 1 second |

For sensitive actions use `sk.RequireSession(shinkai.WithFresh())`, which always asks the database. To turn the cache off, set `Cache.TTL` to a negative value.

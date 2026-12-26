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

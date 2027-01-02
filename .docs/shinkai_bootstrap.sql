-- shinkai_bootstrap.sql: the full Shinkai schema for a new install, always at the newest version. Needs PostgreSQL 18.
-- Run it once; shinkai.Migrate does that for you, and updates an older install. Design: architecture/database.md

CREATE TABLE shinkai_migrations (                 -- which versions of this schema are installed
    version    integer     PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO shinkai_migrations (version) VALUES (3);

CREATE TABLE shinkai_keys (
    id         bigint      PRIMARY KEY CHECK (id > 0),
    purpose    text        NOT NULL CHECK (purpose IN ('encrypt', 'lookup', 'otp')),
    wrapped    text        NOT NULL,              -- the key, encrypted with the master key
    created_at timestamptz NOT NULL DEFAULT now()
);
-- key_id in the other tables means a row here. No foreign keys: every new account would lock the same few rows.
CREATE FUNCTION shinkai_keep_keys() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'shinkai_keys: without its key, encrypted data is lost for good';
END
$$;
CREATE TRIGGER shinkai_keys_keep BEFORE DELETE OR TRUNCATE ON shinkai_keys EXECUTE FUNCTION shinkai_keep_keys();

CREATE TABLE shinkai_accounts (
    id               uuid        PRIMARY KEY,
    status           text        NOT NULL DEFAULT 'active'
                     CHECK (status IN ('pending', 'active', 'suspended', 'deactivated', 'closing')), -- set by people
    status_until     timestamptz,                    -- suspended: ends then; closing: deleted then
    status_reason    text,                           -- your own short code, such as 'fraud'
    locked_until     timestamptz,                    -- set by Shinkai after too many wrong tries: only for display
    lock_reason      text,
    password_hash    text,                           -- standard form, then encrypted; NULL = no password
    pin_hash         text,                           -- the same; NULL = no PIN
    pin_set_at       timestamptz,
    key_id           bigint      NOT NULL, -- the key that encrypted both hashes
    session_version  integer     NOT NULL DEFAULT 1, -- goes up with a new password or status; ends all sessions
    login_version    integer     NOT NULL DEFAULT 1, -- also goes up when an identifier, PIN, MFA method or OIDC link changes; ends the other running logins
    locale           text,                           -- language of mails and messages, such as 'id'
    mfa_grace_logins smallint    NOT NULL DEFAULT 0, -- logins used of the grace period
    first_login_at   timestamptz,                    -- NULL = never logged in, so no notice about a new device
    created_at       timestamptz NOT NULL DEFAULT now(),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (status <> 'closing' OR status_until IS NOT NULL),
    CHECK (locked_until IS NULL OR lock_reason IS NOT NULL)
);

-- May this account log in and use its sessions? Decided by people only. Blocks after wrong tries are in shinkai_attempts.
-- To show the state: 'locked' if this says 'active' and locked_until is in the future.
CREATE FUNCTION shinkai_account_status(status text, status_until timestamptz) RETURNS text
LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN status = 'suspended' AND status_until <= now() THEN 'active' ELSE status END
$$;

CREATE TABLE shinkai_identity (                   -- all values of a person, one row
    account_id uuid        PRIMARY KEY REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    data       jsonb       NOT NULL CHECK (jsonb_typeof(data) = 'object'), -- {"field": "<encrypted value>"}
    key_id     bigint      NOT NULL, -- the key that encrypted every value in data
    updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE shinkai_identifiers (                -- only the fields a person can log in with
    account_id  uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    field       text        NOT NULL,             -- email, phone
    lookup_hash bytea       NOT NULL CHECK (octet_length(lookup_hash) = 32),
    verified_at timestamptz,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, field)
);
CREATE UNIQUE INDEX shinkai_identifiers_lookup_idx ON shinkai_identifiers (field, lookup_hash) WHERE verified_at IS NOT NULL;

CREATE TABLE shinkai_sessions (
    account_id            uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    device_type           text        NOT NULL CHECK (device_type IN ('web', 'mobile')),
    slot                  smallint    NOT NULL CHECK (slot > 0), -- place 1, 2, …, up to the limit in the config
    id                    uuid        NOT NULL UNIQUE,
    session_version       integer     NOT NULL,
    device_key            bytea       NOT NULL CHECK (octet_length(device_key) = 65), -- public key
    access_hash           bytea       UNIQUE CHECK (octet_length(access_hash) = 32),  -- NULL after logout
    refresh_hash          bytea       UNIQUE CHECK (octet_length(refresh_hash) = 32),
    previous_refresh_hash bytea,
    created_at            timestamptz NOT NULL DEFAULT now(),
    refreshed_at          timestamptz NOT NULL DEFAULT now(),
    expires_at            timestamptz NOT NULL,
    aal                   smallint    NOT NULL DEFAULT 1 CHECK (aal IN (1, 2)),
    methods               text[]      NOT NULL,      -- how this person logged in, such as {identifier_password,pin}
    mfa_proved_at         timestamptz,               -- AAL2 counts from here
    email_proved_at       timestamptz,               -- last correct email code in this session
    user_agent            text        CHECK (char_length(user_agent) <= 200), -- of the login or the last refresh, for the list of devices
    last_ip_hash          bytea       CHECK (octet_length(last_ip_hash) = 32), -- HMAC of the IP address of the login or the last refresh, never the address
    PRIMARY KEY (account_id, device_type, slot)
);

CREATE TABLE shinkai_attempts (
    kind         text        NOT NULL,            -- the method; with 'device:' in front for one known device
    lookup_hash  bytea       NOT NULL CHECK (octet_length(lookup_hash) = 32),
    tries        integer     NOT NULL,            -- wrong tries in a row
    banned_until timestamptz,                     -- next try allowed then; 'infinity' = until unlocked
    updated_at   timestamptz NOT NULL DEFAULT now(),
    reset_at     timestamptz NOT NULL,            -- without another try, the row means nothing from then
    account_id   uuid        REFERENCES shinkai_accounts (id) ON DELETE CASCADE, -- set for the counts of an account or a known device: deleted with it. NULL for an address
    PRIMARY KEY (kind, lookup_hash)
);

CREATE TABLE shinkai_factors (                    -- one row per authenticator of a person
    id                uuid        PRIMARY KEY,
    account_id        uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    kind              text        NOT NULL CHECK (kind IN ('passkey', 'totp', 'hotp', 'device')),
    status            text        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'active', 'disabled')),
    label             text,                       -- "iPhone Budi", encrypted
    secret            text,                       -- TOTP and HOTP seed, encrypted
    key_id            bigint, -- the key that encrypted label and secret
    public_key        bytea,                      -- passkey: COSE key; device: P-256 (65 bytes) + ML-DSA-65 (1952 bytes)
    credential_lookup bytea       UNIQUE CHECK (octet_length(credential_lookup) = 32), -- HMAC of the passkey or device key id
    params            jsonb       NOT NULL DEFAULT '{}', -- algorithm, digits, period; transports; platform
    counter           bigint      NOT NULL DEFAULT 0, -- last TOTP step, next HOTP counter, passkey sign count
    aal               smallint    NOT NULL DEFAULT 2 CHECK (aal = 2),
    created_at        timestamptz NOT NULL DEFAULT now(),
    verified_at       timestamptz,                -- first correct code or signature
    last_used_at      timestamptz,
    CHECK (key_id IS NOT NULL OR (secret IS NULL AND label IS NULL)),
    CHECK (CASE WHEN kind IN ('totp', 'hotp') THEN secret IS NOT NULL ELSE public_key IS NOT NULL AND credential_lookup IS NOT NULL END)
);
CREATE INDEX shinkai_factors_account_idx ON shinkai_factors (account_id);

CREATE TABLE shinkai_recovery_codes (
    account_id uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    code_hash  bytea       NOT NULL CHECK (octet_length(code_hash) = 32), -- HMAC of a random 128-bit code
    used_at    timestamptz,
    PRIMARY KEY (account_id, code_hash)
);

CREATE TABLE shinkai_otp (                          -- sending only: the place in the queue and the limit of one address. Never a code
    lookup_hash  bytea       NOT NULL CHECK (octet_length(lookup_hash) = 32), -- HMAC of the address
    lane         text        NOT NULL CHECK (lane IN ('open', 'proven')), -- open: anybody can ask; proven: after a correct step, or a known device
    account_id   uuid        REFERENCES shinkai_accounts (id) ON DELETE CASCADE, -- NULL = unknown address, or an account not created yet
    ticket_hash  bytea       NOT NULL CHECK (octet_length(ticket_hash) = 32), -- the login that asked; gone = nothing is sent
    channel      text        NOT NULL CHECK (channel IN ('email', 'sms', 'whatsapp')),
    purpose      text        NOT NULL CHECK (purpose IN ('login', 'confirm', 'verify')),
    address      text,                               -- encrypted; NULL = unknown address, nothing is sent
    key_id       bigint, -- the key that encrypted address
    locale       text        NOT NULL,
    status       text        NOT NULL CHECK (status IN ('waiting', 'sending', 'sent', 'failed', 'skipped')),
    send_tries   smallint    NOT NULL DEFAULT 0,     -- for this message
    next_at      timestamptz NOT NULL,               -- waiting: send from then; sending: another worker may take over then
    last_error   text,                               -- category only: 'timeout', 'refused'
    requested_at timestamptz NOT NULL,
    resend_at    timestamptz NOT NULL,               -- before this, a request changes nothing
    day_start    timestamptz NOT NULL,
    day_sends    smallint    NOT NULL,               -- messages accepted since day_start; in 'proven' a correct code sets it to 0
    PRIMARY KEY (lookup_hash, lane),
    CHECK (address IS NULL OR key_id IS NOT NULL)
);
CREATE INDEX shinkai_otp_queue_idx ON shinkai_otp (next_at) WHERE status IN ('waiting', 'sending');

CREATE TABLE shinkai_notices (                      -- one row per email address and notice: queue and limit in one
    lookup_hash  bytea       NOT NULL CHECK (octet_length(lookup_hash) = 32), -- HMAC of the address as it was before the change
    name         text        NOT NULL CHECK (name IN ('mfa_added', 'pin_added', 'oidc_linked', 'recovery_code_used', 'step_blocked', 'new_device')),
    account_id   uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    address      text        NOT NULL,            -- encrypted
    key_id       bigint      NOT NULL, -- the key that encrypted address
    locale       text        NOT NULL,
    detail       text,                            -- a fixed word from Shinkai, of the newest event: 'mfa_passkey', 'oidc:google', 'web'
    events       integer     NOT NULL,            -- happened and not yet in a mail
    first_at     timestamptz NOT NULL,            -- the first of them
    status       text        NOT NULL CHECK (status IN ('waiting', 'sending', 'sent', 'failed')),
    send_tries   smallint    NOT NULL DEFAULT 0,
    next_at      timestamptz NOT NULL,            -- waiting: send from then; sending: another worker may take over then
    last_error   text,                            -- category only: 'timeout', 'refused'
    last_sent_at timestamptz,
    day_start    timestamptz NOT NULL,
    day_sends    smallint    NOT NULL DEFAULT 0,  -- mails of this notice since day_start
    PRIMARY KEY (lookup_hash, name)
);
CREATE INDEX shinkai_notices_queue_idx ON shinkai_notices (next_at) WHERE status IN ('waiting', 'sending');

CREATE TABLE shinkai_oidc_links (                    -- which outside login belongs to which account
    issuer       text        NOT NULL,
    subject_hash bytea       NOT NULL CHECK (octet_length(subject_hash) = 32), -- HMAC of the provider's user id
    account_id   uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    PRIMARY KEY (issuer, subject_hash),
    UNIQUE (account_id, issuer)
);

CREATE TABLE shinkai_logins (                        -- one row per login that is not finished yet
    ticket_hash     bytea       PRIMARY KEY CHECK (octet_length(ticket_hash) = 32), -- SHA-256; new after every correct step
    account_id      uuid        REFERENCES shinkai_accounts (id) ON DELETE CASCADE, -- NULL = not known yet, or unknown address
    login_version   integer,                         -- of the account when this login found it
    first_method    text        NOT NULL,            -- chooses the option in the config
    done            text[]      NOT NULL DEFAULT '{}', -- correct steps so far
    oidc_joined     boolean     NOT NULL DEFAULT false, -- this login wants to join an existing account
    device_type     text        NOT NULL CHECK (device_type IN ('web', 'mobile')),
    device_key      bytea       NOT NULL CHECK (octet_length(device_key) = 65),
    challenge       bytea,                           -- for a passkey, device lock or OIDC state; set to NULL when used
    lookup_hash     bytea       CHECK (octet_length(lookup_hash) = 32), -- HMAC of the address the code goes to; also for unknown addresses
    channel         text        CHECK (channel IN ('email', 'sms', 'whatsapp')), -- for "send again"
    locale          text,                            -- for "send again"
    code_salt       bytea       CHECK (octet_length(code_salt) = 32), -- random, new for every code by message
    code_at         timestamptz,                     -- the time that is part of the code; NULL = no code asked, or used up
    code_tries      smallint    NOT NULL DEFAULT 0,  -- wrong tries for this code
    secret          text,                            -- encrypted. OIDC: nonce, PKCE secret, provider user id, values to fill. Setup of a device lock: its credential_id
    key_id          bigint,
    setup_factor    uuid        REFERENCES shinkai_factors (id) ON DELETE SET NULL, -- the pending authenticator of this login only
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    CHECK (secret IS NULL OR key_id IS NOT NULL),
    CHECK (account_id IS NULL OR login_version IS NOT NULL),
    CHECK (code_at IS NULL OR (code_salt IS NOT NULL AND lookup_hash IS NOT NULL))
);
CREATE INDEX shinkai_logins_expires_idx ON shinkai_logins (expires_at);

CREATE TABLE shinkai_devices (                       -- devices that logged in before
    account_id      uuid        NOT NULL REFERENCES shinkai_accounts (id) ON DELETE CASCADE,
    device_key_hash bytea       NOT NULL CHECK (octet_length(device_key_hash) = 32), -- SHA-256 of the public key
    last_login_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (account_id, device_key_hash)
);

-- Deleting an account or a pending authenticator looks for its rows here.
CREATE INDEX shinkai_logins_account_idx ON shinkai_logins (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX shinkai_logins_setup_idx ON shinkai_logins (setup_factor) WHERE setup_factor IS NOT NULL;
CREATE INDEX shinkai_otp_account_idx ON shinkai_otp (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX shinkai_notices_account_idx ON shinkai_notices (account_id);

-- Refresh and logout find a session by the refresh token before the current one.
CREATE INDEX shinkai_sessions_previous_idx ON shinkai_sessions (previous_refresh_hash) WHERE previous_refresh_hash IS NOT NULL;
CREATE INDEX shinkai_attempts_account_idx ON shinkai_attempts (account_id) WHERE account_id IS NOT NULL;

-- A new status ends every session and running login of the account for good, also when it is set with your own SQL:
-- nothing comes back when a suspension ends.
CREATE FUNCTION shinkai_status_changed() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.session_version := greatest(NEW.session_version, OLD.session_version + 1);
    NEW.login_version := greatest(NEW.login_version, OLD.login_version + 1);
    DELETE FROM shinkai_sessions WHERE account_id = NEW.id;
    RETURN NEW;
END
$$;
CREATE TRIGGER shinkai_accounts_status BEFORE UPDATE OF status, status_until ON shinkai_accounts
    FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status OR OLD.status_until IS DISTINCT FROM NEW.status_until)
    EXECUTE FUNCTION shinkai_status_changed();

-- What Purge looks for every hour. Without these it would read whole tables.
CREATE INDEX shinkai_accounts_closing_idx ON shinkai_accounts (status_until) WHERE status = 'closing';
CREATE INDEX shinkai_sessions_created_idx ON shinkai_sessions (created_at);
CREATE INDEX shinkai_sessions_refreshed_idx ON shinkai_sessions (refreshed_at);
CREATE INDEX shinkai_devices_last_idx ON shinkai_devices (last_login_at);
CREATE INDEX shinkai_attempts_reset_idx ON shinkai_attempts (reset_at) WHERE banned_until IS DISTINCT FROM 'infinity';
CREATE INDEX shinkai_factors_pending_idx ON shinkai_factors (created_at) WHERE status = 'pending';
CREATE INDEX shinkai_otp_requested_idx ON shinkai_otp (requested_at);
CREATE INDEX shinkai_notices_done_idx ON shinkai_notices (greatest(first_at, last_sent_at, next_at)) WHERE status IN ('sent', 'failed') OR events = 0;

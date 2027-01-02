-- Version 3: refresh, logout and the list of devices. A new status ends the sessions for good, and the counts of an
-- account are deleted with it.
CREATE INDEX shinkai_sessions_previous_idx ON shinkai_sessions (previous_refresh_hash) WHERE previous_refresh_hash IS NOT NULL;
CREATE INDEX shinkai_sessions_refreshed_idx ON shinkai_sessions (refreshed_at);
CREATE INDEX shinkai_devices_last_idx ON shinkai_devices (last_login_at);

ALTER TABLE shinkai_attempts
    ADD COLUMN account_id uuid REFERENCES shinkai_accounts (id) ON DELETE CASCADE;
CREATE INDEX shinkai_attempts_account_idx ON shinkai_attempts (account_id) WHERE account_id IS NOT NULL;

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

package shinkai

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgxDB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type pgxStore struct {
	db   pgxDB
	pool *pgxpool.Pool
}

// PGX is the default Store. Keep the default_transaction_isolation of the pool at PostgreSQL's own default,
// read committed: with a stricter one, single statements outside Tx fail when many requests touch one row.
func PGX(pool *pgxpool.Pool) Store { return &pgxStore{db: pool, pool: pool} }

var (
	errNestedTx = errors.New("shinkai: Tx inside Tx")
	errNoTx     = errors.New("shinkai: a lock needs Tx")
)

func (s *pgxStore) Tx(ctx context.Context, fn func(Store) error) error {
	if s.pool == nil {
		return errNestedTx
	}
	return pgxTx(ctx, s.pool, func(tx pgx.Tx) error { return fn(&pgxStore{db: tx}) })
}

func pgxTx(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) error) error {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted, AccessMode: pgx.ReadWrite})
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(ctx)
	}()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func pgxErr(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoRow
	}
	if e, ok := errors.AsType[*pgconn.PgError](err); ok && e.Code == "23505" && e.ConstraintName == "shinkai_identifiers_lookup_idx" {
		return ErrTaken
	}
	return err
}

func (s *pgxStore) exec(ctx context.Context, sql string, args ...any) error {
	_, err := s.db.Exec(ctx, sql, args...)
	return pgxErr(err)
}

func (s *pgxStore) changed(ctx context.Context, sql string, args ...any) (bool, error) {
	tag, err := s.db.Exec(ctx, sql, args...)
	return err == nil && tag.RowsAffected() > 0, pgxErr(err)
}

func (s *pgxStore) must(ctx context.Context, sql string, args ...any) error {
	ok, err := s.changed(ctx, sql, args...)
	if err == nil && !ok {
		return ErrNoRow
	}
	return err
}

func (s *pgxStore) LockKeys(ctx context.Context) error {
	if s.pool != nil {
		return errNoTx
	}
	return s.exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKeys)
}

func (s *pgxStore) Keys(ctx context.Context) ([]KeyRow, error) {
	rows, err := s.db.Query(ctx, `SELECT id, purpose, wrapped FROM shinkai_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[KeyRow])
}

func (s *pgxStore) InsertKey(ctx context.Context, k KeyRow) error {
	return s.exec(ctx, `INSERT INTO shinkai_keys (id, purpose, wrapped) VALUES ($1, $2, $3)`, k.ID, k.Purpose, k.Wrapped)
}

func (s *pgxStore) RewrapKey(ctx context.Context, id int64, wrapped string) error {
	return s.must(ctx, `UPDATE shinkai_keys SET wrapped = $2 WHERE id = $1`, id, wrapped)
}

func (s *pgxStore) HasAccounts(ctx context.Context) (ok bool, err error) {
	err = s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM shinkai_accounts)`).Scan(&ok)
	return ok, err
}

func (s *pgxStore) InsertAccount(ctx context.Context, a NewAccount) error {
	if a.Data == nil {
		a.Data = map[string]string{}
	}
	fields, lookups, verified := []string{}, [][]byte{}, []bool{}
	for _, i := range a.Identifiers {
		fields, lookups, verified = append(fields, i.Field), append(lookups, i.Lookup), append(verified, i.Verified)
	}
	return s.exec(ctx, `
WITH a AS (
    INSERT INTO shinkai_accounts (id, status, password_hash, locale, key_id)
    VALUES ($1, coalesce(nullif($2::text, ''), 'active'), $3, nullif($4::text, ''), $6)
), i AS (
    INSERT INTO shinkai_identity (account_id, data, key_id) VALUES ($1, $5, $6)
)
INSERT INTO shinkai_identifiers (account_id, field, lookup_hash, verified_at)
SELECT $1, f, l, CASE WHEN v THEN clock_timestamp() END
FROM unnest($7::text[], $8::bytea[], $9::boolean[]) AS u (f, l, v)`,
		a.ID, a.Status, a.PasswordHash, a.Locale, a.Data, a.KeyID, fields, lookups, verified)
}

const accountSQL = `
SELECT a.id, shinkai_account_status(a.status, a.status_until), a.password_hash, a.pin_hash, a.session_version,
    a.login_version, coalesce(a.locale, ''), a.mfa_grace_logins, a.first_login_at, a.created_at,
    ARRAY(SELECT field FROM shinkai_identifiers WHERE account_id = a.id AND verified_at IS NOT NULL ORDER BY field),
    ARRAY(SELECT lookup_hash FROM shinkai_identifiers WHERE account_id = a.id AND verified_at IS NOT NULL ORDER BY field),
    ARRAY(SELECT DISTINCT kind FROM shinkai_factors WHERE account_id = a.id AND status = 'active' ORDER BY kind),
    EXISTS (SELECT 1 FROM shinkai_devices WHERE account_id = a.id AND device_key_hash = $1
        AND last_login_at > clock_timestamp() - interval '90 days')
FROM shinkai_accounts a WHERE a.id = `

func (s *pgxStore) account(ctx context.Context, sql string, args ...any) (*Account, error) {
	var a Account
	var fields []string
	var lookups [][]byte
	err := s.db.QueryRow(ctx, sql, args...).Scan(&a.ID, &a.Status, &a.PasswordHash, &a.PINHash, &a.SessionVersion,
		&a.LoginVersion, &a.Locale, &a.GraceLogins, &a.FirstLoginAt, &a.CreatedAt, &fields, &lookups, &a.Factors, &a.KnownDevice)
	if err != nil {
		return nil, pgxErr(err)
	}
	a.Verified = make(map[string][]byte, len(fields))
	for i, f := range fields {
		a.Verified[f] = lookups[i]
	}
	return &a, nil
}

func (s *pgxStore) AccountByIdentifier(ctx context.Context, field string, lookup, deviceHash []byte) (*Account, error) {
	return s.account(ctx, accountSQL+`(SELECT account_id FROM shinkai_identifiers
    WHERE field = $2 AND lookup_hash = $3 AND verified_at IS NOT NULL)`, deviceHash, field, lookup)
}

func (s *pgxStore) AccountByID(ctx context.Context, id uuid.UUID, deviceHash []byte) (*Account, error) {
	return s.account(ctx, accountSQL+`$2`, deviceHash, id)
}

func (s *pgxStore) LockAccount(ctx context.Context, id uuid.UUID, deviceHash []byte) (*Account, error) {
	if s.pool != nil {
		return nil, errNoTx
	}
	if err := s.must(ctx, `SELECT 1 FROM shinkai_accounts WHERE id = $1 FOR NO KEY UPDATE`, id); err != nil {
		return nil, err
	}
	return s.AccountByID(ctx, id, deviceHash)
}

func (s *pgxStore) Identity(ctx context.Context, id uuid.UUID) (data map[string]string, err error) {
	err = s.db.QueryRow(ctx, `SELECT data FROM shinkai_identity WHERE account_id = $1`, id).Scan(&data)
	return data, pgxErr(err)
}

func (s *pgxStore) VerifyIdentifier(ctx context.Context, id uuid.UUID, field string) error {
	return s.must(ctx, `
WITH i AS (
    UPDATE shinkai_identifiers SET verified_at = coalesce(verified_at, clock_timestamp())
    WHERE account_id = $1 AND field = $2 RETURNING account_id
)
UPDATE shinkai_accounts a SET login_version = login_version + 1, updated_at = clock_timestamp()
FROM i WHERE a.id = i.account_id`, id, field)
}

func (s *pgxStore) Rehash(ctx context.Context, id uuid.UUID, old, new string, keyID int64) error {
	return s.exec(ctx, `
UPDATE shinkai_accounts SET password_hash = $3, updated_at = clock_timestamp(),
    key_id = CASE WHEN pin_hash IS NULL THEN $4 ELSE least(key_id, $4) END
WHERE id = $1 AND password_hash = $2`, id, old, new, keyID)
}

func (s *pgxStore) SetPIN(ctx context.Context, id uuid.UUID, hash *string, keyID int64) error {
	return s.must(ctx, `
UPDATE shinkai_accounts SET pin_hash = $2::text, pin_set_at = CASE WHEN $2::text IS NOT NULL THEN clock_timestamp() END,
    key_id = CASE WHEN $2::text IS NULL THEN key_id WHEN password_hash IS NULL THEN $3 ELSE least(key_id, $3) END,
    login_version = login_version + 1, updated_at = clock_timestamp()
WHERE id = $1`, id, hash, keyID)
}

func (s *pgxStore) SetLocked(ctx context.Context, id uuid.UUID, until *time.Time, reasons ...string) error {
	return s.exec(ctx, `
UPDATE shinkai_accounts SET locked_until = $2::timestamptz,
    lock_reason = CASE WHEN $2::timestamptz IS NOT NULL THEN ($3::text[])[1] END, updated_at = clock_timestamp()
WHERE id = $1 AND CASE WHEN $2::timestamptz IS NULL THEN lock_reason = ANY($3::text[])
    ELSE locked_until IS NULL OR locked_until < $2::timestamptz END`, id, until, reasons)
}

func (s *pgxStore) NoteLogin(ctx context.Context, id uuid.UUID, graceUsed bool) error {
	return s.must(ctx, `
UPDATE shinkai_accounts SET first_login_at = coalesce(first_login_at, clock_timestamp()),
    mfa_grace_logins = CASE WHEN $2 THEN least(mfa_grace_logins, 32766) + 1 ELSE mfa_grace_logins END,
    updated_at = clock_timestamp()
WHERE id = $1`, id, graceUsed)
}

func (s *pgxStore) TouchDevice(ctx context.Context, id uuid.UUID, deviceHash []byte) error {
	return s.exec(ctx, `
INSERT INTO shinkai_devices (account_id, device_key_hash, last_login_at) VALUES ($1, $2, clock_timestamp())
ON CONFLICT (account_id, device_key_hash) DO UPDATE SET last_login_at = clock_timestamp()`, id, deviceHash)
}

func (s *pgxStore) ForgetDevices(ctx context.Context, id uuid.UUID) error {
	return s.exec(ctx, `DELETE FROM shinkai_devices WHERE account_id = $1`, id)
}

func (s *pgxStore) Devices(ctx context.Context, id uuid.UUID) ([][]byte, error) {
	rows, err := s.db.Query(ctx, `
SELECT device_key_hash FROM shinkai_devices
WHERE account_id = $1 AND last_login_at > clock_timestamp() - interval '90 days' ORDER BY device_key_hash`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[[]byte])
}

func (s *pgxStore) EndSessions(ctx context.Context, id uuid.UUID) error {
	return s.must(ctx, `
WITH s AS (DELETE FROM shinkai_sessions WHERE account_id = $1)
UPDATE shinkai_accounts SET session_version = session_version + 1, login_version = login_version + 1,
    updated_at = clock_timestamp()
WHERE id = $1`, id)
}

const blockSQL = `CASE WHEN $7::int > 0 AND n >= $7::int THEN 'infinity'
    WHEN n % $3::int <> 0 THEN NULL
    WHEN n / $3::int <= cardinality($4::interval[]) THEN c + ($4::interval[])[n / $3::int]
    WHEN $5::interval IS NULL THEN 'infinity' ELSE c + $5::interval END`

const countSQL = `
INSERT INTO shinkai_attempts AS t (kind, lookup_hash, tries, banned_until, updated_at, reset_at, account_id)
SELECT $1, $2, n, ` + blockSQL + `, c, c + $6::interval, $8::uuid FROM (SELECT clock_timestamp() AS c, 1 AS n) x
ON CONFLICT (kind, lookup_hash) DO UPDATE SET (tries, banned_until, updated_at, reset_at) = (
    SELECT n, ` + blockSQL + `, c, c + $6::interval
    FROM (SELECT clock_timestamp() AS c, CASE
        WHEN t.updated_at < clock_timestamp() - $6::interval THEN 1
        WHEN t.tries >= 2000000000 THEN t.tries - $3::int + 1
        ELSE t.tries + 1 END AS n) x)
WHERE t.banned_until IS NULL OR t.banned_until <= clock_timestamp()
RETURNING tries, coalesce(banned_until = 'infinity', false),
    CASE WHEN isfinite(banned_until) THEN banned_until - updated_at ELSE interval '0' END`

func (s *pgxStore) Count(ctx context.Context, kind string, hash []byte, r CountRule) (Counted, error) {
	var final *time.Duration
	if r.FinalWait > 0 {
		final = &r.FinalWait
	}
	c := Counted{OK: true}
	err := s.db.QueryRow(ctx, countSQL, kind, hash, r.TriesPerDelay, r.Delays, final, r.ResetAfter, r.LockAfter, r.AccountID).
		Scan(&c.Tries, &c.Forever, &c.BlockedFor)
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Counted{}, err
	}
	c = Counted{}
	err = s.db.QueryRow(ctx, `
SELECT tries, coalesce(banned_until = 'infinity', false),
    CASE WHEN isfinite(banned_until) THEN banned_until - clock_timestamp() ELSE interval '0' END
FROM shinkai_attempts WHERE kind = $1 AND lookup_hash = $2`, kind, hash).Scan(&c.Tries, &c.Forever, &c.BlockedFor)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Counted{}, err
	}
	if !c.Forever {
		c.BlockedFor = max(c.BlockedFor, time.Millisecond)
	}
	return c, nil
}

var takeBackSQL = `
UPDATE shinkai_attempts t
SET tries = t.tries - 1,
    banned_until = CASE WHEN t.tries = $3 THEN NULL
        WHEN $8::boolean THEN (SELECT ` + strings.NewReplacer("$3::int", "$4::int", "$4::interval[]", "$5::interval[]", "$5::interval", "$6::interval").Replace(blockSQL) + `
            FROM (SELECT t.tries - 1 AS n, t.updated_at AS c) x)
        ELSE t.banned_until END,
    reset_at = CASE WHEN t.tries = 1 THEN clock_timestamp() ELSE t.reset_at END
WHERE kind = $1 AND lookup_hash = $2 AND tries > 0`

func (s *pgxStore) TakeBack(ctx context.Context, kind string, hash []byte, n int, busy *CountRule) error {
	var r CountRule
	var final *time.Duration
	if busy != nil {
		if r = *busy; r.FinalWait > 0 {
			final = &r.FinalWait
		}
	}
	return s.exec(ctx, takeBackSQL, kind, hash, n, max(r.TriesPerDelay, 1), r.Delays, final, r.LockAfter, busy != nil)
}

func (s *pgxStore) CountBlocked(ctx context.Context, kind string, hash []byte, lockAfter int) error {
	return s.exec(ctx, `
UPDATE shinkai_attempts
SET tries = tries + 1,
    banned_until = CASE WHEN $3::int > 0 AND tries + 1 >= $3::int THEN 'infinity' ELSE banned_until END
WHERE kind = $1 AND lookup_hash = $2 AND tries < 2000000000`, kind, hash, lockAfter)
}

func (s *pgxStore) ClearCounts(ctx context.Context, kinds []string, hashes [][]byte) error {
	return s.exec(ctx, `
WITH q AS (
    SELECT kind, lookup_hash FROM shinkai_attempts
    WHERE kind = ANY($1::text[]) AND lookup_hash = ANY($2::bytea[]) ORDER BY kind, lookup_hash FOR UPDATE
)
DELETE FROM shinkai_attempts t USING q WHERE t.kind = q.kind AND t.lookup_hash = q.lookup_hash`, kinds, hashes)
}

func (s *pgxStore) InsertLogin(ctx context.Context, l LoginRow, ttl time.Duration) error {
	return s.exec(ctx, `
INSERT INTO shinkai_logins (ticket_hash, account_id, login_version, first_method, done, oidc_joined, device_type,
    device_key, challenge, lookup_hash, channel, locale, setup_factor, created_at, expires_at)
SELECT $1, $2::uuid, CASE WHEN $2::uuid IS NOT NULL THEN $3::int END, $4, coalesce($5::text[], '{}'), $6, $7,
    $8, $9, $10, nullif($11::text, ''), nullif($12::text, ''), $13, c, c + least($14::interval, interval '1 hour')
FROM (SELECT clock_timestamp() AS c) x`,
		l.TicketHash, l.AccountID, l.LoginVersion, l.FirstMethod, l.Done, l.OIDCJoined, l.DeviceType,
		l.DeviceKey, l.Challenge, l.Lookup, l.Channel, l.Locale, l.SetupFactor, ttl)
}

const loginColumns = `ticket_hash, account_id, coalesce(login_version, 0) AS login_version, first_method, done, oidc_joined,
    device_type, device_key, challenge, lookup_hash, coalesce(channel, '') AS channel, coalesce(locale, '') AS locale, setup_factor`

func (s *pgxStore) login(ctx context.Context, sql string, ticketHash []byte) (*LoginRow, error) {
	var l LoginRow
	err := s.db.QueryRow(ctx, sql, ticketHash).Scan(&l.TicketHash, &l.AccountID, &l.LoginVersion, &l.FirstMethod, &l.Done,
		&l.OIDCJoined, &l.DeviceType, &l.DeviceKey, &l.Challenge, &l.Lookup, &l.Channel, &l.Locale, &l.SetupFactor)
	if err != nil {
		return nil, pgxErr(err)
	}
	return &l, nil
}

func (s *pgxStore) Login(ctx context.Context, ticketHash []byte) (*LoginRow, error) {
	return s.login(ctx, `SELECT `+loginColumns+` FROM shinkai_logins WHERE ticket_hash = $1 AND expires_at > clock_timestamp()`, ticketHash)
}

func (s *pgxStore) LockLogin(ctx context.Context, ticketHash []byte) (*LoginRow, error) {
	if s.pool != nil {
		return nil, errNoTx
	}
	return s.login(ctx, `
WITH l AS MATERIALIZED (SELECT `+loginColumns+`, expires_at FROM shinkai_logins WHERE ticket_hash = $1 FOR UPDATE)
SELECT `+loginColumns+` FROM l WHERE expires_at > clock_timestamp()`, ticketHash)
}

func (s *pgxStore) AdvanceLogin(ctx context.Context, ticketHash, newHash []byte, step string, accountID uuid.UUID, loginVersion int, ttl time.Duration) (left time.Duration, ok bool, err error) {
	err = s.db.QueryRow(ctx, `
UPDATE shinkai_logins
SET ticket_hash = $2, done = done || $3::text, account_id = $4, login_version = $5, challenge = NULL, code_at = NULL,
    setup_factor = NULL, expires_at = least(clock_timestamp() + $6::interval, created_at + interval '1 hour')
WHERE ticket_hash = $1 AND expires_at > clock_timestamp() AND NOT $3::text = ANY(done)
    AND (account_id IS NULL OR account_id = $4)
RETURNING expires_at - clock_timestamp()`, ticketHash, newHash, step, accountID, loginVersion, ttl).Scan(&left)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	return left, err == nil, err
}

func (s *pgxStore) DeleteLogin(ctx context.Context, ticketHash []byte) (bool, error) {
	return s.changed(ctx, `DELETE FROM shinkai_logins WHERE ticket_hash = $1 AND expires_at > clock_timestamp()`, ticketHash)
}

func (s *pgxStore) SetSetupFactor(ctx context.Context, ticketHash []byte, factor uuid.UUID) error {
	return s.must(ctx, `UPDATE shinkai_logins SET setup_factor = $2
WHERE ticket_hash = $1 AND expires_at > clock_timestamp()`, ticketHash, factor)
}

func (s *pgxStore) TrimSessions(ctx context.Context, id uuid.UUID, deviceType string, places int) error {
	return s.exec(ctx, `DELETE FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND slot > $3`, id, deviceType, places)
}

func (s *pgxStore) PutSession(ctx context.Context, n NewSession) (SessionRow, error) {
	var r SessionRow
	err := s.db.QueryRow(ctx, `
INSERT INTO shinkai_sessions (account_id, device_type, slot, id, session_version, device_key, access_hash, refresh_hash,
    created_at, refreshed_at, expires_at, aal, methods, mfa_proved_at, email_proved_at, user_agent, last_ip_hash)
SELECT $1, $2, coalesce(
    (SELECT slot FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND device_key = $6 AND slot <= $3::int
     ORDER BY slot LIMIT 1),
    (SELECT min(g) FROM generate_series(1, $3::int) g WHERE NOT EXISTS (
        SELECT 1 FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND slot = g)),
    (SELECT slot FROM shinkai_sessions WHERE account_id = $1 AND device_type = $2 AND slot <= $3::int
     ORDER BY access_hash IS NOT NULL AND created_at > c - $13::interval, refreshed_at, slot LIMIT 1)),
    $4, $5, $6, $7, $8, c, c, c + least($9::interval, $13::interval), $10::smallint, $11::text[],
    CASE WHEN $10::smallint = 2 THEN c END, CASE WHEN $12::boolean THEN c END, nullif($14::text, ''), $15::bytea
FROM (SELECT clock_timestamp() AS c) x
ON CONFLICT (account_id, device_type, slot) DO UPDATE SET
    id = excluded.id, session_version = excluded.session_version, device_key = excluded.device_key,
    access_hash = excluded.access_hash, refresh_hash = excluded.refresh_hash, previous_refresh_hash = NULL,
    created_at = excluded.created_at, refreshed_at = excluded.refreshed_at, expires_at = excluded.expires_at, aal = excluded.aal,
    methods = excluded.methods, mfa_proved_at = excluded.mfa_proved_at, email_proved_at = excluded.email_proved_at,
    user_agent = excluded.user_agent, last_ip_hash = excluded.last_ip_hash
RETURNING `+sessionColumns+`, created_at`,
		n.AccountID, n.DeviceType, n.Places, n.ID, n.SessionVersion, n.DeviceKey, n.AccessHash, n.RefreshHash,
		n.AccessTTL, n.AAL, n.Methods, n.EmailProved, n.MaxAge, n.UserAgent, n.IPHash).Scan(r.fields()...)
	return r, err
}

const sessionColumns = `id, account_id, device_type, methods, aal, mfa_proved_at, created_at, refreshed_at, expires_at`

func (r *SessionRow) fields() []any {
	return []any{&r.ID, &r.AccountID, &r.DeviceType, &r.Methods, &r.AAL, &r.MFAProvedAt, &r.CreatedAt, &r.RefreshedAt, &r.ExpiresAt, &r.Now}
}

const sessionAliveSQL = ` AND s.session_version = a.session_version
  AND s.slot <= CASE s.device_type WHEN 'web' THEN $2::int ELSE $3::int END
  AND shinkai_account_status(a.status, a.status_until) = 'active'`

func (s *pgxStore) SessionByAccess(ctx context.Context, accessHash []byte, web, mobile int) (*SessionRow, error) {
	var r SessionRow
	err := s.db.QueryRow(ctx, `
SELECT s.id, s.account_id, s.device_type, s.methods, s.aal, s.mfa_proved_at, s.created_at, s.refreshed_at, s.expires_at, clock_timestamp()
FROM shinkai_sessions s
JOIN shinkai_accounts a ON a.id = s.account_id
WHERE s.access_hash = $1 AND s.expires_at > clock_timestamp()`+sessionAliveSQL, accessHash, web, mobile).Scan(r.fields()...)
	if err != nil {
		return nil, pgxErr(err)
	}
	return &r, nil
}

func (s *pgxStore) SessionByRefresh(ctx context.Context, refreshHash []byte) (*RefreshRow, error) {
	var r RefreshRow
	err := s.db.QueryRow(ctx, `SELECT id, account_id, device_type, device_key FROM shinkai_sessions
WHERE refresh_hash = $1 OR previous_refresh_hash = $1 LIMIT 1`, refreshHash).Scan(&r.ID, &r.AccountID, &r.DeviceType, &r.DeviceKey)
	if err != nil {
		return nil, pgxErr(err)
	}
	return &r, nil
}

func (s *pgxStore) RefreshSession(ctx context.Context, n SessionRefresh) (*SessionRow, error) {
	var r SessionRow
	err := s.db.QueryRow(ctx, `
UPDATE shinkai_sessions s SET access_hash = $4, refresh_hash = $5,
    previous_refresh_hash = CASE WHEN s.refresh_hash = $6 THEN s.refresh_hash ELSE s.previous_refresh_hash END,
    refreshed_at = CASE WHEN s.refresh_hash = $6 THEN c ELSE s.refreshed_at END,
    expires_at = least(c + $7::interval, s.created_at + $8::interval),
    user_agent = nullif($11::text, ''), last_ip_hash = $12::bytea
FROM shinkai_accounts a, (SELECT clock_timestamp() AS c) x
WHERE s.id = $1 AND a.id = s.account_id
  AND (s.refresh_hash = $6 OR s.previous_refresh_hash = $6 AND s.refreshed_at > clock_timestamp() - $10::interval)
  AND s.created_at > c - $8::interval AND s.refreshed_at > c - $9::interval`+sessionAliveSQL+`
RETURNING s.id, s.account_id, s.device_type, s.methods, s.aal, s.mfa_proved_at, s.created_at, s.refreshed_at, s.expires_at, c`,
		n.ID, n.Web, n.Mobile, n.AccessHash, n.RefreshHash, n.Old, n.AccessTTL, n.MaxAge, n.Idle, n.Retry, n.UserAgent, n.IPHash).
		Scan(r.fields()...)
	if err != nil {
		return nil, pgxErr(err)
	}
	return &r, nil
}

func (s *pgxStore) EndSession(ctx context.Context, tokenHash []byte) (id uuid.UUID, err error) {
	err = s.db.QueryRow(ctx, `DELETE FROM shinkai_sessions
WHERE access_hash = $1 OR refresh_hash = $1 OR previous_refresh_hash = $1 RETURNING account_id`, tokenHash).Scan(&id)
	return id, pgxErr(err)
}

func (s *pgxStore) Sessions(ctx context.Context, id uuid.UUID, web, mobile int, maxAge, idle time.Duration) ([]SessionView, error) {
	rows, err := s.db.Query(ctx, `
SELECT s.id, s.device_type, s.created_at, s.refreshed_at, coalesce(s.user_agent, ''), false
FROM shinkai_sessions s
JOIN shinkai_accounts a ON a.id = s.account_id
WHERE s.account_id = $1 AND s.created_at > clock_timestamp() - $4::interval
  AND (s.expires_at > clock_timestamp() OR s.refreshed_at > clock_timestamp() - $5::interval)`+sessionAliveSQL+`
ORDER BY s.created_at DESC, s.id`, id, web, mobile, maxAge, idle)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[SessionView])
}

func placeOpensSQL(perDay string) string {
	return `greatest(o.resend_at, CASE WHEN o.day_sends >= ` + perDay + `::int THEN o.day_start + interval '24h' END)`
}

var takePlaceSQL = `
INSERT INTO shinkai_otp AS o (lookup_hash, lane, account_id, ticket_hash, channel, purpose, address, key_id, locale,
    status, next_at, requested_at, resend_at, day_start, day_sends)
SELECT $1, $2, $3, $4, $5, $6, $7::text, $8, $9, CASE WHEN $7::text IS NULL THEN 'skipped' ELSE 'waiting' END,
    c, c, c + ($10::interval[])[1], c, 1
FROM (SELECT clock_timestamp() AS c) x
ON CONFLICT (lookup_hash, lane) DO UPDATE SET
    account_id = excluded.account_id, ticket_hash = excluded.ticket_hash, channel = excluded.channel,
    purpose = excluded.purpose, address = excluded.address, key_id = excluded.key_id, locale = excluded.locale,
    status = excluded.status, send_tries = 0, last_error = NULL,
    next_at = excluded.next_at, requested_at = excluded.requested_at,
    day_start = CASE WHEN o.day_start + interval '24h' <= excluded.requested_at THEN excluded.requested_at ELSE o.day_start END,
    day_sends = CASE WHEN o.day_start + interval '24h' <= excluded.requested_at THEN 1 ELSE o.day_sends + 1 END,
    resend_at = excluded.requested_at + ($10::interval[])[CASE WHEN o.day_start + interval '24h' <= excluded.requested_at
        THEN 1 ELSE least(o.day_sends + 1, cardinality($10::interval[])) END]
WHERE o.resend_at <= excluded.requested_at
    AND (o.day_sends < $11::int OR o.day_start + interval '24h' <= excluded.requested_at)
RETURNING o.requested_at, ceil(extract(epoch FROM ` + placeOpensSQL("$11") + ` - o.requested_at))::int`

func (s *pgxStore) TakePlace(ctx context.Context, p Place) (Placed, error) {
	r := Placed{OK: true}
	err := s.db.QueryRow(ctx, takePlaceSQL, p.Lookup, p.Lane, p.AccountID, p.TicketHash, p.Channel, p.Purpose, p.Address,
		p.KeyID, p.Locale, p.ResendAfter, p.PerDay).Scan(&r.At, &r.ResendAfter)
	if err == nil {
		return r, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Placed{}, err
	}
	r = Placed{}
	err = s.db.QueryRow(ctx, `SELECT ceil(extract(epoch FROM `+placeOpensSQL("$3")+` - clock_timestamp()))::int
FROM shinkai_otp o WHERE lookup_hash = $1 AND lane = $2`, p.Lookup, p.Lane, p.PerDay).Scan(&r.ResendAfter)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Placed{}, err
	}
	r.ResendAfter = max(r.ResendAfter, 1)
	return r, nil
}

func (s *pgxStore) StartCode(ctx context.Context, ticketHash, lookup, salt []byte, at time.Time, channel, locale string) error {
	return s.must(ctx, `
UPDATE shinkai_logins SET code_at = $2, code_salt = $3, code_tries = 0, lookup_hash = $4, channel = $5, locale = $6
WHERE ticket_hash = $1 AND expires_at > clock_timestamp()`, ticketHash, at, salt, lookup, channel, locale)
}

func (s *pgxStore) CountCode(ctx context.Context, ticketHash []byte, ttl time.Duration, tries int) (*CodeRow, error) {
	var c CodeRow
	err := s.db.QueryRow(ctx, `
UPDATE shinkai_logins SET code_tries = code_tries + 1
WHERE ticket_hash = $1 AND expires_at > clock_timestamp() AND code_at > clock_timestamp() - $2::interval AND code_tries < $3::int
RETURNING code_salt, code_at, code_tries, lookup_hash`, ticketHash, ttl, tries).Scan(&c.Salt, &c.At, &c.Tries, &c.Lookup)
	if err != nil {
		return nil, pgxErr(err)
	}
	return &c, nil
}

func (s *pgxStore) EndCode(ctx context.Context, ticketHash []byte) error {
	return s.exec(ctx, `UPDATE shinkai_logins SET code_at = NULL, code_salt = NULL WHERE ticket_hash = $1`, ticketHash)
}

func (s *pgxStore) ResetPlace(ctx context.Context, lookup []byte, first time.Duration) error {
	return s.exec(ctx, `
UPDATE shinkai_otp SET day_sends = 0, resend_at = least(resend_at, requested_at + $2::interval)
WHERE lookup_hash = $1 AND lane = 'proven'`, lookup, first)
}

const claimCodeSQL = `
WITH q AS (
    SELECT lookup_hash, lane FROM shinkai_otp
    WHERE status IN ('waiting', 'sending') AND next_at <= now()
    ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE shinkai_otp o SET
    status = CASE WHEN requested_at < clock_timestamp() - $2::interval THEN 'failed' ELSE 'sending' END,
    next_at = clock_timestamp() + $1::interval, send_tries = send_tries + 1
FROM q WHERE o.lookup_hash = q.lookup_hash AND o.lane = q.lane
RETURNING o.status, o.lookup_hash, o.lane, o.ticket_hash, o.channel, o.purpose, coalesce(o.address, ''), o.locale,
    o.account_id, o.send_tries, o.requested_at, o.next_at`

func (s *pgxStore) ClaimCode(ctx context.Context, lease, maxAge time.Duration) (*OTPJob, error) {
	for {
		var j OTPJob
		var status string
		err := s.db.QueryRow(ctx, claimCodeSQL, lease, maxAge).Scan(&status, &j.Lookup, &j.Lane, &j.TicketHash, &j.Channel,
			&j.Purpose, &j.Address, &j.Locale, &j.AccountID, &j.SendTries, &j.RequestedAt, &j.NextAt)
		if err != nil {
			return nil, pgxErr(err)
		}
		if status == "failed" {
			continue
		}
		err = s.db.QueryRow(ctx, `
SELECT code_salt, code_at FROM shinkai_logins
WHERE ticket_hash = $1 AND code_at = $2 AND expires_at > clock_timestamp()`, j.TicketHash, j.RequestedAt).Scan(&j.Salt, &j.CodeAt)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return nil, err
		}
		return &j, nil
	}
}

func (s *pgxStore) FinishCode(ctx context.Context, j OTPJob, status, lastError string, nextIn time.Duration) error {
	return s.exec(ctx, `
UPDATE shinkai_otp SET status = $6::text, last_error = nullif($7::text, ''),
    next_at = CASE WHEN $6::text = 'waiting' THEN clock_timestamp() + $8::interval ELSE next_at END,
    send_tries = CASE WHEN $6::text = 'waiting' AND $7::text = '' THEN greatest(send_tries - 1, 0) ELSE send_tries END
WHERE lookup_hash = $1 AND lane = $2 AND ticket_hash = $3 AND requested_at = $4 AND status = 'sending' AND next_at = $5`,
		j.Lookup, j.Lane, j.TicketHash, j.RequestedAt, j.NextAt, status, lastError, nextIn)
}

func (s *pgxStore) QueueNotice(ctx context.Context, n NoticeEvent) error {
	return s.exec(ctx, `
INSERT INTO shinkai_notices AS s (lookup_hash, name, account_id, address, key_id, locale, detail,
    events, first_at, status, next_at, day_start)
SELECT $1, $2, $3, $4, $5, $6, nullif($7::text, ''), 1, c, 'waiting', c, c FROM (SELECT clock_timestamp() AS c) x
ON CONFLICT (lookup_hash, name) DO UPDATE SET
    account_id = excluded.account_id, address = excluded.address, key_id = excluded.key_id,
    locale = excluded.locale, detail = excluded.detail, events = s.events + 1,
    first_at = CASE WHEN s.events = 0 OR s.status = 'failed' THEN excluded.first_at ELSE s.first_at END,
    status = CASE WHEN s.status = 'sending' THEN 'sending' ELSE 'waiting' END,
    send_tries = CASE WHEN s.status IN ('sent', 'failed') THEN 0 ELSE s.send_tries END,
    next_at = CASE WHEN s.status IN ('waiting', 'sending') THEN s.next_at
        ELSE greatest(excluded.first_at, s.last_sent_at + $8::interval,
            CASE WHEN s.day_sends >= $9::int THEN s.day_start + interval '24h' END) END`,
		n.Lookup, n.Name, n.AccountID, n.Address, n.KeyID, n.Locale, n.Detail, n.RepeatAfter, n.PerDay)
}

func (s *pgxStore) ClaimNotice(ctx context.Context, lease time.Duration) (*NoticeJob, error) {
	var j NoticeJob
	err := s.db.QueryRow(ctx, `
WITH q AS (
    SELECT lookup_hash, name FROM shinkai_notices
    WHERE status IN ('waiting', 'sending') AND next_at <= now() AND events > 0
    ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED
)
UPDATE shinkai_notices s
SET status = 'sending', next_at = clock_timestamp() + $1::interval, send_tries = least(send_tries, 32766) + 1
FROM q WHERE s.lookup_hash = q.lookup_hash AND s.name = q.name
RETURNING s.lookup_hash, s.name, s.account_id, s.address, s.locale, coalesce(s.detail, ''), s.events, s.send_tries,
    s.first_at, s.next_at`, lease).
		Scan(&j.Lookup, &j.Name, &j.AccountID, &j.Address, &j.Locale, &j.Detail, &j.Events, &j.SendTries, &j.FirstAt, &j.NextAt)
	if err != nil {
		return nil, pgxErr(err)
	}
	return &j, nil
}

func (s *pgxStore) SentNotice(ctx context.Context, j NoticeJob, repeatAfter time.Duration, perDay int) error {
	return s.exec(ctx, `
UPDATE shinkai_notices s SET
    events = s.events - $3::int, first_at = c, last_sent_at = c, send_tries = 0, last_error = NULL,
    day_start = d.start, day_sends = d.sends,
    status = CASE WHEN s.events > $3::int THEN 'waiting' ELSE 'sent' END,
    next_at = greatest(c + $5::interval, CASE WHEN d.sends >= $6::int THEN d.start + interval '24h' END)
FROM (
    SELECT c, CASE WHEN n.day_start + interval '24h' <= c THEN c ELSE n.day_start END AS start,
        CASE WHEN n.day_start + interval '24h' <= c THEN 1 ELSE n.day_sends + 1 END AS sends
    FROM shinkai_notices n, (SELECT clock_timestamp() AS c) x WHERE n.lookup_hash = $1 AND n.name = $2
) d
WHERE s.lookup_hash = $1 AND s.name = $2 AND s.status = 'sending' AND s.next_at = $4`,
		j.Lookup, j.Name, j.Events, j.NextAt, repeatAfter, perDay)
}

func (s *pgxStore) RetryNotice(ctx context.Context, j NoticeJob, nextIn time.Duration, failed bool, lastError string) error {
	return s.exec(ctx, `
UPDATE shinkai_notices SET last_error = nullif($7::text, ''), next_at = clock_timestamp() + $5::interval,
    status = CASE WHEN $6::boolean AND events <= $3::int THEN 'failed' ELSE 'waiting' END,
    first_at = CASE WHEN $6::boolean AND events > $3::int THEN clock_timestamp() ELSE first_at END,
    send_tries = CASE WHEN $6::boolean AND events > $3::int THEN 0 ELSE send_tries END
WHERE lookup_hash = $1 AND name = $2 AND status = 'sending' AND next_at = $4`,
		j.Lookup, j.Name, j.Events, j.NextAt, nextIn, failed, lastError)
}

func (s *pgxStore) InsertFactor(ctx context.Context, f Factor) error {
	return s.exec(ctx, `
INSERT INTO shinkai_factors (id, account_id, kind, status, secret, key_id, params, counter, verified_at)
SELECT $1, $2, $3, st, $5, $6, coalesce($7::jsonb, '{}'), $8, CASE WHEN st = 'active' THEN clock_timestamp() END
FROM (SELECT coalesce(nullif($4::text, ''), 'pending') AS st) x`,
		f.ID, f.AccountID, f.Kind, f.Status, f.Secret, f.KeyID, f.Params, f.Counter)
}

const factorSQL = `SELECT id, account_id, kind, status, secret, key_id, params, counter FROM shinkai_factors WHERE `

func (s *pgxStore) Factors(ctx context.Context, account uuid.UUID, kind string) ([]Factor, error) {
	rows, err := s.db.Query(ctx, factorSQL+`account_id = $1 AND kind = $2 AND status = 'active' ORDER BY created_at, id`, account, kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Factor])
}

func (s *pgxStore) Factor(ctx context.Context, id uuid.UUID) (*Factor, error) {
	rows, err := s.db.Query(ctx, factorSQL+`id = $1`, id)
	if err != nil {
		return nil, err
	}
	f, err := pgx.CollectExactlyOneRow(rows, pgx.RowToAddrOfStructByPos[Factor])
	if err != nil {
		return nil, pgxErr(err)
	}
	return f, nil
}

func (s *pgxStore) UseFactorCounter(ctx context.Context, id uuid.UUID, counter int64) (bool, error) {
	return s.changed(ctx, `UPDATE shinkai_factors SET counter = $2, last_used_at = clock_timestamp()
WHERE id = $1 AND status = 'active' AND counter < $2`, id, counter)
}

func (s *pgxStore) ActivateFactor(ctx context.Context, id uuid.UUID, counter int64) (bool, error) {
	return s.changed(ctx, `
WITH f AS (
    UPDATE shinkai_factors SET status = 'active', counter = $2, verified_at = clock_timestamp(), last_used_at = clock_timestamp()
    WHERE id = $1 AND status = 'pending' RETURNING account_id
)
UPDATE shinkai_accounts a SET login_version = login_version + 1, updated_at = clock_timestamp()
FROM f WHERE a.id = f.account_id`, id, counter)
}

func (s *pgxStore) ReplaceRecoveryCodes(ctx context.Context, account uuid.UUID, hashes [][]byte) error {
	return s.exec(ctx, `
WITH old AS (DELETE FROM shinkai_recovery_codes WHERE account_id = $1)
INSERT INTO shinkai_recovery_codes (account_id, code_hash) SELECT $1, h FROM unnest($2::bytea[]) h`, account, hashes)
}

func (s *pgxStore) UseRecoveryCode(ctx context.Context, account uuid.UUID, hash []byte) (bool, error) {
	return s.changed(ctx, `UPDATE shinkai_recovery_codes SET used_at = clock_timestamp()
WHERE account_id = $1 AND code_hash = $2 AND used_at IS NULL`, account, hash)
}

func (s *pgxStore) DeleteFactors(ctx context.Context, account uuid.UUID) error {
	return s.must(ctx, `
WITH f AS (DELETE FROM shinkai_factors WHERE account_id = $1 AND status <> 'pending'),
    r AS (DELETE FROM shinkai_recovery_codes WHERE account_id = $1)
UPDATE shinkai_accounts SET login_version = login_version + 1, updated_at = clock_timestamp() WHERE id = $1`, account)
}

var purgeSQL = []string{`
WITH q AS (
    SELECT id FROM shinkai_sessions WHERE created_at < now() - $1::interval LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_sessions t USING q WHERE t.id = q.id`, `
WITH q AS (
    SELECT id FROM shinkai_sessions WHERE refreshed_at < now() - $1::interval AND expires_at <= now()
    LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_sessions t USING q WHERE t.id = q.id`, `
WITH q AS (
    SELECT account_id, device_key_hash FROM shinkai_devices WHERE last_login_at < now() - interval '90 days'
    LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_devices t USING q WHERE t.account_id = q.account_id AND t.device_key_hash = q.device_key_hash`, `
WITH q AS (SELECT ticket_hash FROM shinkai_logins WHERE expires_at <= now() LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_logins t USING q WHERE t.ticket_hash = q.ticket_hash`, `
WITH q AS (
    SELECT id FROM shinkai_factors f WHERE status = 'pending' AND created_at < now() - interval '1 hour'
        AND NOT EXISTS (SELECT 1 FROM shinkai_logins l WHERE l.setup_factor = f.id) LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_factors t USING q WHERE t.id = q.id`, `
WITH q AS (
    SELECT lookup_hash, lane FROM shinkai_otp WHERE requested_at < now() - interval '1 day' AND resend_at <= now()
    LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_otp t USING q WHERE t.lookup_hash = q.lookup_hash AND t.lane = q.lane`, `
WITH q AS (
    SELECT lookup_hash, name FROM shinkai_notices
    WHERE (status IN ('sent', 'failed') OR events = 0) AND greatest(first_at, last_sent_at, next_at) < now() - interval '1 day'
    LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_notices t USING q WHERE t.lookup_hash = q.lookup_hash AND t.name = q.name`, `
WITH q AS (
    SELECT kind, lookup_hash FROM shinkai_attempts
    WHERE reset_at <= now() AND banned_until IS DISTINCT FROM 'infinity' AND (banned_until IS NULL OR banned_until <= now())
    LIMIT 1000 FOR UPDATE SKIP LOCKED)
DELETE FROM shinkai_attempts t USING q WHERE t.kind = q.kind AND t.lookup_hash = q.lookup_hash`, `
DELETE FROM shinkai_logins WHERE account_id IN (
    SELECT id FROM shinkai_accounts WHERE status = 'closing' AND status_until <= now())`, ` -- before the accounts: a step locks its login first
WITH q AS (
    SELECT id FROM shinkai_accounts WHERE status = 'closing' AND status_until <= now() LIMIT 100 FOR UPDATE SKIP LOCKED
), c AS (
    DELETE FROM shinkai_attempts t USING q, shinkai_identifiers i
    WHERE i.account_id = q.id AND i.verified_at IS NOT NULL AND t.lookup_hash = i.lookup_hash
        AND (t.banned_until IS NULL OR t.banned_until <= now() OR t.banned_until = 'infinity'))
DELETE FROM shinkai_accounts t USING q WHERE t.id = q.id`}

func (s *pgxStore) Purge(ctx context.Context, maxAge, idle time.Duration) (total int64, err error) {
	for i, sql := range purgeSQL {
		var args []any
		if i < 2 {
			args = []any{[]time.Duration{maxAge, idle}[i]}
		}
		for {
			tag, err := s.db.Exec(ctx, sql, args...)
			if err != nil {
				return total, err
			}
			total += tag.RowsAffected()
			if tag.RowsAffected() == 0 {
				break
			}
		}
	}
	return total, nil
}

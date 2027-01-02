package shinkai

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// storePool gives an empty schema of its own.
func storePool(t *testing.T, conns int32, tracer pgx.QueryTracer) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("SHINKAI_TEST_DSN")
	if dsn == "" {
		t.Skip("SHINKAI_TEST_DSN is not set")
	}
	c, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal("SHINKAI_TEST_DSN is not valid")
	}
	schema := "store_" + hex.EncodeToString(rnd()[:6])
	admin, err := pgx.ConnectConfig(t.Context(), c.ConnConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(t.Context(), "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	c.MaxConns = conns
	c.ConnConfig.RuntimeParams["search_path"] = schema
	c.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(t.Context(), c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pool.Close()
		if _, err := admin.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		admin.Close(context.Background())
	})
	return pool
}

type storeEnv struct {
	*testing.T
	Store
	pool *pgxpool.Pool
}

func newStoreEnv(t *testing.T, conns int32) storeEnv {
	t.Helper()
	pool := storePool(t, conns, nil)
	if err := Migrate(t.Context(), pool); err != nil {
		t.Fatal(err)
	}
	e := storeEnv{t, PGX(pool), pool}
	e.ok(e.InsertKey(t.Context(), KeyRow{ID: 1, Purpose: "encrypt", Wrapped: "w"}))
	return e
}

func rnd() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}

func (e storeEnv) ok(err error) {
	e.Helper()
	if err != nil {
		e.Fatal(err)
	}
}

func (e storeEnv) is(got, want any) {
	e.Helper()
	if got != want {
		e.Fatalf("got %v, want %v", got, want)
	}
}

func (e storeEnv) sql(sql string, args ...any) {
	e.Helper()
	_, err := e.pool.Exec(e.Context(), sql, args...)
	e.ok(err)
}

func scanOne[T any](e storeEnv, sql string, args ...any) (v T) {
	e.Helper()
	e.ok(e.pool.QueryRow(e.Context(), sql, args...).Scan(&v))
	return v
}

func (e storeEnv) account(ids ...NewIdentifier) uuid.UUID {
	e.Helper()
	id, pw := uuid.New(), "hash"
	e.ok(e.InsertAccount(e.Context(), NewAccount{ID: id, Status: "active", PasswordHash: &pw, Locale: "id",
		Data: map[string]string{"email": "sealed"}, KeyID: 1, Identifiers: ids}))
	return id
}

func (e storeEnv) newLogin(account *uuid.UUID, ttl time.Duration) []byte {
	e.Helper()
	ticket := rnd()
	e.ok(e.InsertLogin(e.Context(), LoginRow{TicketHash: ticket, AccountID: account, LoginVersion: 1, FirstMethod: "email_otp",
		DeviceType: "web", DeviceKey: make([]byte, 65)}, ttl))
	return ticket
}

// race runs fn n times at once and returns how often it said true.
func (e storeEnv) race(n int, fn func(int) (bool, error)) int {
	e.Helper()
	var wins atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			ok, err := fn(i)
			if err != nil {
				e.Error(err)
			} else if ok {
				wins.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	return int(wins.Load())
}

func near(got, want time.Duration) bool { return got <= want && got > want-5*time.Second }

func TestMigrate(t *testing.T) {
	pool := storePool(t, 20, nil)
	e := storeEnv{t, PGX(pool), pool}
	e.is(e.race(8, func(int) (bool, error) {
		c := pool.Config()
		c.MaxConns = 1
		one, err := pgxpool.NewWithConfig(t.Context(), c)
		if err != nil {
			return false, err
		}
		defer one.Close()
		if v, _, err := SchemaVersions(t.Context(), one); err != nil || v != 0 {
			return false, err
		}
		return true, Migrate(t.Context(), one)
	}), 8)
	e.is(e.race(20, func(int) (bool, error) { return true, Migrate(t.Context(), pool) }), 20)
	e.ok(Migrate(t.Context(), pool))
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_migrations`), 1)
	installed, known, err := SchemaVersions(t.Context(), pool)
	e.ok(err)
	e.is(installed, known)
	e.sql(`INSERT INTO shinkai_migrations (version) VALUES ($1)`, known+1)
	if err := Migrate(t.Context(), pool); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("version %d", known+1)) {
		t.Fatal("a newer database must be refused:", err)
	}
	e.sql(`DELETE FROM shinkai_migrations`)
	if Migrate(t.Context(), pool) == nil {
		t.Fatal("no version accepted")
	}
	if err := checkServer(170006); err == nil || !strings.Contains(err.Error(), "PostgreSQL 18") {
		t.Fatal(err)
	}
	e.ok(checkServer(180000))
}

// schemaDump lists everything in the schema of the pool: tables, columns in order, types, defaults, constraints,
// indexes, triggers, functions and own types. Two equal lists mean two equal schemas.
func schemaDump(e storeEnv) string {
	e.Helper()
	rows, err := e.pool.Query(e.Context(), `
WITH ns AS (SELECT current_schema()::regnamespace::oid AS oid)
SELECT line FROM (
    SELECT format('relation %s kind=%s persistence=%s options=%s', c.relname, c.relkind, c.relpersistence, c.reloptions) AS line
    FROM pg_class c, ns WHERE c.relnamespace = ns.oid
    UNION ALL
    SELECT format('column %s #%s %s %s notnull=%s default=%s identity=%s generated=%s collation=%s', c.relname,
        row_number() OVER (PARTITION BY c.oid ORDER BY a.attnum), a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull,
        pg_get_expr(d.adbin, d.adrelid), a.attidentity, a.attgenerated, a.attcollation::regcollation)
    FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
    LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = a.attnum, ns
    WHERE c.relnamespace = ns.oid AND c.relkind IN ('r', 'p', 'v', 'm')
    UNION ALL
    SELECT format('constraint %s %s %s validated=%s', c.relname, k.conname, pg_get_constraintdef(k.oid), k.convalidated)
    FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid, ns WHERE c.relnamespace = ns.oid
    UNION ALL
    SELECT format('index %s valid=%s', pg_get_indexdef(i.indexrelid), i.indisvalid)
    FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid, ns WHERE c.relnamespace = ns.oid
    UNION ALL
    SELECT format('trigger %s enabled=%s', pg_get_triggerdef(t.oid), t.tgenabled)
    FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid, ns WHERE c.relnamespace = ns.oid AND NOT t.tgisinternal
    UNION ALL
    SELECT format('function %s', pg_get_functiondef(p.oid)) FROM pg_proc p, ns WHERE p.pronamespace = ns.oid AND p.prokind IN ('f', 'p')
    UNION ALL
    SELECT format('type %s kind=%s base=%s labels=%s', t.typname, t.typtype, format_type(t.typbasetype, t.typtypmod),
        (SELECT array_agg(l.enumlabel ORDER BY l.enumsortorder) FROM pg_enum l WHERE l.enumtypid = t.oid))
    FROM pg_type t, ns WHERE t.typnamespace = ns.oid AND t.typtype IN ('e', 'd', 'r')
) x ORDER BY line COLLATE "C"`)
	e.ok(err)
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	e.ok(err)
	if len(lines) < 100 {
		e.Fatalf("the list of the schema has only %d lines", len(lines))
	}
	return strings.ReplaceAll(strings.Join(lines, "\n"), scanOne[string](e, `SELECT current_schema()::text`), "SCHEMA")
}

func onlyIn(a, b string) string {
	other := strings.Split(b, "\n")
	return strings.Join(slices.DeleteFunc(strings.Split(a, "\n"), func(l string) bool { return slices.Contains(other, l) }), "\n")
}

// oldTables installs version 1 as it was released, with one session in it, and updates to the given version.
func oldTables(t *testing.T, version int) storeEnv {
	t.Helper()
	pool := storePool(t, 8, nil)
	e := storeEnv{t, PGX(pool), pool}
	v1, err := os.ReadFile("testdata/shinkai_v1.sql")
	e.ok(err)
	e.sql(string(v1))
	e.sql(`INSERT INTO shinkai_accounts (id, key_id) VALUES ('01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe', 1)`)
	e.sql(`INSERT INTO shinkai_sessions (account_id, device_type, slot, id, session_version, device_key, access_hash, expires_at, methods)
VALUES ('01a2bd04-0d1c-7818-a1ac-6e7b4b920fbe', 'web', 1, '01a2bd04-0d1c-7818-a1ac-6e7b4b920fbf', 1, $1, $2, now() + interval '1 hour', '{pin}')`,
		make([]byte, 65), rnd())
	steps, err := loadUpdates()
	e.ok(err)
	e.ok(migrate(t.Context(), pool, steps[:version-1]))
	e.is(scanOne[int](e, `SELECT max(version) FROM shinkai_migrations`), version)
	return e
}

// A new install and an install updated from every older version have the same schema, and the update loses no row.
func TestMigrateUpdates(t *testing.T) {
	ctx := t.Context()
	fresh := storeEnv{T: t, pool: storePool(t, 2, nil)}
	fresh.ok(Migrate(ctx, fresh.pool))
	want := schemaDump(fresh)
	_, known, err := SchemaVersions(ctx, fresh.pool)
	fresh.ok(err)
	fresh.is(scanOne[int](fresh, `SELECT max(version) FROM shinkai_migrations`), known)

	docs, err := os.ReadFile("../.docs/shinkai_bootstrap.sql")
	fresh.ok(err)
	if string(docs) != bootstrapSQL {
		t.Error(".docs/shinkai_bootstrap.sql must be a copy of pkg/shinkai_bootstrap.sql")
	}

	for from := 1; from < known; from++ {
		e := oldTables(t, from)
		installed, _, err := SchemaVersions(ctx, e.pool)
		e.ok(err)
		e.is(installed, from)
		e.is(e.race(8, func(int) (bool, error) { return true, Migrate(ctx, e.pool) }), 8)
		e.ok(Migrate(ctx, e.pool))
		if got := schemaDump(e); got != want {
			t.Errorf("updated from version %d, the schema is not the one of a new install\nonly updated:\n%s\nonly new:\n%s",
				from, onlyIn(got, want), onlyIn(want, got))
		}
		e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_migrations`), known)
		e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_sessions`), 1)
	}
}

// An update that fails leaves every table as it was, also the steps before the broken one.
func TestMigrateFailedUpdate(t *testing.T) {
	steps, err := loadUpdates()
	if err != nil {
		t.Fatal(err)
	}
	steps = append(steps, `CREATE TABLE shinkai_broken (id integer); ALTER TABLE shinkai_sessions DROP COLUMN methods; SELECT 1/0`)
	for _, from := range []int{1, len(steps)} {
		e := oldTables(t, from)
		before := schemaDump(e)
		err := migrate(t.Context(), e.pool, steps)
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("version %d", len(steps)+1)) {
			t.Fatal("a broken update must be refused and named:", err)
		}
		e.is(schemaDump(e), before)
		e.is(scanOne[int](e, `SELECT max(version) FROM shinkai_migrations`), from)
		e.is(scanOne[string](e, `SELECT methods::text FROM shinkai_sessions`), "{pin}")
	}
}

func TestStoreTx(t *testing.T) {
	e := newStoreEnv(t, 1) // one connection: a hidden second one would hang
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	boom := errors.New("boom")
	insert := func(s Store) error { return s.InsertKey(ctx, KeyRow{ID: 2, Purpose: "otp", Wrapped: "w"}) }
	count := func() int { k, err := e.Keys(ctx); e.ok(err); return len(k) }

	e.is(e.Tx(ctx, func(s Store) error { e.ok(insert(s)); return boom }), boom)
	e.is(count(), 1)
	func() {
		defer func() { e.is(recover(), "p") }()
		_ = e.Tx(ctx, func(s Store) error { e.ok(insert(s)); panic("p") })
	}()
	e.is(count(), 1)
	if e.Tx(ctx, func(s Store) error { e.ok(insert(s)); _ = insert(s); return nil }) == nil {
		t.Fatal("a hidden error was committed")
	}
	e.is(count(), 1)
	// a cancelled request returns the error of fn and gives the connection back
	c2, cancel2 := context.WithCancel(ctx)
	e.is(e.Tx(c2, func(s Store) error { e.ok(insert(s)); cancel2(); return boom }), boom)
	e.is(count(), 1)
	if e.Tx(ctx, func(s Store) error {
		e.ok(insert(s))
		_, _ = s.(*pgxStore).db.Exec(ctx, `SELECT pg_terminate_backend(pg_backend_pid())`)
		return nil
	}) == nil {
		t.Fatal("a dead connection became a success")
	}
	e.is(count(), 1)

	e.sql(`SET default_transaction_isolation = 'serializable'`) // Tx must not depend on the default
	e.ok(e.Tx(ctx, func(s Store) error {
		e.is(s.Tx(ctx, func(Store) error { return nil }), errNestedTx)
		var level string
		e.ok(s.(*pgxStore).db.QueryRow(ctx, `SHOW transaction_isolation`).Scan(&level))
		e.is(level, "read committed")
		e.ok(s.LockKeys(ctx))
		return insert(s)
	}))
	e.is(count(), 2)
	e.is(e.LockKeys(ctx), errNoTx)
	_, err := e.LockLogin(ctx, rnd())
	e.is(err, errNoTx)
	_, err = e.LockAccount(ctx, uuid.New(), nil)
	e.is(err, errNoTx)

	// a whole login on the one connection
	id := e.account()
	ticket := e.newLogin(&id, time.Minute)
	e.ok(e.Tx(ctx, func(s Store) error {
		l, err := s.LockLogin(ctx, ticket)
		e.ok(err)
		a, err := s.LockAccount(ctx, *l.AccountID, nil)
		e.ok(err)
		if ok, err := s.DeleteLogin(ctx, ticket); !ok || err != nil {
			t.Fatal(ok, err)
		}
		_, err = s.TakePlace(ctx, Place{Lookup: rnd(), Lane: "open", TicketHash: ticket, Channel: "email", Purpose: "login",
			Locale: "en", ResendAfter: []time.Duration{time.Minute}, PerDay: 1})
		e.ok(err)
		_, err = s.Count(ctx, "pin", rnd(), CountRule{TriesPerDelay: 1, ResetAfter: time.Hour})
		e.ok(err)
		e.ok(s.TrimSessions(ctx, a.ID, "web", 1))
		_, err = s.PutSession(ctx, testSession(a.ID, 1, rnd()))
		return err
	}))
}

func TestStoreKeys(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	e.ok(e.RewrapKey(ctx, 1, "new"))
	e.is(e.RewrapKey(ctx, 9, "new"), ErrNoRow)
	k, err := e.Keys(ctx)
	e.ok(err)
	e.is(k[0], KeyRow{1, "encrypt", "new"})
	has, err := e.HasAccounts(ctx)
	e.ok(err)
	e.is(has, false)
	e.account()
	has, err = e.HasAccounts(ctx)
	e.ok(err)
	e.is(has, true)
	// 40 first starts: one makes the key
	e.is(e.race(40, func(int) (made bool, err error) {
		err = e.Tx(ctx, func(s Store) error {
			if err := s.LockKeys(ctx); err != nil {
				return err
			}
			k, err := s.Keys(ctx)
			if err != nil || len(k) > 1 {
				return err
			}
			made = true
			return s.InsertKey(ctx, KeyRow{ID: 2, Purpose: "lookup", Wrapped: "w"})
		})
		return made, err
	}), 1)
}

func TestStoreAccounts(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	mail, phone, device := rnd(), rnd(), rnd()
	id := e.account(NewIdentifier{"email", mail, true}, NewIdentifier{"phone", phone, false})

	_, err := e.AccountByIdentifier(ctx, "phone", phone, device)
	e.is(err, ErrNoRow) // not verified
	_, err = e.AccountByIdentifier(ctx, "phone", mail, device)
	e.is(err, ErrNoRow) // the value of another field
	_, err = e.AccountByID(ctx, uuid.New(), device)
	e.is(err, ErrNoRow)
	get := func() *Account {
		t.Helper()
		a, err := e.AccountByIdentifier(ctx, "email", mail, device)
		e.ok(err)
		return a
	}
	a := get()
	if a.ID != id || a.Status != "active" || *a.PasswordHash != "hash" || a.PINHash != nil || a.LoginVersion != 1 || a.Locale != "id" ||
		a.FirstLoginAt != nil || len(a.Verified) != 1 || !bytes.Equal(a.Verified["email"], mail) || len(a.Factors) != 0 || a.KnownDevice {
		t.Fatalf("%+v", a)
	}
	data, err := e.Identity(ctx, id)
	e.ok(err)
	e.is(data["email"], "sealed")
	_, err = e.Identity(ctx, uuid.New())
	e.is(err, ErrNoRow)

	e.ok(e.VerifyIdentifier(ctx, id, "phone"))
	a = get()
	e.is(a.LoginVersion, 2)
	e.is(len(a.Verified), 2)
	e.is(e.VerifyIdentifier(ctx, id, "username"), ErrNoRow)
	e.is(e.VerifyIdentifier(ctx, uuid.New(), "email"), ErrNoRow)
	other := e.account(NewIdentifier{"email", mail, false})
	e.is(e.VerifyIdentifier(ctx, other, "email"), ErrTaken)
	e.is(e.InsertAccount(ctx, NewAccount{ID: uuid.New(), KeyID: 1, Identifiers: []NewIdentifier{{"email", mail, true}}}), ErrTaken)
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_accounts`), 2) // nothing half finished
	e.is(scanOne[int](e, `SELECT login_version FROM shinkai_accounts WHERE id = $1`, other), 1)

	// 40 accounts want to prove one value
	shared, ids := rnd(), make([]uuid.UUID, 40)
	for i := range ids {
		ids[i] = e.account(NewIdentifier{"email", shared, false})
	}
	e.is(e.race(40, func(i int) (bool, error) {
		err := e.VerifyIdentifier(ctx, ids[i], "email")
		if errors.Is(err, ErrTaken) {
			return false, nil
		}
		return err == nil, err
	}), 1)

	e.ok(e.Rehash(ctx, id, "wrong", "x", 1))
	e.is(*get().PasswordHash, "hash")
	e.ok(e.InsertKey(ctx, KeyRow{ID: 2, Purpose: "encrypt", Wrapped: "w"}))
	pin := "pin"
	e.ok(e.SetPIN(ctx, id, &pin, 1))
	a = get()
	e.is(*a.PINHash, "pin")
	e.is(a.LoginVersion, 3)
	e.ok(e.Rehash(ctx, id, "hash", "better", 2))
	e.is(*get().PasswordHash, "better")
	e.is(get().LoginVersion, 3)
	key := func() int { return scanOne[int](e, `SELECT key_id FROM shinkai_accounts WHERE id = $1`, id) }
	e.is(key(), 1) // the PIN still needs key 1
	e.ok(e.SetPIN(ctx, id, nil, 0))
	e.is(get().PINHash, (*string)(nil))
	e.is(get().LoginVersion, 4)
	e.ok(e.Rehash(ctx, id, "better", "best", 2))
	e.is(key(), 2)
	e.is(e.SetPIN(ctx, uuid.New(), &pin, 1), ErrNoRow)

	until := time.Now().Add(time.Hour)
	e.ok(e.SetLocked(ctx, id, &until, "pin"))
	e.is(scanOne[string](e, `SELECT lock_reason FROM shinkai_accounts WHERE locked_until > now()`), "pin")
	e.is(get().Status, "active") // only for display
	sooner := time.Now().Add(time.Minute)
	e.ok(e.SetLocked(ctx, id, &sooner, "mfa_authenticator"))
	e.ok(e.SetLocked(ctx, id, nil, "mfa_authenticator"))
	e.is(scanOne[string](e, `SELECT lock_reason FROM shinkai_accounts WHERE locked_until > now()`), "pin") // the longer block stays
	e.ok(e.SetLocked(ctx, id, nil, "identifier_password", "pin"))
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_accounts WHERE locked_until IS NOT NULL OR lock_reason IS NOT NULL`), 0)

	e.ok(e.NoteLogin(ctx, id, true))
	first := *get().FirstLoginAt
	e.ok(e.NoteLogin(ctx, id, false))
	a = get()
	e.is(a.FirstLoginAt.Equal(first), true)
	e.is(a.GraceLogins, 1)
	e.is(e.NoteLogin(ctx, uuid.New(), false), ErrNoRow)

	devices := func() int { d, err := e.Devices(ctx, id); e.ok(err); return len(d) }
	e.ok(e.TouchDevice(ctx, id, device))
	e.is(get().KnownDevice, true)
	e.is(devices(), 1)
	e.sql(`UPDATE shinkai_devices SET last_login_at = now() - interval '90 days 1 second'`)
	e.is(get().KnownDevice, false)
	e.is(devices(), 0)
	e.ok(e.TouchDevice(ctx, id, device))
	e.is(get().KnownDevice, true)
	e.ok(e.ForgetDevices(ctx, id))
	e.is(get().KnownDevice, false)

	e.sql(`UPDATE shinkai_accounts SET status = 'suspended', status_until = now() + interval '1 hour' WHERE id = $1`, id)
	e.is(get().Status, "suspended")
	e.sql(`UPDATE shinkai_accounts SET status_until = now() - interval '1 second' WHERE id = $1`, id)
	e.is(get().Status, "active")

	v := get()
	e.ok(e.EndSessions(ctx, id))
	e.is(get().SessionVersion, v.SessionVersion+1)
	e.is(get().LoginVersion, v.LoginVersion+1)
	e.is(e.EndSessions(ctx, uuid.New()), ErrNoRow)
}

// Whoever waited for the lock must see what the other transaction did, also in the other tables.
func TestStoreLockAccountIsFresh(t *testing.T) {
	e, ctx := newStoreEnv(t, 5), t.Context()
	id, f := e.account(), uuid.New()
	secret, key := "s", int64(1)
	e.ok(e.InsertFactor(ctx, Factor{ID: f, AccountID: id, Kind: "totp", Secret: &secret, KeyID: &key}))
	locked, done := make(chan struct{}), make(chan *Account)
	go func() {
		<-locked
		_ = e.Tx(ctx, func(s Store) error {
			a, _ := s.LockAccount(ctx, id, nil)
			done <- a
			return nil
		})
	}()
	e.ok(e.Tx(ctx, func(s Store) error {
		_, err := s.LockAccount(ctx, id, nil)
		e.ok(err)
		close(locked)
		waitForLock(e)
		ok, err := s.ActivateFactor(ctx, f, 1)
		e.is(ok, true)
		return err
	}))
	a := <-done
	if a == nil || a.LoginVersion != 2 || !slices.Equal(a.Factors, []string{"totp"}) {
		t.Fatalf("%+v", a)
	}
}

// waitForLock returns when another connection of this test waits for a lock.
func waitForLock(e storeEnv) {
	e.Helper()
	for range 200 {
		if scanOne[bool](e, `SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_locks r USING (pid)
WHERE NOT l.granted AND r.granted AND r.relation = 'shinkai_accounts'::regclass OR NOT l.granted AND r.relation = 'shinkai_logins'::regclass)`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.Error("nobody waited")
}

func TestStoreCount(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	rule := CountRule{TriesPerDelay: 3, Delays: []time.Duration{time.Minute, time.Hour}, FinalWait: 24 * time.Hour, ResetAfter: 100 * time.Hour}
	h := rnd()
	count := func(kind string, r CountRule) Counted {
		t.Helper()
		c, err := e.Count(ctx, kind, h, r)
		e.ok(err)
		return c
	}
	endBlock := func() { e.sql(`UPDATE shinkai_attempts SET banned_until = now() - interval '1 second'`) }
	for round, want := range []time.Duration{time.Minute, time.Hour, 24 * time.Hour, 24 * time.Hour} {
		e.is(count("pw", rule), Counted{OK: true, Tries: round*3 + 1})
		e.is(count("pw", rule), Counted{OK: true, Tries: round*3 + 2})
		e.is(count("pw", rule), Counted{OK: true, Tries: round*3 + 3, BlockedFor: want})
		c := count("pw", rule)
		if c.OK || c.Tries != round*3+3 || c.Forever || !near(c.BlockedFor, want) {
			t.Fatalf("%+v", c)
		}
		e.is(count("other", rule).OK, true) // each kind its own
		e.ok(e.ClearCounts(ctx, []string{"other"}, [][]byte{h}))
		endBlock()
	}
	e.sql(`UPDATE shinkai_attempts SET updated_at = now() - interval '101 hours'`)
	e.is(count("pw", rule), Counted{OK: true, Tries: 1})

	// forever
	lock := CountRule{TriesPerDelay: 1, Delays: []time.Duration{0, time.Minute}, ResetAfter: time.Hour}
	e.is(count("lock", lock), Counted{OK: true, Tries: 1}) // a delay of 0 is no block
	e.is(count("lock", lock), Counted{OK: true, Tries: 2, BlockedFor: time.Minute})
	endBlock()
	e.is(count("lock", lock), Counted{OK: true, Tries: 3, Forever: true})
	e.sql(`UPDATE shinkai_attempts SET updated_at = now() - interval '9 years'`)
	e.is(count("lock", lock), Counted{Tries: 3, Forever: true})
	e.is(count("nodelays", CountRule{TriesPerDelay: 1, ResetAfter: time.Hour}).Forever, true)

	// lock_after: from that many tries in a row the block is for ever, whatever the delays say
	after := CountRule{TriesPerDelay: 2, Delays: []time.Duration{time.Minute}, FinalWait: time.Hour, ResetAfter: 100 * time.Hour, LockAfter: 5}
	e.is(count("after", after), Counted{OK: true, Tries: 1})
	e.is(count("after", after), Counted{OK: true, Tries: 2, BlockedFor: time.Minute})
	e.ok(e.CountBlocked(ctx, "after", h, after.LockAfter)) // a try that was checked during the block
	e.is(count("after", after).Forever, false)
	endBlock()
	e.is(count("after", after), Counted{OK: true, Tries: 4, BlockedFor: time.Hour})
	e.ok(e.CountBlocked(ctx, "after", h, after.LockAfter))
	e.is(count("after", after), Counted{Tries: 5, Forever: true})
	e.ok(e.ClearCounts(ctx, []string{"after"}, [][]byte{h}))
	for i := 1; i < 5; i++ {
		e.is(count("after", after).Forever, false)
		endBlock()
	}
	e.is(count("after", after), Counted{OK: true, Tries: 5, Forever: true})

	// the number can't overflow, and keeps blocking
	for _, tries := range []int{1999999999, 2147483647} {
		e.sql(`UPDATE shinkai_attempts SET tries = $1, banned_until = NULL, updated_at = now() WHERE kind = 'pw'`, tries)
		blocks := 0
		for range 9 {
			c := count("pw", rule)
			e.is(c.OK, true)
			if c.BlockedFor == 24*time.Hour {
				blocks++
				endBlock()
			}
		}
		e.is(blocks, 3)
	}

	// 40 at once: only as many as the rule allows
	h = rnd()
	e.is(e.race(40, func(int) (bool, error) {
		c, err := e.Count(ctx, "pw", h, rule)
		return c.OK, err
	}), 3)

	// giving back
	tries := func() int { return scanOne[int](e, `SELECT tries FROM shinkai_attempts WHERE lookup_hash = $1`, h) }
	e.ok(e.TakeBack(ctx, "pw", h, 2)) // not the try that started the block
	e.is(tries(), 2)
	e.is(count("pw", rule).OK, false)
	e.sql(`UPDATE shinkai_attempts SET tries = 3`)
	e.ok(e.TakeBack(ctx, "pw", h, 3)) // its own block
	e.is(count("pw", rule), Counted{OK: true, Tries: 3, BlockedFor: time.Minute})
	e.sql(`UPDATE shinkai_attempts SET tries = 0`)
	e.ok(e.TakeBack(ctx, "pw", h, 3))
	e.is(tries(), 0)

	e.sql(`DELETE FROM shinkai_attempts`)
	h2 := rnd()
	for _, k := range []string{"a", "b", "c"} {
		for _, x := range [][]byte{h, h2} {
			_, err := e.Count(ctx, k, x, rule)
			e.ok(err)
		}
	}
	e.ok(e.ClearCounts(ctx, []string{"a", "b"}, [][]byte{h, rnd()}))
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_attempts`), 4)
}

func TestStoreLogins(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	id := e.account()
	full := LoginRow{TicketHash: rnd(), AccountID: &id, LoginVersion: 7, FirstMethod: "email_otp", Done: []string{"email_otp"}, OIDCJoined: true,
		DeviceType: "mobile", DeviceKey: make([]byte, 65), Challenge: []byte{1}, Lookup: rnd(), Channel: "email", Locale: "id"}
	e.ok(e.InsertLogin(ctx, full, time.Minute))
	l, err := e.Login(ctx, full.TicketHash)
	e.ok(err)
	if *l.AccountID != id || l.LoginVersion != 7 || l.FirstMethod != "email_otp" || !slices.Equal(l.Done, full.Done) || !l.OIDCJoined ||
		l.DeviceType != "mobile" || len(l.DeviceKey) != 65 || len(l.Challenge) != 1 || !bytes.Equal(l.Lookup, full.Lookup) ||
		l.Channel != "email" || l.Locale != "id" || l.SetupFactor != nil {
		t.Fatalf("%+v", l)
	}
	anon := e.newLogin(nil, 5*time.Hour)
	l, err = e.Login(ctx, anon)
	e.ok(err)
	e.is(l.LoginVersion, 0)
	e.is(l.AccountID, (*uuid.UUID)(nil))
	e.is(scanOne[bool](e, `SELECT login_version IS NULL AND expires_at = created_at + interval '1 hour' FROM shinkai_logins WHERE ticket_hash = $1`, anon), true)
	_, err = e.Login(ctx, rnd())
	e.is(err, ErrNoRow)

	advance := func(old, new []byte, step string, a uuid.UUID) bool {
		t.Helper()
		ok, err := e.AdvanceLogin(ctx, old, new, step, a, 9, 15*time.Minute)
		e.ok(err)
		return ok
	}
	e.is(advance(full.TicketHash, rnd(), "email_otp", id), false)    // done already
	e.is(advance(full.TicketHash, rnd(), "pin", e.account()), false) // somebody else's step
	next := rnd()
	e.is(advance(full.TicketHash, next, "pin", id), true)
	e.is(advance(full.TicketHash, rnd(), "mfa", id), false) // the old ticket is dead
	l, err = e.Login(ctx, next)
	e.ok(err)
	if !slices.Equal(l.Done, []string{"email_otp", "pin"}) || l.LoginVersion != 9 || l.Challenge != nil {
		t.Fatalf("%+v", l)
	}
	e.sql(`UPDATE shinkai_logins SET created_at = now() - interval '59 minutes' WHERE ticket_hash = $1`, next)
	last := rnd()
	e.is(advance(next, last, "x", id), true)
	e.is(scanOne[bool](e, `SELECT expires_at <= now() + interval '1 minute' FROM shinkai_logins WHERE ticket_hash = $1`, last), true)

	// an expired login does nothing
	e.sql(`UPDATE shinkai_logins SET expires_at = now() WHERE ticket_hash = $1`, last)
	e.is(advance(last, rnd(), "y", id), false)
	gone, err := e.DeleteLogin(ctx, last)
	e.ok(err)
	e.is(gone, false)
	_, err = e.Login(ctx, last)
	e.is(err, ErrNoRow)
	e.is(e.Tx(ctx, func(s Store) error { _, err := s.LockLogin(ctx, last); return err }), ErrNoRow)
	e.is(e.SetSetupFactor(ctx, last, uuid.New()), ErrNoRow)
	e.is(e.StartCode(ctx, last, rnd(), rnd(), time.Now(), "email", "en"), ErrNoRow)

	// races, also through the lock
	e.is(e.race(40, func(int) (bool, error) { return e.AdvanceLogin(ctx, anon, rnd(), "a", id, 1, time.Minute) }), 1)
	for _, locked := range []bool{false, true} {
		ticket := e.newLogin(&id, time.Minute)
		e.is(e.race(40, func(int) (won bool, err error) {
			if !locked {
				return e.DeleteLogin(ctx, ticket)
			}
			err = e.Tx(ctx, func(s Store) error {
				if _, err := s.LockLogin(ctx, ticket); err != nil {
					return err
				}
				won, err = s.DeleteLogin(ctx, ticket)
				return err
			})
			if errors.Is(err, ErrNoRow) {
				err = nil
			}
			return won, err
		}), 1)
	}

	// expires while somebody waits for the lock, and the other one changes nothing
	ticket := e.newLogin(&id, 700*time.Millisecond)
	got := make(chan error)
	e.ok(e.Tx(ctx, func(s Store) error {
		_, err := s.LockLogin(ctx, ticket)
		e.ok(err)
		go func() { got <- e.Tx(ctx, func(s Store) error { _, err := s.LockLogin(ctx, ticket); return err }) }()
		waitForLock(e)
		time.Sleep(time.Second)
		return nil
	}))
	e.is(<-got, ErrNoRow)
}

func testSession(account uuid.UUID, places int, key []byte) NewSession {
	return NewSession{AccountID: account, DeviceType: "web", Places: places, ID: uuid.New(), SessionVersion: 1,
		DeviceKey: append(make([]byte, 33), key...), AccessHash: rnd(), RefreshHash: rnd(), AccessTTL: time.Hour, MaxAge: 168 * time.Hour,
		AAL: 2, Methods: []string{"identifier_password", "pin"}, EmailProved: true}
}

func TestStoreSessions(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	id := e.account()
	put := func(s NewSession) SessionRow {
		t.Helper()
		var r SessionRow
		e.ok(e.Tx(ctx, func(st Store) (err error) {
			if _, err = st.LockAccount(ctx, s.AccountID, nil); err != nil {
				return err
			}
			if err = st.TrimSessions(ctx, s.AccountID, s.DeviceType, s.Places); err == nil {
				r, err = st.PutSession(ctx, s)
			}
			return err
		}))
		return r
	}
	alive := func(s NewSession) bool {
		t.Helper()
		_, err := e.SessionByAccess(ctx, s.AccessHash, 2, 1)
		if err != nil && !errors.Is(err, ErrNoRow) {
			t.Fatal(err)
		}
		return err == nil
	}
	a, b, c := testSession(id, 2, rnd()), testSession(id, 2, rnd()), testSession(id, 2, rnd())
	r := put(a)
	got, err := e.SessionByAccess(ctx, a.AccessHash, 1, 0)
	e.ok(err)
	if got.ID != a.ID || got.AccountID != id || got.DeviceType != "web" || got.AAL != 2 || !slices.Equal(got.Methods, a.Methods) ||
		!got.MFAProvedAt.Equal(r.CreatedAt) || !got.ExpiresAt.Equal(r.Now.Add(time.Hour)) || !got.ExpiresAt.Equal(r.ExpiresAt) || got.Now.Before(r.Now) {
		t.Fatalf("%+v", got)
	}
	_, err = e.SessionByAccess(ctx, a.AccessHash, 0, 5)
	e.is(err, ErrNoRow) // a lower limit works at once
	_, err = e.SessionByAccess(ctx, nil, 9, 9)
	e.is(err, ErrNoRow)

	put(b)
	put(c) // replaces a, the oldest
	e.is(alive(a), false)
	e.is(alive(b), true)
	b2 := testSession(id, 2, b.DeviceKey[33:])
	put(b2) // the same device takes its own place
	e.is(alive(b), false)
	e.is(alive(c), true)
	e.ok(e.EndSession(ctx, b2.AccessHash))
	e.ok(e.EndSession(ctx, b2.AccessHash))
	e.is(alive(b2), false)
	d := testSession(id, 2, rnd())
	put(d) // the signed-out place goes first, although c is older
	e.is(alive(c), true)
	mobile := testSession(id, 1, rnd())
	mobile.DeviceType = "mobile"
	mobile.AccessTTL = 500 * time.Hour
	r = put(mobile)
	e.is(r.ExpiresAt.Sub(r.Now), mobile.MaxAge) // never longer than the whole session
	e.is(alive(d), true)

	for _, change := range []string{
		`UPDATE shinkai_accounts SET status = 'suspended'`,
		`UPDATE shinkai_accounts SET session_version = 2`,
		`UPDATE shinkai_sessions SET expires_at = now()`,
	} {
		var before NewSession
		e.sql(`UPDATE shinkai_accounts SET status = 'active', session_version = 1`)
		before = testSession(id, 2, rnd())
		put(before)
		e.is(alive(before), true)
		e.sql(change)
		e.is(alive(before), false)
	}
	e.sql(`UPDATE shinkai_accounts SET session_version = 1`)
	last := testSession(id, 2, rnd())
	put(last)
	e.ok(e.EndSessions(ctx, id))
	e.is(alive(last), false)

	e.race(40, func(int) (bool, error) { put(testSession(id, 2, rnd())); return true, nil })
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_sessions WHERE device_type = 'web'`), 2)
	put(testSession(id, 1, rnd()))
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_sessions WHERE device_type = 'web'`), 1)
}

func (e storeEnv) place(lane string, ticket []byte, known bool) Place {
	p := Place{Lookup: rnd(), Lane: lane, TicketHash: ticket, Channel: "email", Purpose: "login", Locale: "en",
		ResendAfter: []time.Duration{70 * time.Second, 2 * time.Minute, time.Hour}, PerDay: 4}
	if known {
		address, key := "sealed", int64(1)
		p.Address, p.KeyID = &address, &key
	}
	return p
}

func TestStorePlaces(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	take := func(p Place) Placed {
		t.Helper()
		r, err := e.TakePlace(ctx, p)
		e.ok(err)
		return r
	}
	shift := func(d string) {
		e.sql(`UPDATE shinkai_otp SET requested_at = requested_at - $1::text::interval, resend_at = resend_at - $1::text::interval,
			next_at = next_at - $1::text::interval, day_start = day_start - $1::text::interval`, d)
	}
	for _, known := range []bool{true, false} { // the same answers for an unknown address
		p := e.place("open", rnd(), known)
		r := take(p)
		if !r.OK || r.ResendAfter != 70 || r.At.IsZero() || r.At.Nanosecond()%1000 != 0 {
			t.Fatalf("%+v", r)
		}
		shift("68 seconds")
		r = take(p)
		if r.OK || r.ResendAfter < 1 || r.ResendAfter > 2 {
			t.Fatalf("%+v", r)
		}
		shift("2 seconds")
		e.is(take(p).ResendAfter, 120)
		shift("2 minutes")
		e.is(take(p).ResendAfter, 3600)
		shift("1 hour")
		r = take(p) // the 4th and last of the day: the next day counts, not resend_after
		day := 86400 - 70 - 120 - 3600
		if !r.OK || r.ResendAfter > day || r.ResendAfter < day-5 {
			t.Fatalf("%+v", r)
		}
		shift("1 hour")
		r = take(p)
		if r.OK || r.ResendAfter > day-3600 || r.ResendAfter < day-3605 {
			t.Fatalf("%+v", r)
		}
		shift("1 day")
		e.is(take(p).ResendAfter, 70)
		want := "waiting"
		if !known {
			want = "skipped"
		}
		e.is(scanOne[string](e, `SELECT status FROM shinkai_otp WHERE lookup_hash = $1`, p.Lookup), want)
	}

	// a correct code starts the waits again, only in proven
	for _, lane := range []string{"open", "proven"} {
		p := e.place(lane, rnd(), true)
		take(p)
		shift("70 seconds")
		take(p)
		shift("80 seconds")
		e.ok(e.ResetPlace(ctx, p.Lookup, 70*time.Second))
		r := take(p)
		e.is(r.OK, lane == "proven")
		if r.OK {
			e.is(r.ResendAfter, 70)
		}
	}

	for _, known := range []bool{true, false} {
		p := e.place("open", rnd(), known)
		e.is(e.race(500, func(int) (bool, error) { r, err := e.TakePlace(ctx, p); return r.OK, err }), 1)
		e.is(scanOne[int](e, `SELECT day_sends FROM shinkai_otp WHERE lookup_hash = $1`, p.Lookup), 1)
	}
}

// ask is what the messenger does: place and code in one transaction.
func (e storeEnv) ask(p Place, salt []byte) (r Placed) {
	e.Helper()
	e.ok(e.Tx(e.Context(), func(s Store) (err error) {
		if _, err = s.LockLogin(e.Context(), p.TicketHash); err != nil {
			return err
		}
		if r, err = s.TakePlace(e.Context(), p); err != nil || !r.OK {
			return err
		}
		return s.StartCode(e.Context(), p.TicketHash, p.Lookup, salt, r.At, p.Channel, p.Locale)
	}))
	return r
}

func TestStoreCodes(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	ticket, salt := e.newLogin(nil, time.Hour), rnd()
	p := e.place("open", ticket, true)
	_, err := e.CountCode(ctx, ticket, time.Minute, 5)
	e.is(err, ErrNoRow) // no code yet
	r := e.ask(p, salt)
	var seen sync.Map
	e.is(e.race(40, func(int) (bool, error) {
		c, err := e.CountCode(ctx, ticket, time.Minute, 5)
		if errors.Is(err, ErrNoRow) {
			return false, nil
		}
		if err == nil {
			if _, twice := seen.LoadOrStore(c.Tries, 1); twice || !bytes.Equal(c.Salt, salt) || !c.At.Equal(r.At) || !bytes.Equal(c.Lookup, p.Lookup) {
				t.Errorf("%+v", c)
			}
		}
		return err == nil, err
	}), 5)
	e.sql(`UPDATE shinkai_logins SET code_tries = 0`)
	_, err = e.CountCode(ctx, ticket, time.Microsecond, 5)
	e.is(err, ErrNoRow) // too old
	_, err = e.CountCode(ctx, ticket, time.Minute, 5)
	e.ok(err)
	e.ok(e.EndCode(ctx, ticket))
	_, err = e.CountCode(ctx, ticket, time.Minute, 5)
	e.is(err, ErrNoRow)
	e.ok(e.StartCode(ctx, ticket, p.Lookup, salt, r.At, "email", "en"))
	next := rnd()
	id := e.account()
	ok, err := e.AdvanceLogin(ctx, ticket, next, "email_otp", id, 1, time.Minute)
	e.ok(err)
	e.is(ok, true)
	_, err = e.CountCode(ctx, next, time.Minute, 5)
	e.is(err, ErrNoRow) // used up by the step
}

func TestStoreClaimCode(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	claim := func() *OTPJob {
		t.Helper()
		j, err := e.ClaimCode(ctx, time.Minute, 10*time.Minute)
		if errors.Is(err, ErrNoRow) {
			return nil
		}
		e.ok(err)
		return j
	}
	type row struct {
		Status    string
		Tries     int
		LastError *string
	}
	state := func(p Place) (r row) {
		t.Helper()
		e.ok(e.pool.QueryRow(ctx, `SELECT status, send_tries, last_error FROM shinkai_otp WHERE lookup_hash = $1`, p.Lookup).Scan(&r.Status, &r.Tries, &r.LastError))
		return r
	}
	lapse := func() { e.sql(`UPDATE shinkai_otp SET next_at = now() - interval '1 second' WHERE status = 'sending'`) }

	e.is(claim(), (*OTPJob)(nil))
	e.ask(e.place("open", e.newLogin(nil, time.Hour), false), rnd())
	e.is(claim(), (*OTPJob)(nil)) // unknown address

	// first in, first out, each by one worker
	var want [][]byte
	for range 40 {
		p := e.place("open", e.newLogin(nil, time.Hour), true)
		e.ask(p, rnd())
		want = append(want, p.Lookup)
	}
	for i := range 3 {
		e.is(bytes.Equal(claim().Lookup, want[i]), true)
	}
	var seen sync.Map
	e.is(e.race(40, func(int) (bool, error) {
		j, err := e.ClaimCode(ctx, time.Minute, 10*time.Minute)
		if errors.Is(err, ErrNoRow) {
			return false, nil
		}
		if err == nil {
			if _, twice := seen.LoadOrStore(string(j.Lookup), 1); twice {
				t.Error("claimed twice")
			}
		}
		return err == nil, err
	}), 37)
	e.sql(`DELETE FROM shinkai_otp`)

	account := e.account()
	ticket, salt := e.newLogin(&account, time.Hour), rnd()
	p := e.place("proven", ticket, true)
	p.AccountID = &account
	r := e.ask(p, salt)
	j := claim()
	if !bytes.Equal(j.Lookup, p.Lookup) || j.Lane != "proven" || !bytes.Equal(j.TicketHash, ticket) || j.Channel != "email" || j.Purpose != "login" ||
		j.Address != "sealed" || j.Locale != "en" || *j.AccountID != account || j.SendTries != 1 || !j.RequestedAt.Equal(r.At) ||
		!bytes.Equal(j.Salt, salt) || !j.CodeAt.Equal(r.At) {
		t.Fatalf("%+v", j)
	}
	e.is(claim(), (*OTPJob)(nil))
	// try again
	e.ok(e.FinishCode(ctx, *j, "waiting", "timeout", 0))
	e.is(*state(p).LastError, "timeout")
	j2 := claim()
	e.is(j2.SendTries, 2)
	e.ok(e.FinishCode(ctx, *j2, "waiting", "", 0)) // put back, nothing was tried
	e.is(state(p), row{Status: "waiting", Tries: 1})
	j2 = claim()
	e.is(j2.SendTries, 2)
	e.ok(e.FinishCode(ctx, *j2, "waiting", "", time.Hour))
	e.is(claim(), (*OTPJob)(nil))
	e.sql(`UPDATE shinkai_otp SET next_at = now()`)
	j2 = claim()
	// another worker takes over; the late one changes nothing
	lapse()
	j3 := claim()
	e.is(j3.SendTries, 3)
	e.ok(e.FinishCode(ctx, *j2, "sent", "", 0))
	e.is(state(p).Status, "sending")
	// a newer request took the place
	e.sql(`UPDATE shinkai_otp SET resend_at = now()`)
	salt2 := rnd()
	e.is(e.ask(p, salt2).OK, true)
	e.ok(e.FinishCode(ctx, *j3, "sent", "", 0))
	e.is(state(p), row{Status: "waiting"})
	j4 := claim()
	e.is(bytes.Equal(j4.Salt, salt2), true)
	e.ok(e.FinishCode(ctx, *j4, "sent", "", 0))
	e.is(state(p), row{Status: "sent", Tries: 1})
	e.is(claim(), (*OTPJob)(nil))

	// the login has another code now, or is gone: no salt
	e.sql(`UPDATE shinkai_otp SET status = 'waiting', next_at = now()`)
	e.sql(`UPDATE shinkai_logins SET code_at = code_at + interval '1 microsecond' WHERE ticket_hash = $1`, ticket)
	j = claim()
	e.is(len(j.Salt), 0)
	e.is(j.CodeAt.IsZero(), true)
	lapse()
	e.sql(`DELETE FROM shinkai_logins`)
	e.is(len(claim().Salt), 0)

	// too old, with a younger one behind it
	lapse()
	e.sql(`UPDATE shinkai_otp SET requested_at = now() - interval '11 minutes'`)
	young := e.place("open", e.newLogin(nil, time.Hour), true)
	e.ask(young, rnd())
	e.is(bytes.Equal(claim().Lookup, young.Lookup), true)
	e.is(state(p).Status, "failed")
}

// Claims while new requests arrive: a job without salt is only right if its request was replaced.
func TestStoreClaimDuringRequests(t *testing.T) {
	e, ctx := newStoreEnv(t, 12), t.Context()
	p := e.place("open", e.newLogin(nil, time.Hour), true)
	p.ResendAfter, p.PerDay = []time.Duration{0}, 30000
	stop := make(chan struct{})
	var wg sync.WaitGroup
	claimed := atomic.Int64{}
	for range 6 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				j, err := e.ClaimCode(ctx, time.Minute, time.Hour)
				if errors.Is(err, ErrNoRow) {
					continue
				} else if err != nil {
					t.Error(err)
					return
				}
				claimed.Add(1)
				var current bool
				if err := e.pool.QueryRow(ctx, `SELECT code_at = $1 FROM shinkai_logins`, j.RequestedAt).Scan(&current); err != nil {
					t.Error(err)
				} else if j.Salt == nil && current {
					t.Error("a living request got no salt")
				}
			}
		})
	}
	for range 500 {
		e.ask(p, rnd())
	}
	close(stop)
	wg.Wait()
	if claimed.Load() < 20 {
		t.Fatal("too few claims to say anything:", claimed.Load())
	}
}

func TestStoreNotices(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	id := e.account()
	n := NoticeEvent{Lookup: rnd(), Name: "mfa_added", AccountID: id, Address: "sealed", KeyID: 1, Locale: "en", Detail: "web",
		RepeatAfter: time.Hour, PerDay: 2}
	queue := func() { t.Helper(); e.ok(e.QueueNotice(ctx, n)) }
	claim := func() *NoticeJob {
		t.Helper()
		j, err := e.ClaimNotice(ctx, time.Minute)
		if errors.Is(err, ErrNoRow) {
			return nil
		}
		e.ok(err)
		return j
	}
	type row struct {
		Status string
		Events int
		Wait   time.Duration
	}
	state := func() (r row) {
		t.Helper()
		e.ok(e.pool.QueryRow(ctx, `SELECT status, events, next_at - clock_timestamp() FROM shinkai_notices`).Scan(&r.Status, &r.Events, &r.Wait))
		return r
	}
	shift := func(d string) {
		e.sql(`UPDATE shinkai_notices SET next_at = next_at - $1::text::interval, first_at = first_at - $1::text::interval,
			last_sent_at = last_sent_at - $1::text::interval, day_start = day_start - $1::text::interval`, d)
	}
	e.race(30, func(int) (bool, error) { return true, e.QueueNotice(ctx, n) })
	var j *NoticeJob
	var mu sync.Mutex
	e.is(e.race(40, func(int) (bool, error) {
		x, err := e.ClaimNotice(ctx, time.Minute)
		if errors.Is(err, ErrNoRow) {
			return false, nil
		}
		mu.Lock()
		defer mu.Unlock()
		j = x
		return err == nil, err
	}), 1)
	if !bytes.Equal(j.Lookup, n.Lookup) || j.Name != n.Name || j.AccountID != id || j.Address != "sealed" || j.Locale != "en" || j.Detail != "web" ||
		j.Events != 30 || j.SendTries != 1 {
		t.Fatalf("%+v", j)
	}
	queue() // during sending: stays for the next mail
	e.ok(e.SentNotice(ctx, *j, n.RepeatAfter, n.PerDay))
	s := state()
	if s.Status != "waiting" || s.Events != 1 || !near(s.Wait, time.Hour) {
		t.Fatalf("%+v", s)
	}
	e.ok(e.SentNotice(ctx, *j, n.RepeatAfter, n.PerDay)) // twice changes nothing
	e.is(state().Events, 1)
	e.is(claim(), (*NoticeJob)(nil))
	shift("1 hour")
	j = claim()
	e.ok(e.RetryNotice(ctx, *j, 0, false, "timeout"))
	late := j
	j = claim()
	e.is(j.SendTries, 2)
	e.ok(e.SentNotice(ctx, *late, n.RepeatAfter, n.PerDay)) // a late worker
	e.ok(e.RetryNotice(ctx, *late, 0, true, "refused"))
	e.is(state().Status, "sending")
	e.ok(e.SentNotice(ctx, *j, n.RepeatAfter, n.PerDay))
	s = state()
	if s.Status != "sent" || s.Events != 0 || !near(s.Wait, 23*time.Hour) { // the day is full
		t.Fatalf("%+v", s)
	}
	e.sql(`UPDATE shinkai_notices SET status = 'waiting', next_at = now()`)
	e.is(claim(), (*NoticeJob)(nil)) // nothing to say
	e.sql(`UPDATE shinkai_notices SET status = 'sent'`)
	queue()
	if s = state(); s.Status != "waiting" || !near(s.Wait, 23*time.Hour) {
		t.Fatalf("%+v", s)
	}

	// at the end of the day, repeat_after still counts
	e.sql(`UPDATE shinkai_notices SET status = 'sent', events = 0, last_sent_at = now(), day_start = now() - interval '23 hours 59 minutes'`)
	queue()
	if s = state(); !near(s.Wait, time.Hour) {
		t.Fatalf("%+v", s)
	}
	// one mail a day, also when the day starts with this mail
	e.sql(`UPDATE shinkai_notices SET next_at = now(), day_start = now() - interval '25 hours'`)
	e.ok(e.SentNotice(ctx, *claim(), n.RepeatAfter, 1))
	if s = state(); !near(s.Wait, 24*time.Hour) {
		t.Fatalf("%+v", s)
	}

	// failed: nothing is sent until a new event, which gets the full time again
	e.sql(`DELETE FROM shinkai_notices`)
	queue()
	shift("80 hours")
	e.ok(e.RetryNotice(ctx, *claim(), 0, true, "refused"))
	e.is(state().Status, "failed")
	e.is(claim(), (*NoticeJob)(nil))
	queue()
	j = claim()
	e.is(j.Events, 2)
	e.is(time.Since(j.FirstAt) < time.Minute, true)
	queue() // arrives during the last try
	e.ok(e.RetryNotice(ctx, *j, 0, true, "refused"))
	e.is(claim().Events, 3)

	stop := errors.New("stop")
	e.is(e.Tx(ctx, func(s Store) error { n.Name = "pin_added"; e.ok(s.QueueNotice(ctx, n)); return stop }), stop)
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_notices`), 1)
}

func TestStoreFactors(t *testing.T) {
	e, ctx := newStoreEnv(t, 40), t.Context()
	id, f := e.account(), uuid.New()
	secret, key := "sealed", int64(1)
	version := func() int { return scanOne[int](e, `SELECT login_version FROM shinkai_accounts WHERE id = $1`, id) }
	e.ok(e.InsertFactor(ctx, Factor{ID: f, AccountID: id, Kind: "totp", Status: "pending", Secret: &secret, KeyID: &key, Params: []byte(`{"digits":6}`)}))
	ticket := e.newLogin(&id, time.Hour)
	e.ok(e.SetSetupFactor(ctx, ticket, f))
	l, err := e.Login(ctx, ticket)
	e.ok(err)
	e.is(*l.SetupFactor, f)
	list, err := e.Factors(ctx, id, "totp")
	e.ok(err)
	e.is(len(list), 0) // pending
	won, err := e.UseFactorCounter(ctx, f, 5)
	e.ok(err)
	e.is(won, false)
	e.is(e.race(40, func(int) (bool, error) { return e.ActivateFactor(ctx, f, 5) }), 1)
	e.is(version(), 2)
	got, err := e.Factor(ctx, f)
	e.ok(err)
	if got.AccountID != id || got.Kind != "totp" || got.Status != "active" || *got.Secret != secret || *got.KeyID != 1 || got.Counter != 5 || !strings.Contains(string(got.Params), "digits") {
		t.Fatalf("%+v", got)
	}
	_, err = e.Factor(ctx, uuid.New())
	e.is(err, ErrNoRow)
	list, err = e.Factors(ctx, id, "totp")
	e.ok(err)
	e.is(len(list), 1)
	won, err = e.UseFactorCounter(ctx, f, 5)
	e.ok(err)
	e.is(won, false) // used
	e.is(e.race(40, func(int) (bool, error) { return e.UseFactorCounter(ctx, f, 6) }), 1)

	code := rnd()
	e.ok(e.ReplaceRecoveryCodes(ctx, id, [][]byte{rnd(), rnd()}))
	e.ok(e.ReplaceRecoveryCodes(ctx, id, [][]byte{code, rnd(), rnd()}))
	e.is(scanOne[int](e, `SELECT count(*) FROM shinkai_recovery_codes`), 3)
	won, err = e.UseRecoveryCode(ctx, e.account(), code)
	e.ok(err)
	e.is(won, false) // of another account
	e.is(e.race(40, func(int) (bool, error) { return e.UseRecoveryCode(ctx, id, code) }), 1)

	e.ok(e.DeleteFactors(ctx, id))
	e.is(version(), 3)
	e.is(scanOne[int](e, `SELECT (SELECT count(*) FROM shinkai_factors) + (SELECT count(*) FROM shinkai_recovery_codes)`), 0)
	e.is(e.DeleteFactors(ctx, uuid.New()), ErrNoRow)
}

func TestStorePurge(t *testing.T) {
	e, ctx := newStoreEnv(t, 5), t.Context()
	secret, key := "s", int64(1)
	mail, shared, zero := rnd(), rnd(), rnd()
	stay := e.account(NewIdentifier{"email", shared, true})
	leave := e.account(NewIdentifier{"email", mail, true}, NewIdentifier{"phone", rnd(), false})
	later := e.account()
	e.sql(`UPDATE shinkai_accounts SET status = 'closing', status_until = now() - interval '1 second' WHERE id = $1`, leave)
	e.sql(`UPDATE shinkai_accounts SET status = 'closing', status_until = now() + interval '1 hour' WHERE id = $1`, later)
	// an unproven claim on somebody else's address must not clear the count of that person
	e.sql(`UPDATE shinkai_identifiers SET lookup_hash = $1 WHERE field = 'phone'`, shared)

	factor := func(age string) uuid.UUID {
		f := uuid.New()
		e.ok(e.InsertFactor(ctx, Factor{ID: f, AccountID: stay, Kind: "totp", Secret: &secret, KeyID: &key}))
		e.sql(`UPDATE shinkai_factors SET created_at = now() - $2::text::interval WHERE id = $1`, f, age)
		return f
	}
	keep := []uuid.UUID{factor("0"), factor("2 hours"), factor("2 hours")}
	e.sql(`UPDATE shinkai_factors SET status = 'active' WHERE id = $1`, keep[1])
	alive, dead := e.newLogin(&stay, time.Hour), e.newLogin(&stay, time.Hour)
	e.ok(e.SetSetupFactor(ctx, alive, keep[2]))
	e.ok(e.SetSetupFactor(ctx, dead, factor("2 hours")))
	e.sql(`UPDATE shinkai_logins SET expires_at = now() WHERE ticket_hash = $1`, dead)
	e.sql(`INSERT INTO shinkai_logins (ticket_hash, first_method, device_type, device_key, expires_at)
		SELECT sha256(g::text::bytea), 'x', 'web', $1, now() FROM generate_series(1, 2500) g`, make([]byte, 65)) // more than one round

	for _, age := range []string{"23 hours", "25 hours"} {
		p := e.place("open", rnd(), true)
		_, err := e.TakePlace(ctx, p)
		e.ok(err)
		e.sql(`UPDATE shinkai_otp SET requested_at = now() - $2::text::interval, resend_at = now() WHERE lookup_hash = $1`, p.Lookup, age)
		for status, events := range map[string]int{"sent": 0, "waiting": 1} {
			h := rnd()
			e.ok(e.QueueNotice(ctx, NoticeEvent{Lookup: h, Name: "pin_added", AccountID: stay, Address: "a", KeyID: 1, Locale: "en"}))
			e.sql(`UPDATE shinkai_notices SET status = $2, events = $3, first_at = now() - $4::text::interval,
				next_at = now() - $4::text::interval WHERE lookup_hash = $1`, h, status, events, age)
		}
	}
	count := func(kind string, h []byte, change string) {
		_, err := e.Count(ctx, kind, h, CountRule{TriesPerDelay: 9, ResetAfter: time.Hour})
		e.ok(err)
		e.sql(`UPDATE shinkai_attempts SET `+change+` WHERE kind = $1`, kind)
	}
	count("old", rnd(), `reset_at = now()`)
	count("zero", rnd(), `tries = 1`)
	e.sql(`UPDATE shinkai_attempts SET lookup_hash = $1 WHERE kind = 'zero'`, zero)
	e.ok(e.TakeBack(ctx, "zero", zero, 1))
	count("leaving", mail, `tries = 1`)
	count("shared", shared, `tries = 1`)
	count("young", rnd(), `reset_at = now() + interval '1 minute'`)
	count("banned", rnd(), `reset_at = now() - interval '9 days', banned_until = now() + interval '1 hour'`)
	count("forever", rnd(), `reset_at = now() - interval '9 days', banned_until = 'infinity'`)

	good, out, stale := testSession(stay, 9, rnd()), testSession(stay, 9, rnd()), testSession(stay, 9, rnd())
	expired := testSession(stay, 9, rnd()) // can still be refreshed
	for _, s := range []NewSession{good, out, stale, expired} {
		_, err := e.PutSession(ctx, s)
		e.ok(err)
	}
	e.ok(e.EndSession(ctx, out.AccessHash))
	e.sql(`UPDATE shinkai_sessions SET created_at = now() - interval '32 days' WHERE id = $1`, stale.ID)
	e.sql(`UPDATE shinkai_sessions SET expires_at = now() WHERE id = $1`, expired.ID)

	n, err := e.Purge(ctx)
	e.ok(err)
	// logins 2501, factor, place, notice, 2 counts, session, account. The count of the account isn't in the number.
	e.is(n, int64(2501+1+1+1+2+1+1))
	for _, c := range []struct{ got, want string }{
		{`SELECT count(*)::text FROM shinkai_logins`, "1"},
		{`SELECT count(*)::text FROM shinkai_factors`, "3"},
		{`SELECT count(*)::text FROM shinkai_otp`, "1"},
		{`SELECT string_agg(status, ',' ORDER BY status) FROM shinkai_notices`, "sent,waiting,waiting"},
		{`SELECT string_agg(kind, ',' ORDER BY kind) FROM shinkai_attempts`, "banned,forever,shared,young"},
		{`SELECT count(*)::text FROM shinkai_sessions`, "3"},
		{`SELECT count(*)::text FROM shinkai_accounts`, "2"},
	} {
		e.is(scanOne[string](e, c.got), c.want)
	}
	n, err = e.Purge(ctx)
	e.ok(err)
	e.is(n, int64(0))
}

type storeTracer struct {
	mu   sync.Mutex
	seen map[string][]any
}

func (r *storeTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.seen[d.SQL]; !ok {
		r.seen[d.SQL] = d.Args
	}
	return ctx
}
func (*storeTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Every statement except the hourly cleaning and the list of keys finds its rows by an index.
func TestStoreIndexes(t *testing.T) {
	trace := &storeTracer{seen: map[string][]any{}}
	pool := storePool(t, 2, trace)
	e, ctx := storeEnv{t, PGX(pool), pool}, t.Context()
	e.ok(Migrate(ctx, pool))
	e.ok(e.InsertKey(ctx, KeyRow{ID: 1, Purpose: "encrypt", Wrapped: "w"}))
	clear(trace.seen)
	id, h, d := e.account(NewIdentifier{"email", rnd(), true}), rnd(), time.Minute
	e.ok(e.Tx(ctx, func(s Store) error {
		_, err := s.LockLogin(ctx, h)
		e.is(err, ErrNoRow)
		_, err = s.LockAccount(ctx, id, h)
		return err
	}))
	for i, err := range []error{
		e.RewrapKey(ctx, 1, "w"), e.VerifyIdentifier(ctx, id, "email"), e.Rehash(ctx, id, "a", "b", 1), e.SetPIN(ctx, id, nil, 1),
		e.SetLocked(ctx, id, nil, ""), e.NoteLogin(ctx, id, true), e.TouchDevice(ctx, id, h), e.ForgetDevices(ctx, id), e.EndSessions(ctx, id),
		e.TakeBack(ctx, "k", h, 1), e.ClearCounts(ctx, []string{"k"}, [][]byte{h}), e.TrimSessions(ctx, id, "web", 1), e.EndSession(ctx, h),
		e.EndCode(ctx, h), e.ResetPlace(ctx, h, d), e.FinishCode(ctx, OTPJob{Lookup: h, TicketHash: h}, "sent", "", 0),
		e.SentNotice(ctx, NoticeJob{Lookup: h}, d, 1), e.RetryNotice(ctx, NoticeJob{Lookup: h}, d, true, ""),
		e.ReplaceRecoveryCodes(ctx, id, [][]byte{h}), e.DeleteFactors(ctx, id),
	} {
		if err != nil {
			t.Error(i, err)
		}
	}
	ticket := e.newLogin(&id, time.Hour)
	p := e.place("open", ticket, true)
	e.ok(e.StartCode(ctx, ticket, h, h, time.Now(), "email", "en"))
	for range 2 { // the second one is closed
		_, err := e.TakePlace(ctx, p)
		e.ok(err)
		_, err = e.Count(ctx, "k", h, CountRule{TriesPerDelay: 1, ResetAfter: d})
		e.ok(err)
	}
	_, err := e.PutSession(ctx, testSession(id, 2, h))
	e.ok(err)
	_, err = e.ClaimCode(ctx, d, d)
	e.ok(err)
	_, _ = e.AccountByIdentifier(ctx, "email", h, h)
	_, _ = e.Identity(ctx, id)
	_, _ = e.Devices(ctx, id)
	_, _ = e.Login(ctx, h)
	_, _ = e.AdvanceLogin(ctx, h, h, "x", id, 1, d)
	_, _ = e.DeleteLogin(ctx, h)
	_ = e.SetSetupFactor(ctx, h, id)
	_, _ = e.SessionByAccess(ctx, h, 1, 1)
	_, _ = e.CountCode(ctx, h, d, 1)
	_, _ = e.ClaimNotice(ctx, d)
	_, _ = e.Factors(ctx, id, "totp")
	_, _ = e.Factor(ctx, id)
	_, _ = e.UseFactorCounter(ctx, id, 1)
	_, _ = e.ActivateFactor(ctx, id, 1)
	_, _ = e.UseRecoveryCode(ctx, id, h)

	conn, err := pool.Acquire(ctx)
	e.ok(err)
	defer conn.Release()
	checked := 0
	trace.mu.Lock()
	list := trace.seen
	trace.seen = map[string][]any{}
	trace.mu.Unlock()
	_, err = conn.Exec(ctx, `SET enable_seqscan = off`)
	e.ok(err)
	for sql, args := range list {
		if !strings.Contains(sql, "shinkai_") {
			continue
		}
		rows, err := conn.Query(ctx, "EXPLAIN "+sql, args...)
		e.ok(err)
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err, sql)
		}
		if plan := strings.Join(lines, "\n"); strings.Contains(plan, "Seq Scan on shinkai_") {
			t.Errorf("%s\n%s", sql, plan)
		}
		checked++
	}
	if checked < 48 {
		t.Error("statements checked:", checked)
	}
}

// Purge runs every hour on tables that grow with the number of people: no statement may need a whole table.
func TestStorePurgeUsesIndexes(t *testing.T) {
	e, ctx := newStoreEnv(t, 2), t.Context()
	tx, err := e.pool.Begin(ctx)
	e.ok(err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, `SET LOCAL enable_seqscan = off`) // the test tables are too small for an index to pay off
	e.ok(err)
	for _, sql := range purgeSQL {
		rows, err := tx.Query(ctx, `EXPLAIN `+sql)
		e.ok(err)
		plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
		e.ok(err)
		if p := strings.Join(plan, "\n"); strings.Contains(p, "Seq Scan") {
			t.Errorf("reads a whole table:\n%s\n%s", sql, p)
		}
	}
	if _, err := e.pool.Exec(ctx, `DELETE FROM shinkai_keys`); err == nil {
		t.Error("the encryption keys can be deleted")
	}
}

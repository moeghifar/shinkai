package shinkai

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
)

// readStore counts the queries. on runs inside each of them.
type readStore struct {
	Store
	n   atomic.Int32
	on  func(ctx context.Context, n int32) error
	row SessionRow
}

func (f *readStore) query(ctx context.Context) error {
	n := f.n.Add(1)
	if f.on != nil {
		return f.on(ctx, n)
	}
	return nil
}
func (f *readStore) Tx(_ context.Context, fn func(Store) error) error { return fn(f) }
func (f *readStore) AccountByIdentifier(ctx context.Context, field string, lookup, _ []byte) (*Account, error) {
	return &Account{Status: field + string(lookup)}, f.query(ctx)
}
func (f *readStore) AccountByID(ctx context.Context, id uuid.UUID, _ []byte) (*Account, error) {
	return &Account{ID: id}, f.query(ctx)
}
func (f *readStore) Identity(ctx context.Context, _ uuid.UUID) (map[string]string, error) {
	return map[string]string{}, f.query(ctx)
}
func (f *readStore) Factors(ctx context.Context, _ uuid.UUID, _ string) ([]Factor, error) {
	return []Factor{{}}, f.query(ctx)
}
func (f *readStore) Factor(ctx context.Context, id uuid.UUID) (*Factor, error) {
	return &Factor{ID: id}, f.query(ctx)
}
func (f *readStore) Login(ctx context.Context, _ []byte) (*LoginRow, error) {
	return &LoginRow{}, f.query(ctx)
}
func (f *readStore) SessionByAccess(ctx context.Context, _ []byte, _, _ int) (*SessionRow, error) {
	r := f.row
	if err := f.query(ctx); err != nil {
		return nil, err
	}
	return &r, nil
}
func (f *readStore) SessionByRefresh(ctx context.Context, _ []byte) (*RefreshRow, error) {
	return &RefreshRow{}, f.query(ctx)
}
func (f *readStore) Sessions(ctx context.Context, _ uuid.UUID, _, _ int, _, _ time.Duration) ([]SessionView, error) {
	return []SessionView{{}}, f.query(ctx)
}
func (f *readStore) EndSession(context.Context, []byte) (uuid.UUID, error) {
	return f.row.AccountID, nil
}
func (f *readStore) RefreshSession(context.Context, SessionRefresh) (*SessionRow, error) {
	return &f.row, nil
}
func (f *readStore) EndSessions(context.Context, uuid.UUID) error { return nil }

func hold(gate chan struct{}) func(context.Context, int32) error {
	return func(context.Context, int32) error { <-gate; return nil }
}

func TestReadsShare(t *testing.T) {
	a, b, h := uuid.New(), uuid.New(), rnd()
	calls := map[string]func(context.Context, Store) error{}
	add := func(name string, fn func(context.Context, Store) error) { calls[name] = fn }
	for _, id := range []uuid.UUID{a, b} {
		add("AccountByID"+id.String(), func(ctx context.Context, s Store) error { _, err := s.AccountByID(ctx, id, h); return err })
		add("Identity"+id.String(), func(ctx context.Context, s Store) error { _, err := s.Identity(ctx, id); return err })
		add("Factor"+id.String(), func(ctx context.Context, s Store) error { _, err := s.Factor(ctx, id); return err })
		add("Factors"+id.String(), func(ctx context.Context, s Store) error { _, err := s.Factors(ctx, id, "totp"); return err })
	}
	add("other kind", func(ctx context.Context, s Store) error { _, err := s.Factors(ctx, a, "passkey"); return err })
	add("other device", func(ctx context.Context, s Store) error { _, err := s.AccountByID(ctx, a, nil); return err })
	for _, x := range [][3]string{{"ab", "c", "d"}, {"a", "bc", "d"}, {"ab", "", "cd"}, {"ab", "cd", ""}} { // the same letters
		add(strings.Join(x[:], "|"), func(ctx context.Context, s Store) error {
			got, err := s.AccountByIdentifier(ctx, x[0], []byte(x[1]), []byte(x[2]))
			if err == nil && got.Status != x[0]+x[1] {
				return errors.New("an answer for somebody else")
			}
			return err
		})
	}
	add("login", func(ctx context.Context, s Store) error { _, err := s.Login(ctx, h); return err })
	add("refresh token", func(ctx context.Context, s Store) error { _, err := s.SessionByRefresh(ctx, h); return err })
	add("list", func(ctx context.Context, s Store) error {
		_, err := s.Sessions(ctx, a, 1, 1, time.Hour, time.Hour)
		return err
	})
	for _, p := range [][2]int{{1, 1}, {1, 2}, {2, 1}} {
		add(fmt.Sprint("session", p), func(ctx context.Context, s Store) error { _, err := s.SessionByAccess(ctx, h, p[0], p[1]); return err })
	}

	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		f := &readStore{on: hold(gate)}
		r := newReads(f, CacheSettings{})
		run := func(st Store) {
			for name, fn := range calls {
				for range 50 {
					go func() {
						if err := fn(t.Context(), st); err != nil {
							t.Error(name, err)
						}
					}()
				}
			}
			synctest.Wait()
		}
		run(r)
		if n := int(f.n.Load()); n != len(calls) {
			t.Errorf("%d queries, want one for each of %d calls", n, len(calls))
		}
		f.n.Store(0) // inside a transaction everybody asks alone
		_ = r.Tx(t.Context(), func(tx Store) error { run(tx); return nil })
		synctest.Wait()
		if n := int(f.n.Load()); n != 50*len(calls) {
			t.Errorf("%d queries in a transaction, want %d", n, 50*len(calls))
		}
		close(gate)
		synctest.Wait()
	})
}

func TestReadsCallerLeaves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate, id := make(chan struct{}), uuid.New()
		f := &readStore{on: func(ctx context.Context, _ int32) error {
			select {
			case <-gate:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}}
		r := newReads(f, CacheSettings{})
		get := func(ctx context.Context) chan error {
			c := make(chan error, 1)
			go func() { _, err := r.AccountByID(ctx, id, nil); c <- err }()
			synctest.Wait()
			return c
		}
		first, leave := context.WithCancel(t.Context())
		a, b := get(first), get(t.Context())
		start := time.Now()
		leave()
		if err := <-a; !errors.Is(err, context.Canceled) || time.Since(start) > 0 {
			t.Error("the first caller had to wait:", err)
		}
		c := get(t.Context())
		gate <- struct{}{}
		if err := errors.Join(<-b, <-c); err != nil || f.n.Load() != 1 {
			t.Error("the others:", err, f.n.Load())
		}
		if err := <-get(first); !errors.Is(err, context.Canceled) || f.n.Load() != 1 {
			t.Error("a query for a caller that is gone:", err)
		}
		// a stuck query ends by itself
		start = time.Now()
		if err := <-get(t.Context()); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != callTimeout {
			t.Error("stuck query:", err, time.Since(start))
		}
	})
}

func TestReadsPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		r := newReads(&readStore{on: func(context.Context, int32) error { <-gate; panic("hunter2") }}, CacheSettings{})
		got := make(chan error, 20)
		for range cap(got) {
			go func() {
				row, err := r.SessionByAccess(t.Context(), rnd()[:0], 1, 1)
				if row != nil {
					t.Error("a session")
				}
				got <- err
			}()
		}
		synctest.Wait()
		close(gate)
		for range cap(got) {
			if err := <-got; err == nil || strings.Contains(err.Error(), "hunter2") {
				t.Error(err)
			}
		}
	})
}

// A read after a change must not join a query from before it.
func TestReadsAfterChange(t *testing.T) {
	for name, change := range map[string]func(context.Context, Store) error{
		"transaction": func(ctx context.Context, s Store) error { return s.Tx(ctx, func(Store) error { return nil }) },
		"rolled back": func(ctx context.Context, s Store) error {
			_ = s.Tx(ctx, func(Store) error { return errUsed })
			return nil
		},
		"one statement": func(ctx context.Context, s Store) error { return s.EndSessions(ctx, uuid.New()) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gate, id := make(chan struct{}), uuid.New()
				f := &readStore{on: hold(gate)}
				r := newReads(f, CacheSettings{})
				for i := range int32(2) {
					go func() { _, _ = r.AccountByID(t.Context(), id, nil) }()
					synctest.Wait()
					if f.n.Load() != i+1 {
						t.Fatal("queries:", f.n.Load())
					}
					if err := change(t.Context(), r); err != nil {
						t.Fatal(err)
					}
				}
				close(gate)
			})
		})
	}
}

// A login of somebody else must not stop the sharing, and the end of this session must not be missed.
func TestSessionChecksShareDuringLogins(t *testing.T) {
	for name, c := range map[string]struct {
		own  bool
		want int32
	}{"somebody else": {false, 1}, "this account": {true, 2}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				gate, h := make(chan struct{}), rnd()
				f := &readStore{row: SessionRow{AccountID: uuid.New()}}
				f.on = func(_ context.Context, n int32) error {
					if n == 1 {
						<-gate
						return nil
					}
					time.Sleep(time.Millisecond) // the time of a query, so that the others can join
					return ErrNoRow              // ended in the meantime
				}
				r := newReads(f, CacheSettings{})
				var alive atomic.Int32
				check := func() {
					if _, err := r.SessionByAccess(t.Context(), h, 1, 1); err == nil {
						alive.Add(1)
					}
				}
				go check()
				synctest.Wait()
				id := uuid.New()
				if c.own {
					id = f.row.AccountID
				}
				if err := r.Tx(t.Context(), func(tx Store) error { return tx.EndSessions(t.Context(), id) }); err != nil {
					t.Fatal(err)
				}
				for range 5 {
					go check()
				}
				synctest.Wait()
				close(gate)
				time.Sleep(time.Second)
				synctest.Wait()
				if n := f.n.Load(); n != c.want {
					t.Errorf("%d queries, want %d", n, c.want)
				}
				if n := alive.Load(); c.own && n != 0 || !c.own && n != 6 {
					t.Errorf("%d checks found the session", n)
				}
			})
		})
	}
}

func cacheFixture() (*readStore, *reads) {
	now := time.Now()
	f := &readStore{row: SessionRow{AccountID: uuid.New(), AAL: 2, MFAProvedAt: &now, Now: now, ExpiresAt: now.Add(time.Hour)}}
	return f, newReads(f, CacheSettings{SessionTTL: Duration(time.Minute), SessionMax: 100})
}

// older moves a cached session into the past.
func (r *reads) older(h []byte, d time.Duration) {
	s, _ := r.sessions.GetIfPresent([32]byte(h))
	s.start = s.start.Add(-d)
	r.sessions.Set([32]byte(h), s)
}

func TestSessionCacheTime(t *testing.T) {
	ctx := t.Context()
	f, r := cacheFixture()
	h := rnd()
	get := func(queries int32) *SessionRow {
		t.Helper()
		row, err := r.SessionByAccess(ctx, h, 1, 1)
		if err != nil {
			t.Fatal(err)
		}
		if f.n.Load() != queries {
			t.Fatalf("%d queries, want %d", f.n.Load(), queries)
		}
		return row
	}
	get(1)
	r.older(h, 30*time.Second)
	if d := get(1).Now.Sub(f.row.Now); d < 30*time.Second || d > 40*time.Second {
		t.Error("the clock moved by", d)
	}
	r.older(h, 29*time.Second)
	get(1)
	r.older(h, time.Second) // hits didn't make it longer
	get(2)

	f.row.ExpiresAt = f.row.Now.Add(20 * time.Second)
	h = rnd()
	get(3)
	r.older(h, 19*time.Second)
	get(3)
	r.older(h, time.Second)
	get(4)

	// not found and errors
	h = rnd()
	for i, want := range []error{ErrNoRow, errUsed, ErrNoRow} {
		f.on = func(context.Context, int32) error { return want }
		if _, err := r.SessionByAccess(ctx, h, 1, 1); err != want || f.n.Load() != int32(5+i) {
			t.Error(err, f.n.Load())
		}
	}

	// off
	f.on, f.row.ExpiresAt = nil, f.row.Now.Add(time.Hour)
	f.n.Store(0)
	r = newReads(f, CacheSettings{SessionMax: 100})
	for i := range int32(3) {
		get(i + 1)
	}
	if r.sessions != nil {
		t.Error("a cache although it is off")
	}
}

func TestSessionCacheAAL(t *testing.T) {
	f, r := cacheFixture()
	proved := f.row.Now.Add(-24*time.Hour + 30*time.Second) // 30 seconds left
	f.row.MFAProvedAt, f.row.Methods = &proved, []string{"pin"}
	x := Sessions{&Shinkai{set: DefaultSettings(), store: r, log: slog.New(slog.NewTextHandler(io.Discard, nil))}}
	token, h := newToken()
	level := func(want int) {
		t.Helper()
		info, err := x.Check(t.Context(), string(token))
		if err != nil || info.AAL != want || info.Methods[0] != "pin" || f.n.Load() != 1 {
			t.Fatal(info, err, f.n.Load())
		}
		info.Methods[0] = "changed by the app"
	}
	level(2)
	r.older(h, 25*time.Second)
	level(2)
	r.older(h, 5*time.Second)
	level(1)
}

func TestSessionCacheSize(t *testing.T) {
	_, r := cacheFixture()
	for range 5000 {
		if _, err := r.SessionByAccess(t.Context(), rnd(), 1, 1); err != nil {
			t.Fatal(err)
		}
	}
	r.sessions.CleanUp()
	if n := r.sessions.EstimatedSize(); n > 100 || n < 50 {
		t.Error(n, "entries, want at most 100")
	}
}

// The query reads the old row, then the session ends, then the query stores what it read.
func TestSessionCacheLateStore(t *testing.T) {
	h := rnd()
	for name, end := range map[string]func(context.Context, Store, uuid.UUID) error{
		"EndSession": func(ctx context.Context, s Store, _ uuid.UUID) error { _, err := s.EndSession(ctx, h); return err },
		"EndSession by the refresh token": func(ctx context.Context, s Store, _ uuid.UUID) error {
			_, err := s.EndSession(ctx, rnd())
			return err
		},
		"RefreshSession": func(ctx context.Context, s Store, id uuid.UUID) error {
			_, err := s.RefreshSession(ctx, SessionRefresh{AccountID: id})
			return err
		},
		"EndSessions": func(ctx context.Context, s Store, id uuid.UUID) error { return s.EndSessions(ctx, id) },
		"Tx": func(ctx context.Context, s Store, id uuid.UUID) error {
			return s.Tx(ctx, func(tx Store) error { return tx.EndSessions(ctx, id) })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f, r := cacheFixture()
			started, gate, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
			f.on = func(_ context.Context, n int32) error {
				if n == 1 {
					close(started)
					<-gate
					return nil
				}
				return ErrNoRow
			}
			go func() { _, _ = r.SessionByAccess(t.Context(), h, 1, 1); close(done) }()
			<-started
			if err := end(t.Context(), r, f.row.AccountID); err != nil {
				t.Fatal(err)
			}
			close(gate)
			<-done
			if _, ok := r.sessions.GetIfPresent([32]byte(h)); !ok {
				t.Fatal("the test didn't reach the race")
			}
			if row, err := r.SessionByAccess(t.Context(), h, 1, 1); err != ErrNoRow {
				t.Error("an ended session works:", row, err)
			}
		})
	}
}

// Every way to end a session on this server, with the real SQL.
func TestSessionCacheEnds(t *testing.T) {
	e, ctx := newStoreEnv(t, 10), t.Context()
	r := newReads(e.Store, CacheSettings{SessionTTL: Duration(time.Minute), SessionMax: 1000})
	put := func(id uuid.UUID, places int) NewSession {
		t.Helper()
		s := testSession(id, places, rnd())
		e.ok(r.Tx(ctx, func(tx Store) error {
			err := tx.TrimSessions(ctx, id, s.DeviceType, places)
			if err == nil {
				_, err = tx.PutSession(ctx, s)
			}
			return err
		}))
		return s
	}
	alive := func(s NewSession) bool {
		t.Helper()
		_, err := r.SessionByAccess(ctx, s.AccessHash, 2, 1)
		if err != nil && !errors.Is(err, ErrNoRow) {
			t.Fatal(err)
		}
		return err == nil
	}
	for name, end := range map[string]func(NewSession) error{
		"replaced": func(s NewSession) error { put(s.AccountID, 1); return nil },
		"trimmed":  func(s NewSession) error { put(s.AccountID, 2); return r.TrimSessions(ctx, s.AccountID, "web", 0) },
		"logout":   func(s NewSession) error { _, err := r.EndSession(ctx, s.AccessHash); return err },
		"logout by the refresh token": func(s NewSession) error {
			id, err := r.EndSession(ctx, s.RefreshHash)
			e.is(id, s.AccountID)
			return err
		},
		"logout in Tx": func(s NewSession) error {
			return r.Tx(ctx, func(tx Store) error { _, err := tx.EndSession(ctx, s.AccessHash); return err })
		},
		"refresh": func(s NewSession) error {
			row, err := r.SessionByRefresh(ctx, s.RefreshHash)
			e.ok(err)
			_, err = r.RefreshSession(ctx, SessionRefresh{ID: row.ID, AccountID: row.AccountID, Old: s.RefreshHash, AccessHash: rnd(), RefreshHash: rnd(),
				AccessTTL: time.Hour, MaxAge: time.Hour, Idle: time.Hour, Web: 2, Mobile: 1})
			return err
		},
		"new password": func(s NewSession) error { return r.EndSessions(ctx, s.AccountID) },
		"suspended": func(s NewSession) error {
			e.sql(`UPDATE shinkai_accounts SET status = 'suspended' WHERE id = $1`, s.AccountID)
			e.is(alive(s), true) // SQL alone is like another server: up to session_ttl
			return r.EndSessions(ctx, s.AccountID)
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, other := put(e.account(), 1), put(e.account(), 1)
			if !alive(s) || !alive(other) {
				t.Fatal("no session")
			}
			e.ok(end(s))
			if alive(s) {
				t.Error("still works")
			}
			if !alive(other) {
				t.Error("somebody else is signed out")
			}
		})
	}
	s := put(e.account(), 1)
	e.is(alive(s), true)
	_ = r.Tx(ctx, func(tx Store) error { return errors.Join(tx.EndSessions(ctx, s.AccountID), errUsed) })
	e.is(alive(s), true) // rolled back
}

// Memory first, then the shared query: a miss of many asks once, and a hit does not start a shared query at all.
func TestSessionCacheOrder(t *testing.T) {
	h := rnd()
	synctest.Test(t, func(t *testing.T) {
		gate := make(chan struct{})
		f := &readStore{on: hold(gate)}
		r := newReads(f, CacheSettings{SessionTTL: Duration(time.Minute), SessionMax: 10})
		defer r.sessions.StopAllGoroutines()
		ask := func() {
			if _, err := r.SessionByAccess(t.Context(), h, 1, 1); err != nil {
				t.Error(err)
			}
		}
		for range 50 {
			go ask()
		}
		synctest.Wait()
		close(gate)
		synctest.Wait()
		if n := f.n.Load(); n != 1 {
			t.Errorf("%d queries for 50 misses at once, want 1", n)
		}
	})
	_, r := cacheFixture()
	ask := func() { _, _ = r.SessionByAccess(t.Context(), h, 1, 1) }
	ask()
	if n := testing.AllocsPerRun(100, ask); n > 5 { // a hit needs 1, a shared query 14
		t.Errorf("a hit allocates %v times: does it go through the shared query?", n)
	}
}

// Whoever adds a method to Store must decide here whether reads or writes has to know it.
// The rule: a plain read that is called outside of a transaction goes through share. Alone are only writes, counts,
// locks and reads that are called inside a transaction (Keys, HasAccounts, Devices).
func TestReadsKnowEveryMethod(t *testing.T) {
	alone := " LockKeys Keys InsertKey RewrapKey HasAccounts InsertAccount LockAccount VerifyIdentifier Rehash SetPIN SetLocked NoteLogin" +
		" TouchDevice ForgetDevices Devices Count TakeBack CountBlocked ClearCounts InsertLogin LockLogin AdvanceLogin DeleteLogin SetSetupFactor" +
		" TakePlace StartCode CountCode EndCode ResetPlace ClaimCode FinishCode QueueNotice ClaimNotice SentNotice RetryNotice" +
		" InsertFactor UseFactorCounter ActivateFactor ReplaceRecoveryCodes UseRecoveryCode DeleteFactors Purge "
	known := " Tx AccountByIdentifier AccountByID Identity Login Factors Factor SessionByAccess SessionByRefresh Sessions TrimSessions PutSession" +
		" RefreshSession EndSession EndSessions "
	for m := range reflect.TypeFor[Store]().Methods() {
		if !strings.Contains(alone+known, " "+m.Name+" ") {
			t.Error("new method:", m.Name, "- a plain read outside of a transaction must go through share, see above")
		}
	}
}

func BenchmarkReads(b *testing.B) {
	f, on := cacheFixture()
	off, h := newReads(f, CacheSettings{}), rnd()
	for _, c := range []struct {
		name string
		st   Store
	}{{"plain", f}, {"singleflight", off}, {"hit", on}} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if _, err := c.st.SessionByAccess(b.Context(), h, 1, 1); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("hit-parallel", func(b *testing.B) {
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				_, _ = on.SessionByAccess(b.Context(), h, 1, 1)
			}
		})
	})
}

// BenchmarkSessionCacheMemory: run with -benchtime 1x.
func BenchmarkSessionCacheMemory(b *testing.B) {
	const n = 100_000
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	for b.Loop() {
		before := heap()
		r := newReads(nil, CacheSettings{SessionTTL: Duration(time.Minute), SessionMax: n})
		for range n {
			at := time.Now() // like a row from pgx: its own strings, methods and time
			r.sessions.Set([32]byte(rnd()), seenSession{SessionRow{DeviceType: strings.Clone("mobile"), MFAProvedAt: &at,
				Methods: []string{strings.Clone(MethodPassword), strings.Clone(MethodAuthenticator)}}, at, 0})
		}
		r.sessions.CleanUp()
		b.ReportMetric(float64(heap()-before)/float64(r.sessions.EstimatedSize()), "B/entry")
		runtime.KeepAlive(r)
	}
}

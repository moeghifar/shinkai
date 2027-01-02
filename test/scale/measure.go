package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

// Result is one measurement. Rates and waiting times are those of the caller; CPU is in cores.
type Result struct {
	Name          string
	Callers       int
	Calls, Errors int64
	PerSec        float64
	P50, P99      float64 // ms
	CPU, DBCPU    float64
	Hits, Reads   float64 // pages of 8 kB per call, found in shared_buffers or not
	WAL           float64 // bytes per call
	Waits         string
	First         string // the first error
}

func at(sorted []time.Duration, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return float64(sorted[max(int(math.Ceil(q*float64(len(sorted))))-1, 0)].Microseconds()) / 1000
}

func (b *bench) dbCPU() time.Duration {
	raw, _ := os.ReadFile(filepath.Join(*cgroup, "cpu.stat")) // without -cgroup: 0
	f := strings.Fields(string(raw))
	if *cgroup == "" || len(f) < 2 {
		return 0
	}
	n, _ := strconv.ParseInt(f[1], 10, 64)
	return time.Duration(n) * time.Microsecond
}

func ownCPU() time.Duration {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// run calls fn from so many goroutines, each starts the next call when the last one ended. most 0 = until d is over.
func (b *bench) run(ctx context.Context, name string, callers int, d time.Duration, most int64, fn func() error) (Result, error) {
	r := Result{Name: name, Callers: callers}
	if _, err := b.pool.Exec(ctx, `SELECT pg_stat_statements_reset()`); err != nil {
		return r, err
	}
	wal, err := one[string](ctx, b.pool, `SELECT pg_current_wal_lsn()::text`)
	if err != nil {
		return r, err
	}
	watch, stop := context.WithCancel(ctx)
	waits := make(chan map[string]int, 1)
	go func() { waits <- b.watch(watch) }()

	var calls atomic.Int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	var all []time.Duration
	begin, cpu, db := time.Now(), ownCPU(), b.dbCPU()
	for range callers {
		wg.Go(func() {
			var took []time.Duration
			var bad int64
			var first error
			for ctx.Err() == nil && (most == 0 || calls.Add(1) <= most) && (most > 0 || time.Since(begin) < d) {
				t := time.Now()
				if err := fn(); err != nil {
					bad++
					first = err
				}
				took = append(took, time.Since(t))
			}
			mu.Lock()
			defer mu.Unlock()
			all, r.Errors = append(all, took...), r.Errors+bad
			if first != nil && r.First == "" {
				r.First = first.Error()
			}
		})
	}
	wg.Wait()
	sec := time.Since(begin).Seconds()
	r.CPU, r.DBCPU = (ownCPU()-cpu).Seconds()/sec, (b.dbCPU()-db).Seconds()/sec
	stop()
	seen := <-waits
	if ctx.Err() != nil {
		return r, ctx.Err()
	}
	slices.Sort(all)
	r.Calls = int64(len(all))
	n := float64(max(r.Calls, 1))
	r.PerSec, r.P50, r.P99 = float64(r.Calls-r.Errors)/sec, at(all, .5), at(all, .99)
	if err := b.pool.QueryRow(ctx, `SELECT coalesce(sum(shared_blks_hit), 0)::float8, coalesce(sum(shared_blks_read), 0)::float8, (pg_current_wal_lsn() - $1::pg_lsn)::float8
FROM pg_stat_statements WHERE query LIKE '%shinkai\_%' AND query NOT LIKE '%pg\_%'`, wal).Scan(&r.Hits, &r.Reads, &r.WAL); err != nil {
		return r, err
	}
	r.Hits, r.Reads, r.WAL = r.Hits/n, r.Reads/n, r.WAL/n
	r.Waits = top(seen, 4)
	fmt.Fprintf(os.Stderr, "%s %s, %d callers: %.0f a second, p99 %.2f ms, %d errors %s\n", time.Now().Format(time.TimeOnly), name, callers, r.PerSec, r.P99, r.Errors, r.First)
	return r, nil
}

// watch counts 20 times a second what the busy connections of the database do. CPU = they wait for nothing.
func (b *bench) watch(ctx context.Context) map[string]int {
	seen := map[string]int{}
	for ctx.Err() == nil {
		rows, err := b.pool.Query(ctx, `SELECT CASE WHEN state <> 'active' THEN 'idle: the client works' ELSE coalesce(wait_event_type || ':' || wait_event, 'CPU') END, count(*)
FROM pg_stat_activity WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() GROUP BY 1`)
		if err != nil {
			return seen
		}
		var what string
		var n int
		for rows.Next() {
			if rows.Scan(&what, &n) == nil && !strings.HasPrefix(what, "idle") {
				seen[what] += n
			}
		}
		rows.Close()
		select {
		case <-ctx.Done():
		case <-time.After(50 * time.Millisecond):
		}
	}
	return seen
}

func top(seen map[string]int, n int) string {
	sum := 0
	var names []string
	for k, v := range seen {
		sum += v
		names = append(names, k)
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := seen[b] - seen[a]; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var out []string
	for _, k := range names[:min(n, len(names))] {
		out = append(out, fmt.Sprintf("%s %d%%", k, 100*seen[k]/sum))
	}
	return strings.Join(out, ", ")
}

// empty throws away shared_buffers, and with -cgroup the page cache of the database too.
func (b *bench) empty(ctx context.Context) error {
	if _, err := b.pool.Exec(ctx, "CHECKPOINT"); err != nil { // a changed page can't be thrown away
		return err
	}
	if _, err := b.pool.Exec(ctx, "SELECT pg_buffercache_evict_all()"); err != nil {
		return err
	}
	if *cgroup == "" {
		return nil
	}
	// In small parts: the kernel tries for minutes when it is asked for more than there is.
	for left := b.cached(); left > 200e6 && ctx.Err() == nil; {
		if err := os.WriteFile(filepath.Join(*cgroup, "memory.reclaim"), fmt.Appendf(nil, "%d swappiness=0", min(left/2, 1<<28)), 0); err != nil && !errors.Is(err, syscall.EAGAIN) {
			return err
		}
		before := left
		if left = b.cached(); left > before-10e6 {
			break // in use, or being read again
		}
	}
	return nil
}

// cached is the page cache of the database in bytes, without its shared memory.
func (b *bench) cached() (n int64) {
	raw, _ := os.ReadFile(filepath.Join(*cgroup, "memory.stat"))
	for l := range strings.Lines(string(raw)) {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		x, _ := strconv.ParseInt(v, 10, 64)
		switch k {
		case "active_file", "inactive_file":
			n += x
		}
	}
	return n
}

// counters are transaction ids, multixact ids and multixact members. The last two have 32 bits and begin again.
func (b *bench) counters(ctx context.Context) (c [3]float64, err error) {
	if _, err = b.pool.Exec(ctx, "CHECKPOINT"); err == nil {
		err = b.pool.QueryRow(ctx, `SELECT split_part(next_xid, ':', 2)::float8, next_multixact_id::text::float8, next_multi_offset::text::float8
FROM pg_control_checkpoint()`).Scan(&c[0], &c[1], &c[2])
	}
	return c, err
}

func (b *bench) create(ctx context.Context, opts ...shinkai.AccountOption) (string, error) {
	email := fmt.Sprintf("u%d.%d@example.com", b.n.Add(1), rand.Uint32())
	_, err := b.sk.Account.Create(ctx, map[string]any{"email": email}, append(opts, shinkai.WithVerified("email"))...)
	return email, err
}

func (b *bench) measure(ctx context.Context, s *Step, callers []int64) error {
	note := func(k, format string, a ...any) { s.Facts = append(s.Facts, [2]string{k, fmt.Sprintf(format, a...)}) }
	timed := func(k string, fn func() error) (float64, error) {
		t := time.Now()
		err := fn()
		note(k, "%s", time.Since(t).Round(10*time.Microsecond))
		return time.Since(t).Seconds(), err
	}
	if err := b.sizes(ctx, s); err != nil {
		return err
	}

	// Reading, from a warm cache and then from everywhere.
	unknown := func() int64 { return s.Users + rand.Int64N(1<<40) }
	find := func(n int64, want bool) error {
		a, err := b.st.AccountByIdentifier(ctx, "email", value("email", n), b.dev)
		if want == (err == nil && a.Status == "active") && (want || errors.Is(err, shinkai.ErrNoRow)) {
			return nil
		}
		return fmt.Errorf("account %d: %w", n, err)
	}
	check := func(n int64, want bool) error {
		token, _ := accessToken(n)
		_, err := b.sk.Session.Check(ctx, token)
		if want == (err == nil) && (want || shinkai.IsCode(err, shinkai.CodeSessionInvalid)) {
			return nil
		}
		return fmt.Errorf("session %d: %w", n, err)
	}
	groups := s.Users / every
	few := make([]int64, 1000)
	for i := range few {
		few[i] = rand.Int64N(groups) * every
	}
	warm := func() int64 { return few[rand.IntN(len(few))] }
	anyone := func() int64 { return rand.Int64N(groups) * every }
	for _, x := range []struct {
		name  string
		empty bool
		fn    func() error
	}{
		{"lookup by email, 1000 accounts, warm", false, func() error { return find(warm(), true) }},
		{"lookup by email, unknown", false, func() error { return find(unknown(), false) }},
		{"session check, 1000 accounts, warm", false, func() error { return check(warm(), true) }},
		{"session check, unknown", false, func() error { return check(unknown(), false) }},
		{"lookup by email, anyone, caches emptied first", true, func() error { return find(anyone(), true) }},
		{"session check, anyone, caches emptied first", true, func() error { return check(anyone(), true) }},
	} {
		if x.empty {
			if err := b.empty(ctx); err != nil {
				return err
			}
		} else if _, err := b.run(ctx, "warm up", *readers, 0, 5000, x.fn); err != nil {
			return err
		}
		r, err := b.run(ctx, x.name, *readers, *secs, 0, x.fn)
		if err != nil {
			return err
		}
		if r.Errors > 0 {
			return fmt.Errorf("%s: %s", x.name, r.First)
		}
		s.Results = append(s.Results, r)
	}

	// Real registrations.
	var mu sync.Mutex
	var made []string
	for _, pw := range []bool{false, true} {
		for _, n := range callers {
			name, opts := "Account.Create", []shinkai.AccountOption{}
			if pw {
				name, opts = "Account.Create with password", append(opts, shinkai.WithPassword(password))
			}
			before, err := b.counters(ctx)
			if err != nil {
				return err
			}
			r, err := b.run(ctx, name, int(n), *secs, 0, func() error {
				email, err := b.create(ctx, opts...)
				if pw && err == nil {
					mu.Lock()
					made = append(made, email)
					mu.Unlock()
				}
				return err
			})
			if err != nil {
				return err
			}
			after, err := b.counters(ctx)
			if err != nil {
				return err
			}
			var per [3]float64
			for i := range per {
				per[i] = math.Mod(after[i]-before[i]+1<<32, 1<<32) / float64(max(r.Calls, 1))
			}
			note(fmt.Sprintf("%s, %d callers, per account", name, n), "%.2f transaction ids, %.2f multixact ids, %.2f multixact members", per[0], per[1], per[2])
			s.Results = append(s.Results, r)
			if !pw {
				s.CreateSec = max(s.CreateSec, r.PerSec)
				s.XIDs, s.Members, s.WAL = per[0], per[2], r.WAL
			} else if n == callers[0] {
				s.HashSec = max(0, r.P50-s.Results[len(s.Results)-1-len(callers)].P50) / 1000
			}
		}
	}

	if err := b.loginSample(ctx, s, made); err != nil {
		return err
	}
	for _, n := range []int{2, 40} {
		if err := b.duplicates(ctx, n); err != nil {
			return err
		}
	}
	note("The same email at once", "20 times 2 callers and 20 times 40 callers: always exactly one account")

	// What runs at the start and every hour.
	if _, err := timed("Migrate, when installed", func() error { return shinkai.Migrate(ctx, b.pool) }); err != nil {
		return err
	}
	if _, err := timed("HasAccounts", func() error { _, err := b.st.HasAccounts(ctx); return err }); err != nil {
		return err
	}
	if _, err := timed("New", func() error { return b.start(ctx) }); err != nil {
		return err
	}
	// For the rows of the real calls. Without it the plans would still be right, but not the visibility map.
	if _, err := timed("VACUUM ANALYZE after the real calls", func() error { _, err := b.pool.Exec(ctx, "VACUUM ANALYZE"); return err }); err != nil {
		return err
	}
	r, err := b.run(ctx, "Purge that finds nothing", 1, 0, 1, func() (err error) { _, err = b.st.Purge(ctx, 168*time.Hour, 168*time.Hour); return err })
	if err != nil || r.Errors > 0 {
		return fmt.Errorf("purge: %s %w", r.First, err)
	}
	s.PurgeSec = r.P50 / 1000
	s.Results = append(s.Results, r)

	vac, err := one[string](ctx, b.pool, `SELECT string_agg(t.relname || ' ' || autovacuum_count || '/' || autoanalyze_count || ' (' || round(total_autovacuum_time) || ' ms), age ' || age(c.relfrozenxid), '; ' ORDER BY t.relname)
FROM pg_stat_user_tables t JOIN pg_class c ON c.oid = t.relid WHERE schemaname = $1 AND n_live_tup > 1000`, schema)
	if err != nil {
		return err
	}
	note("Autovacuum/autoanalyze runs so far, age in transactions", "%s", vac)
	wal, err := one[string](ctx, b.pool, `SELECT 'timed ' || num_timed || ', asked ' || num_requested || ', wrote ' || buffers_written || ' pages' FROM pg_stat_checkpointer`)
	if err != nil {
		return err
	}
	note("Checkpoints since the start of the database", "%s", wal)

	list, unread, err := statements("pkg/store_pgx.go")
	if err != nil || len(unread) > 0 {
		return fmt.Errorf("statements not read: %v %w", unread, err)
	}
	s.Plans, err = explain(ctx, b.pool, list)
	note("Statements planned", "%d", len(list))
	return err
}

// loginSample: accounts of Account.Create, picked at random, can really log in, and their session works.
func (b *bench) loginSample(ctx context.Context, s *Step, made []string) error {
	n := min(200, len(made))
	rand.Shuffle(len(made), func(i, j int) { made[i], made[j] = made[j], made[i] })
	var next atomic.Int64
	r, err := b.run(ctx, "login and session check of new accounts", 16, 0, int64(n), func() error { return b.login(ctx, made[next.Add(1)-1]) })
	if err == nil && (r.Errors > 0 || n == 0) {
		err = fmt.Errorf("%d of %d new accounts can't log in: %s", r.Errors, n, r.First)
	}
	s.Results = append(s.Results, r)
	return err
}

func (b *bench) duplicates(ctx context.Context, callers int) error {
	for range 20 {
		mark := uuid.Must(uuid.NewV7()) // every later id is greater
		email := fmt.Sprintf("twin%d.%d@example.com", b.n.Add(1), rand.Uint32())
		var ok, taken atomic.Int64
		var wg sync.WaitGroup
		for range callers {
			wg.Go(func() {
				_, err := b.sk.Account.Create(ctx, map[string]any{"email": email}, shinkai.WithVerified("email"))
				if err == nil {
					ok.Add(1)
				} else if errors.Is(err, shinkai.ErrTaken) {
					taken.Add(1)
				}
			})
		}
		wg.Wait()
		rows, err := one[int64](ctx, b.pool, `SELECT count(*) FROM shinkai_accounts WHERE id > $1`, mark)
		if err != nil {
			return err
		}
		if ok.Load() != 1 || taken.Load() != int64(callers-1) || rows != 1 {
			return fmt.Errorf("%d callers with one email: %d ok, %d taken, %d accounts", callers, ok.Load(), taken.Load(), rows)
		}
	}
	return nil
}

func (b *bench) sizes(ctx context.Context, s *Step) error {
	rows, err := b.pool.Query(ctx, `
SELECT c.relname, t.relname, c.relkind = 'i', greatest(t.reltuples, 0)::bigint, pg_table_size(c.oid),
    coalesce(x.leaf_pages, 0), coalesce(x.internal_pages, 0), coalesce(x.tree_level + 1, 0), coalesce(x.avg_leaf_density, 0)
FROM pg_class c
LEFT JOIN pg_index i ON i.indexrelid = c.oid
JOIN pg_class t ON t.oid = coalesce(i.indrelid, c.oid)
LEFT JOIN LATERAL pgstatindex(CASE WHEN c.relkind = 'i' THEN c.oid::regclass END) x ON true
WHERE c.relnamespace = $1::regnamespace AND c.relkind IN ('r', 'i')
    AND t.relname IN ('shinkai_accounts', 'shinkai_identity', 'shinkai_identifiers', 'shinkai_sessions', 'shinkai_devices')
ORDER BY array_position(ARRAY['shinkai_accounts', 'shinkai_identity', 'shinkai_identifiers', 'shinkai_sessions', 'shinkai_devices'], t.relname::text), c.relkind DESC, 1`, schema)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r Rel
		if err := rows.Scan(&r.Name, &r.Table, &r.Index, &r.Rows, &r.Bytes, &r.Leaf, &r.Internal, &r.Levels, &r.Density); err != nil {
			return err
		}
		if math.IsNaN(r.Density) {
			r.Density = 0
		}
		s.Rels = append(s.Rels, r)
	}
	return rows.Err()
}

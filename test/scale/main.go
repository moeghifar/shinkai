// Command scale shows how Shinkai behaves with many accounts, and calculates what doesn't fit on this machine:
//
//	go run ./test/scale -dsn postgres://postgres:local-only@127.0.0.1:55471/load -fill 1000000,10000000 -out steps.jsonl
//	go run ./test/scale -model steps.jsonl         only the calculation again
//
// It works only in its own schema shinkai_scale. Nothing is filled without -dsn and -fill, a second run goes on where
// the last one stopped, and -drop removes everything. Run it from the root of the repository, as a superuser of a
// database that nobody else uses: it empties the caches and resets pg_stat_statements.
//
// The filled accounts are NOT registrations. COPY writes rows with the columns and lengths that Account.Create writes,
// but with random bytes in place of hashes and encrypted values, without the checks of foreign keys and without
// waiting for the disk at commit. All indexes stay on from the first row, because random keys are what gets slow.
// Every measured call is a real one, through the package.
package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

const (
	schema   = "shinkai_scale"
	password = "correct horse battery 42"
	chunk    = 1000 // accounts of one COPY. Small, so ids arrive almost in order, as with real registrations
	every    = 10   // every so many accounts have a session and a known device
	gb       = 1e9
)

var (
	dsn     = flag.String("dsn", "", "PostgreSQL 18, superuser; only the schema "+schema+" is touched")
	fill    = flag.String("fill", "", "fill up to so many accounts and measure; several with commas")
	workers = flag.Int("workers", 4, "connections that fill")
	callers = flag.String("callers", "1,8,32,128", "callers at once for Account.Create")
	readers = flag.Int("readers", 32, "callers at once for lookups and session checks")
	secs    = flag.Duration("d", 5*time.Second, "length of one measurement")
	drop    = flag.Bool("drop", false, "first remove the schema "+schema)
	outFile = flag.String("out", "", "add every step to this file, as JSON lines")
	model   = flag.String("model", "", "only calculate, from the steps in this file")
	maxGB   = flag.Float64("max-gb", 300, "stop when the database and its WAL use more")
	minFree = flag.Float64("min-free-gb", 250, "stop when the disk has less free")
	disk    = flag.String("disk", "/", "a path on the disk of the database")
	cgroup  = flag.String("cgroup", "", "cgroup 2 directory of the database: shows its CPU, and empties the page cache of only this database")
)

func main() {
	flag.Parse()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "scale:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	if *model != "" {
		steps, err := readSteps(*model)
		if err == nil {
			printModel(os.Stdout, steps)
		}
		return err
	}
	if *dsn == "" || *fill == "" && !*drop {
		return errors.New("-dsn and -fill are needed (or -model)")
	}
	targets, err := numbers(*fill)
	if err != nil {
		return err
	}
	atOnce, err := numbers(*callers)
	if err != nil {
		return err
	}
	b := &bench{dev: make([]byte, 32)}
	if b.pool, err = connect(ctx, 64, nil); err != nil {
		return err
	}
	defer b.pool.Close()
	if *drop {
		if _, err := b.pool.Exec(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil || *fill == "" {
			return err
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if err := b.space(ctx); err != nil {
		return err
	}
	go func() {
		for ctx.Err() == nil {
			time.Sleep(2 * time.Second)
			if err := b.space(ctx); err != nil && ctx.Err() == nil {
				cancel(err)
			}
		}
	}()
	if err = b.open(ctx); err == nil {
		err = b.steps(ctx, targets, atOnce)
	}
	return cmp.Or(context.Cause(ctx), err) // the reason to stop, not its result
}

func (b *bench) steps(ctx context.Context, targets, atOnce []int64) error {
	for _, n := range targets {
		s := Step{Users: n, Every: every}
		if err := b.fill(ctx, &s); err != nil {
			return fmt.Errorf("fill: %w", err)
		}
		err := b.measure(ctx, &s, atOnce)
		s.print(os.Stdout) // also what was measured before an error
		if err != nil {
			return err
		}
		b.done = append(b.done, s)
		if *outFile != "" {
			f, err := os.OpenFile(*outFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			if err := errors.Join(json.NewEncoder(f).Encode(s), f.Close()); err != nil {
				return err
			}
		}
	}
	printModel(os.Stdout, b.done)
	return nil
}

func readSteps(file string) (steps []Step, err error) {
	raw, err := os.ReadFile(file)
	for d := json.NewDecoder(bytes.NewReader(raw)); err == nil; {
		var s Step
		if err = d.Decode(&s); err == nil {
			steps = append(steps, s)
		}
	}
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return steps, err
}

func numbers(list string) (out []int64, err error) {
	for s := range strings.SplitSeq(list, ",") {
		if s == "" {
			continue
		}
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 || len(out) > 0 && n <= out[len(out)-1] {
			return nil, fmt.Errorf("%q: whole numbers that grow, with commas", list)
		}
		out = append(out, n)
	}
	return out, nil
}

type bench struct {
	pool *pgxpool.Pool
	sk   *shinkai.Shinkai
	st   shinkai.Store
	dev  []byte
	form []form // what real accounts look like
	real []string
	done []Step
	n    atomic.Int64
}

func connect(ctx context.Context, conns int32, set map[string]string) (*pgxpool.Pool, error) {
	pc, err := pgxpool.ParseConfig(*dsn)
	if err != nil {
		return nil, errors.New("-dsn is not valid")
	}
	pc.MaxConns = conns
	pc.ConnConfig.RuntimeParams["search_path"] = schema + ",public"
	maps.Copy(pc.ConnConfig.RuntimeParams, set)
	return pgxpool.NewWithConfig(ctx, pc)
}

// space is an error when the run has to stop.
func (b *bench) space(ctx context.Context) error {
	free, err := freeBytes()
	if err != nil {
		return err
	}
	used, err := one[int64](ctx, b.pool, `SELECT pg_database_size(current_database()) + (SELECT coalesce(sum(size), 0)::bigint FROM pg_ls_waldir())`)
	if err != nil {
		return err
	}
	return enough(float64(used), free, 0)
}

func freeBytes() (float64, error) {
	var fs syscall.Statfs_t
	err := syscall.Statfs(*disk, &fs)
	return float64(fs.Bavail) * float64(fs.Bsize), err
}

// enough checks the limits of the disk, for used bytes now and more bytes to come.
func enough(used, free, more float64) error {
	if used+more > *maxGB*gb || free-more < *minFree*gb {
		return fmt.Errorf("disk: %s used, %s more needed, %s free; the limits are -max-gb %.0f and -min-free-gb %.0f",
			human(used), human(more), human(free), *maxGB, *minFree)
	}
	return nil
}

func one[T any](ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) (v T, err error) {
	err = pool.QueryRow(ctx, sql, args...).Scan(&v)
	return v, err
}

// open makes the schema with the package, and a few real accounts to copy the form from.
func (b *bench) open(ctx context.Context) error {
	if _, err := b.pool.Exec(ctx, `CREATE SCHEMA IF NOT EXISTS `+schema+`;
CREATE EXTENSION IF NOT EXISTS pgstattuple SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pg_buffercache SCHEMA public;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements SCHEMA public;
CREATE TABLE IF NOT EXISTS scale_chunks (n bigint PRIMARY KEY)`); err != nil {
		return err
	}
	if err := shinkai.Migrate(ctx, b.pool); err != nil {
		return err
	}
	b.st = shinkai.PGX(b.pool)
	if err := b.start(ctx); err != nil {
		return err
	}
	// Emails of 14 to 34 letters. Real ones are about 23 long.
	for i := range 21 {
		email := strings.Repeat("a", i+2) + "@example.com" // not verified, so it may be there twice
		id, err := b.sk.Account.Create(ctx, map[string]any{"email": email}, shinkai.WithPassword(password))
		if err != nil {
			return err
		}
		var f form
		if err := b.pool.QueryRow(ctx, `SELECT a.password_hash, i.data->>'email', a.key_id
FROM shinkai_accounts a JOIN shinkai_identity i ON i.account_id = a.id WHERE a.id = $1`, id).Scan(&f.Password, &f.Email, &f.Key); err != nil {
			return err
		}
		b.form = append(b.form, f)
	}
	return nil
}

func (b *bench) start(ctx context.Context) (err error) {
	key := sha256.Sum256([]byte("shinkai scale: made-up data only"))
	b.sk, err = shinkai.New(ctx, shinkai.Config{Store: b.st, MasterKey: key[:], Logger: slog.New(slog.DiscardHandler)})
	return err
}

type form struct {
	Password, Email string
	Key             int64
}

// like is random text of the same form: mc:<alg>:v1:<base64 of as many bytes>.
func like(sealed string, r io.Reader) string {
	i := strings.LastIndexByte(sealed, ':') + 1
	raw, err := base64.StdEncoding.DecodeString(sealed[i:])
	if err != nil {
		panic(err) // the package changed its form
	}
	io.ReadFull(r, raw)
	return sealed[:i] + base64.StdEncoding.EncodeToString(raw)
}

// value is what account n has: 32 bytes that look random and can be calculated again, so finding a known account
// needs no read that would warm the cache.
func value(kind string, n int64) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("shinkai scale "+kind+" "), uint64(n)))
	return h[:]
}

func accessToken(n int64) (token string, hash []byte) {
	raw := value("access", n)
	h := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(raw), h[:]
}

func (b *bench) fill(ctx context.Context, s *Step) error {
	var have, bytes int64
	if err := b.pool.QueryRow(ctx, `SELECT count(*) * $1, pg_database_size(current_database()) FROM scale_chunks`, chunk).Scan(&have, &bytes); err != nil {
		return err
	}
	if s.Users%(chunk*every) != 0 || have > s.Users {
		return fmt.Errorf("%d accounts are there; -fill needs more, and thousands (use -drop to begin again)", have)
	}
	free, err := freeBytes()
	if err != nil {
		return err
	}
	perUser := 1000.0 // 840 measured at 1M
	if err := enough(float64(bytes), free, float64(s.Users-have)*perUser+32*gb); err != nil {
		return err
	}
	rows, err := b.pool.Query(ctx, `SELECT g FROM generate_series(0, $1::bigint - 1) g WHERE NOT EXISTS (SELECT 1 FROM scale_chunks WHERE n = g)`, s.Users/chunk)
	if err != nil {
		return err
	}
	todo, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	pool, err := connect(ctx, int32(*workers), map[string]string{"session_replication_role": "replica", "synchronous_commit": "off"})
	if err != nil {
		return err
	}
	defer pool.Close()

	var next, ready atomic.Int64
	var failure atomic.Pointer[error]
	var wg sync.WaitGroup
	begin, last := time.Now(), time.Now()
	var mu sync.Mutex
	var rates []string
	part := max(1, int64(len(todo))/10)
	for range *workers {
		wg.Go(func() {
			r := rand.NewChaCha8([32]byte(value("seed", rand.Int64())))
			for failure.Load() == nil {
				i := next.Add(1) - 1
				if i >= int64(len(todo)) {
					return
				}
				if err := b.copyChunk(ctx, pool, todo[i], r); err != nil {
					failure.Store(&err)
					return
				}
				if n := ready.Add(1); n%part == 0 {
					mu.Lock()
					rate := float64(part*chunk) / time.Since(last).Seconds()
					rates, last = append(rates, fmt.Sprintf("%.0f", rate)), time.Now()
					fmt.Fprintf(os.Stderr, "%s filled %d of %d new, %.0f a second\n", last.Format(time.TimeOnly), n*chunk, len(todo)*chunk, rate)
					mu.Unlock()
				}
			}
		})
	}
	wg.Wait()
	if e := failure.Load(); e != nil {
		return *e
	}
	took := time.Since(begin)
	begin = time.Now()
	if _, err := b.pool.Exec(ctx, "VACUUM ANALYZE"); err != nil {
		return err
	}
	s.Fill = fmt.Sprintf("%d accounts by COPY in %s with %d connections, all indexes on, no foreign key checks, synchronous_commit off. Accounts a second in each tenth: %s. VACUUM ANALYZE %s",
		len(todo)*chunk, took.Round(time.Second), *workers, strings.Join(rates, " "), time.Since(begin).Round(time.Second/10))
	return nil
}

// copyChunk writes a thousand accounts in one transaction, so a stopped run has no half chunks.
func (b *bench) copyChunk(ctx context.Context, pool *pgxpool.Pool, c int64, r io.Reader) error {
	return pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		ids := make([]uuid.UUID, chunk)
		for i := range ids {
			ids[i] = uuid.Must(uuid.NewV7())
		}
		now := time.Now()
		put := func(table string, step int, columns []string, row func(i int, n int64) []any) error {
			_, err := tx.CopyFrom(ctx, pgx.Identifier{schema, table}, columns, pgx.CopyFromSlice(chunk/step, func(i int) ([]any, error) {
				return row(i*step, c*chunk+int64(i*step)), nil
			}))
			return err
		}
		of := func(n int64) form { return b.form[n%int64(len(b.form))] }
		point := make([]byte, 65)
		if _, err := tx.Exec(ctx, `INSERT INTO scale_chunks VALUES ($1)`, c); err != nil {
			return err
		}
		return cmp.Or(
			put("shinkai_accounts", 1, []string{"id", "status", "password_hash", "key_id"}, func(i int, n int64) []any {
				return []any{ids[i], "active", like(of(n).Password, r), of(n).Key}
			}),
			put("shinkai_identity", 1, []string{"account_id", "data", "key_id"}, func(i int, n int64) []any {
				return []any{ids[i], `{"email": "` + like(of(n).Email, r) + `"}`, of(n).Key}
			}),
			put("shinkai_identifiers", 1, []string{"account_id", "field", "lookup_hash", "verified_at"}, func(i int, n int64) []any {
				return []any{ids[i], "email", value("email", n), now}
			}),
			put("shinkai_sessions", every, []string{"account_id", "device_type", "slot", "id", "session_version", "device_key",
				"access_hash", "refresh_hash", "expires_at", "aal", "methods"}, func(i int, n int64) []any {
				io.ReadFull(r, point)
				_, access := accessToken(n)
				return []any{ids[i], "web", int16(1), uuid.Must(uuid.NewV7()), 1, slices.Clone(point), access, value("refresh", n),
					now.Add(300 * 24 * time.Hour), int16(1), []string{shinkai.MethodPassword}}
			}),
			put("shinkai_devices", every, []string{"account_id", "device_key_hash", "last_login_at"}, func(i int, n int64) []any {
				return []any{ids[i], value("device", n), now}
			}),
		)
	})
}

func (s Step) print(w io.Writer) {
	fmt.Fprintf(w, "\n## MEASURED with %d accounts\n\nFilled: %s\n", s.Users, s.Fill)
	for _, f := range s.Facts {
		fmt.Fprintf(w, "- %s: %s\n", f[0], f[1])
	}
	fmt.Fprint(w, "\n| call | callers | a second | p50 ms | p99 ms | errors | CPU client | CPU database | hits/call | reads/call | WAL/call | waits of the database |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, r := range s.Results {
		fmt.Fprintf(w, "| %s | %d | %.0f | %.2f | %.2f | %d | %.1f | %.1f | %.1f | %.2f | %s | %s |\n", r.Name, r.Callers, r.PerSec,
			r.P50, r.P99, r.Errors, r.CPU, r.DBCPU, r.Hits, r.Reads, human(r.WAL), r.Waits)
	}
	fmt.Fprint(w, "\n| table or index | rows | size | bytes per row | bytes per account | depth | pages an inner page points to | leaf full |\n|---|---|---|---|---|---|---|---|\n")
	var sum float64
	for _, r := range s.Rels {
		sum += float64(r.Bytes)
		fmt.Fprintf(w, "| %s | %d | %s | %.0f | %.1f |", r.Name, r.Rows, human(float64(r.Bytes)), r.perRow(), float64(r.Bytes)/float64(s.Users))
		if r.Index {
			fmt.Fprintf(w, " %d | %.0f | %.0f%% |\n", r.Levels, r.fanout(), r.Density)
		} else {
			fmt.Fprintln(w, " | | |")
		}
	}
	fmt.Fprintf(w, "| **all** | | %s | | %.0f | | | |\n\nStatements that read a whole table or index:\n\n", human(sum), sum/math.Max(1, float64(s.Users)))
	for _, p := range s.Plans {
		fmt.Fprintln(w, "-", p)
	}
}

var signIP atomic.Int64

// login is a real first step with a new device, each from its own IP.
func (b *bench) login(ctx context.Context, email string) error {
	d, err := device.New()
	if err != nil {
		return err
	}
	n := signIP.Add(1)
	body, err := json.Marshal(shinkai.LoginInput{Method: shinkai.MethodPassword, Identifier: email, Password: password,
		Device: shinkai.Device(d.FirstStep("mobile", time.Now()))})
	if err != nil {
		return err
	}
	res, err := b.sk.Login.Start(ctx, shinkai.SignedCall{IP: fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, n&255),
		Body: body, Signature: d.SignCall("shinkai/v1/login", body)})
	if err != nil {
		return err
	}
	if res.SignedIn == nil {
		return errors.New("not signed in")
	}
	_, err = b.sk.Session.Check(ctx, string(res.SignedIn.AccessToken))
	return err
}

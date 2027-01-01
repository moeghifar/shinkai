package main

// The scenarios "share" (what does singleflight save?) and "sweep" (which session_ttl?). They run only if -run names them.

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

var (
	old       = flag.String("old", "", "share: measure this binary too, in turn with the other one, without a cache setting")
	cacheTTL  = flag.String("ttl", "", "session_ttl for all scenarios, such as 5s; empty: no cache block in the settings")
	cacheMax  = flag.Int("max", 100_000, "session_max, used with a session_ttl")
	delays    = flag.String("delays", "0s,1ms,5ms", "share: artificial round trips to the database")
	rate      = flag.Float64("rate", 1200, "share and sweep: session checks per second of the open loads")
	burst     = flag.Int("k", 6, "checks at once when a page opens")
	think     = flag.Duration("think", 30*time.Second, "mean time between two pages of one user")
	zipf      = flag.Float64("zipf", 1, "exponent of the Zipf pattern: user number r asks 1/r^s as often as the first")
	seedNo    = flag.Uint64("seed", 1, "seed of the access patterns")
	ttls      = flag.String("ttls", "0s,250ms,500ms,1s,2s,5s,10s,30s,60s", "sweep: values of session_ttl")
	sweepFile = flag.String("sweep", "sweep.json", "sweep: write the results here")
	analyse   = flag.String("analyse", "", "only print the best session_ttl for this file of a sweep")
)

const rounds = 3 // every point is measured this often

// ---- access patterns

// arrival is one check: when it is due, and whose token it has.
type arrival struct {
	at  time.Duration
	who int32
}

type pattern struct {
	name  string
	k     int                  // checks at once
	pick  func(*rand.Rand) int // who opens the next page
	share []float64            // how often each user does, as a part of all; only for steady
}

func (b *bench) patterns() (uniform, zipfian, pages, hot pattern, err error) {
	n := len(b.check)
	users := int(math.Round(*rate / float64(*burst) * think.Seconds()))
	if users < 1 || users > n {
		return uniform, zipfian, pages, hot, fmt.Errorf("-rate, -k and -think need %d users, but there are %d accounts", users, n)
	}
	return zipfPattern("uniform", 1, n, 0), zipfPattern(fmt.Sprintf("zipf %g", *zipf), 1, n, *zipf),
		zipfPattern(fmt.Sprintf("pages of %d", *burst), *burst, users, 0), zipfPattern("one hot token", 1, 1, 0), nil
}

// zipfPattern with exponent 0: every user opens pages equally often.
func zipfPattern(name string, k, users int, s float64) pattern {
	share := zipfShares(users, s)
	sums := slices.Clone(share)
	for i := 1; i < users; i++ {
		sums[i] += sums[i-1]
	}
	return pattern{name, k, func(r *rand.Rand) int { return min(sort.SearchFloat64s(sums, r.Float64()), users-1) }, share}
}

// zipfShares is how often each user asks, as a part of all. rand.Zipf can't do exponents up to 1.
func zipfShares(n int, s float64) []float64 {
	p, sum := make([]float64, n), 0.0
	for i := range p {
		p[i] = math.Pow(float64(i+1), -s)
		sum += p[i]
	}
	for i := range p {
		p[i] /= sum
	}
	return p
}

// arrivals plans an open load before it starts, so a slow server changes nothing in it. Pages open at random moments
// (Poisson) at a fixed mean rate, each for a random user. For one user this is the same as thinking for an
// exponential time with mean users/rate between two pages.
func arrivals(p pattern, perSecond float64, length time.Duration, seed uint64) (plan []arrival) {
	r := rand.New(rand.NewPCG(seed, 0))
	for t := 0.0; ; {
		t += r.ExpFloat64() / (perSecond / float64(p.k))
		at := time.Duration(t * 1e9)
		if at >= length {
			return plan
		}
		who := int32(p.pick(r))
		for range p.k {
			plan = append(plan, arrival{at, who})
		}
	}
}

// steady is a warm-up of length ttl that leaves a cache as it is after a very long time. An empty cache would not do:
// all entries start together and then end together, which is up to 8% wrong for many lifetimes. In the long run a user
// with μ pages per second has an entry for μT/(1+μT) of the time, and its age is uniform between 0 and T. So that part
// of the users asks once, at a random moment. The others don't ask: for a Poisson process waiting has no memory.
func steady(p pattern, perSecond float64, ttl time.Duration, seed uint64) (plan []arrival) {
	r := rand.New(rand.NewPCG(seed, 2))
	for who, share := range p.share {
		x := share * perSecond / float64(p.k) * ttl.Seconds()
		if r.Float64() < x/(1+x) {
			plan = append(plan, arrival{time.Duration(r.Float64() * float64(ttl)), int32(who)})
		}
	}
	slices.SortFunc(plan, func(a, b arrival) int { return cmp.Compare(a.at, b.at) })
	return plan
}

// sweepPlan is the steady start, two seconds of the load for the server to settle, and the parts to measure.
func sweepPlan(p pattern, perSecond float64, ttl, shortest time.Duration, seed uint64) (plan []arrival, ends []time.Duration) {
	ends = []time.Duration{ttl + 2*time.Second}
	for i := range rounds {
		ends = append(ends, ends[i]+max(shortest, ttl))
	}
	plan = steady(p, perSecond, ttl, seed)
	for _, a := range arrivals(p, perSecond, ends[rounds]-ttl, seed) {
		plan = append(plan, arrival{a.at + ttl, a.who})
	}
	return plan, ends
}

// ---- measuring

// ask is a session check for the token of person who.
func (b *bench) ask(c *conn, who int) string {
	who = who * 7919 % len(b.check) // neighbours in a pattern are not neighbours in the tables
	status, body, err := c.do(b.check[who])
	out := outcome(200, status, body, err)
	if out == "ok" && !strings.Contains(string(body), b.people[who].String()) {
		return "wrong person"
	}
	return out
}

// queries is how often the database ran the statement of the session check, ever.
func (b *bench) queries() (n int64) {
	if err := b.pool.QueryRow(b.ctx, `SELECT coalesce(sum(calls), 0)::bigint FROM public.pg_stat_statements
WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database())
  AND ltrim(query, E' \n\t') LIKE 'SELECT%' AND query LIKE $1`, "%access_hash = $1%").Scan(&n); err != nil {
		b.bad("pg_stat_statements: %v", err)
	}
	return n
}

// countQueries resets the numbers of this database only: others may use the same server.
func (b *bench) countQueries() error {
	_, err := b.pool.Exec(b.ctx, `CREATE EXTENSION IF NOT EXISTS pg_stat_statements SCHEMA public`)
	if err == nil {
		_, err = b.pool.Exec(b.ctx, `SELECT public.pg_stat_statements_reset(0, (SELECT oid FROM pg_database WHERE datname = current_database()), 0)`)
	}
	return err
}

// ready warms the server up, and makes sure that the statement is still found.
func (b *bench) ready() error {
	from := b.queries()
	b.warm()
	if b.queries() == from {
		return errors.New("pg_stat_statements does not show the statement of the session check")
	}
	return nil
}

// sleepUntil is exact to some microseconds on a thread from exactThread. time.Sleep is up to 1 ms late.
func sleepUntil(t time.Time) {
	for d := time.Until(t); d > 0; d = time.Until(t) { // signals end the sleep early
		ts := syscall.NsecToTimespec(d.Nanoseconds())
		syscall.Nanosleep(&ts, nil)
	}
}

// exactThread keeps the goroutine on a thread of its own, which the kernel wakes up without its usual 50 µs of slack.
func exactThread() {
	runtime.LockOSThread() // never unlocked: the thread ends with the goroutine
	syscall.RawSyscall(syscall.SYS_PRCTL, 29 /* PR_SET_TIMERSLACK */, 1, 0)
}

// play runs a plan and returns one result for each part of it that ends at one of ends. The first part is the warm-up:
// it has no result. Latency counts from the planned time (no coordinated omission).
func (b *bench) play(scenario, name, addr string, plan []arrival, ends []time.Duration, ask func(*conn, int) string) ([]*Result, error) {
	const conns = 256
	type snap struct {
		at      time.Time
		use     usage
		queries int64
		rss     float64
	}
	look := func() (s snap) {
		s.use = b.usage()
		s.at = time.Now()
		if b.srv != nil {
			s.queries, s.rss = b.queries(), memOf(b.srv.cmd.Process.Pid, "VmRSS")
		}
		return s
	}
	due := make(chan int, len(plan)) // room for all: the clock below never waits for a connection
	took := make([]time.Duration, len(plan))
	wrong := map[int]string{}
	var mu sync.Mutex
	runtime.GC()
	begin := time.Now().Add(10 * time.Millisecond)
	go func() {
		exactThread()
		defer close(due)
		for i, a := range plan {
			if sleepUntil(begin.Add(a.at)); b.ctx.Err() != nil {
				return
			}
			due <- i
		}
	}()
	var wg sync.WaitGroup
	for range conns {
		wg.Go(func() {
			c := &conn{addr: addr}
			defer c.close()
			for i := range due {
				out := ask(c, int(plan[i].who))
				if took[i] = time.Since(begin.Add(plan[i].at)); out != "ok" {
					mu.Lock()
					wrong[i] = out
					mu.Unlock()
				}
			}
		})
	}
	var snaps []snap
	for _, end := range ends[:len(ends)-1] {
		time.Sleep(time.Until(begin.Add(end)))
		snaps = append(snaps, look())
	}
	wg.Wait() // the last part ends with its last answer, so that a server that can't keep up is not cut off
	snaps = append(snaps, look())
	if b.ctx.Err() != nil {
		return nil, b.ctx.Err()
	}

	var rows []*Result
	n := 0 // looking takes some ms, so a part goes from one look to the next, not from end to end
	for n < len(plan) && plan[n].at < snaps[0].at.Sub(begin) {
		n++
	}
	for w := 1; w < len(ends); w++ {
		r := &Result{Scenario: scenario, Name: name, Conns: conns, Rate: *rate, Outcomes: map[string]int{}}
		var times []time.Duration
		for ; n < len(plan) && plan[n].at < snaps[w].at.Sub(begin); n++ {
			r.Requests++
			if out, bad := wrong[n]; bad {
				r.Outcomes[out]++
				r.Errors++
				b.bad("%s %s: unexpected answer: %s", scenario, name, out)
				continue
			}
			r.Outcomes["ok"]++
			times = append(times, took[n])
		}
		x, y := snaps[w-1], snaps[w]
		r.PerSecond = float64(r.Requests) / y.at.Sub(x.at).Seconds()
		slices.Sort(times)
		r.P50, r.P95, r.P99, r.Max = at(times, .50), at(times, .95), at(times, .99), at(times, 1)
		b.cost(r, x.use, y.use, y.at.Sub(x.at))
		r.Queries, r.RSS = float64(y.queries-x.queries)/float64(max(r.Requests, 1)), y.rss
		r.Note = fmt.Sprintf("%.4f queries/request", r.Queries)
		rows = append(rows, b.add(r))
	}
	return rows, nil
}

// closed goes flat out: 256 connections ask as fast as they get answers, in the order of the pattern.
func (b *bench) closed(name string, p pattern) {
	r := rand.New(rand.NewPCG(*seedNo, 1))
	order := make([]int, 0, 1<<20)
	for len(order) < cap(order)-p.k {
		who := p.pick(r)
		for range p.k {
			order = append(order, who)
		}
	}
	from := b.queries()
	row := b.run("share", load{name: name, conns: 256, time: *secs, prep: func(int) []byte { return nil },
		do: func(c *conn, i int, _ []byte) string { return b.ask(c, order[i%len(order)]) }})
	row.Queries = float64(b.queries()-from) / float64(max(row.Requests, 1))
	row.Note = fmt.Sprintf("%.4f queries/request", row.Queries)
	fmt.Println("   ", row.Note)
}

// ---- a database that is farther away

// delayProxy passes every connection on to another address, and every byte rtt/2 later in each direction. Reading goes
// on while older bytes wait, so the delay does not limit the throughput; one queue per direction keeps the order.
func delayProxy(l net.Listener, to string, rtt time.Duration) {
	type chunk struct {
		due  time.Time
		data []byte
	}
	pipe := func(dst, src net.Conn) {
		queue := make(chan chunk, 4096)
		go func() {
			exactThread()
			defer dst.Close()
			for c := range queue {
				sleepUntil(c.due)
				if _, err := dst.Write(c.data); err != nil {
					src.Close() // ends the reader
				}
			}
		}()
		defer close(queue)
		buf := make([]byte, 64<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				queue <- chunk{time.Now().Add(rtt / 2), slices.Clone(buf[:n])}
			}
			if err != nil {
				return
			}
		}
	}
	for {
		a, err := l.Accept()
		if err != nil {
			return
		}
		go func() {
			z, err := net.Dial("tcp", to)
			if err != nil {
				a.Close()
				return
			}
			go pipe(a, z)
			pipe(z, a)
		}()
	}
}

// away starts a proxy to the database and checks its delay with real queries.
func (b *bench) away(rtt time.Duration) (dsnThere string, stop func(), err error) {
	if rtt == 0 {
		return *dsn, func() {}, nil
	}
	pc, err := pgx.ParseConfig(*dsn)
	if err != nil {
		return "", nil, errors.New("-dsn is not valid")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}
	go delayProxy(l, net.JoinHostPort(pc.Host, strconv.Itoa(int(pc.Port))), rtt)
	there := through(pc, l.Addr())
	var p50 [2]float64
	for i, d := range []string{*dsn, there} {
		c, err := pgx.Connect(b.ctx, d)
		if err != nil {
			return "", nil, errors.Join(err, l.Close())
		}
		var all []time.Duration
		for range 300 {
			begin := time.Now()
			if _, err := c.Exec(b.ctx, "SELECT 1"); err != nil {
				return "", nil, errors.Join(err, l.Close())
			}
			all = append(all, time.Since(begin))
		}
		c.Close(b.ctx)
		slices.Sort(all)
		p50[i] = at(all, .5)
	}
	added, want := p50[1]-p50[0], rtt.Seconds()*1000
	b.note("Proxy for a round trip of "+rtt.String(), "SELECT 1 takes %.2f ms instead of %.2f: %.2f ms more", p50[1], p50[0], added)
	if math.Abs(added-want) > max(.2, .1*want) {
		b.bad("the proxy adds %.2f ms, not %.2f", added, want)
	}
	return there, func() { l.Close() }, nil
}

// toolLimit plays the open load against a stub: the latency that this program adds by itself.
func (b *bench) toolLimit(p pattern) error {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer l.Close()
	go stub(l)
	quiet := &bench{ctx: b.ctx, check: b.check, silent: true}
	plan := arrivals(p, *rate, 3*time.Second, *seedNo)
	rows, err := quiet.play("client", "", l.Addr().String(), plan, []time.Duration{time.Second, 3 * time.Second}, func(c *conn, who int) string {
		status, body, err := c.do(b.check[who])
		return outcome(200, status, body, err)
	})
	if err != nil {
		return err
	}
	r := rows[0]
	b.note("The tool against a stub in itself, "+p.name+", "+kind(*rate), "p50 %.2f, p95 %.2f, p99 %.2f, max %.1f ms, %.2f processors", r.P50, r.P95, r.P99, r.Max, r.ClientCPU)
	if len(quiet.failed) > 0 || r.P50 > .3 || r.P99 > 3 { // it must be far below what it measures
		b.bad("the client is the bottleneck: %+v %v", r, quiet.failed)
	}
	return nil
}

// ---- scenario: what does singleflight save?

func (b *bench) share() error {
	uniform, zipfian, pages, hot, err := b.patterns()
	if err == nil {
		err = errors.Join(b.countQueries(), b.toolLimit(pages))
	}
	if err != nil {
		return err
	}
	sides := []string{"after"}
	if *old != "" {
		sides = []string{"before", "after"}
	}
	first := len(b.rows)
	for _, d := range strings.Split(*delays, ",") {
		rtt, err := time.ParseDuration(d)
		if err != nil {
			return err
		}
		there, stop, err := b.away(rtt)
		if err != nil {
			return err
		}
		defer stop()
		for round := range rounds {
			for _, side := range sides {
				if err := b.start(options{dsn: there, old: side == "before", answer: "100ms"}); err != nil {
					return err
				}
				if err := b.ready(); err != nil {
					return err
				}
				name := func(what, how string) string { return fmt.Sprintf("%s, %s, round trip %s, %s", what, how, rtt, side) }
				for _, p := range []pattern{uniform, zipfian, pages} {
					plan := arrivals(p, *rate, *secs+time.Second, *seedNo+uint64(round))
					if _, err := b.play("share", name(p.name, kind(*rate)), b.srv.addr, plan, []time.Duration{time.Second, *secs + time.Second}, b.ask); err != nil {
						return err
					}
				}
				for _, p := range []pattern{uniform, zipfian, pages, hot} {
					b.closed(name(p.name, "closed"), p)
				}
				b.run("share", b.loginLoad(name("password login", "closed"), cores, 0))
				for _, p := range []pattern{pages, hot} { // every login changes sessions: does the sharing survive it?
					var wg sync.WaitGroup
					l := b.loginLoad("logins beside", 4*cores, 0)
					l.time, l.quiet = *secs+2*time.Second, true
					wg.Go(func() { b.measured("share", l) })
					time.Sleep(time.Second)
					b.closed(name(p.name+" beside logins", "closed"), p)
					wg.Wait()
				}
				if b.ctx.Err() != nil {
					return b.ctx.Err()
				}
			}
			slices.Reverse(sides) // so that a slow change of the machine hits both alike
		}
	}
	b.tables += shareTable(b.rows[first:])
	fmt.Print(b.tables)
	return nil
}

// shareTable has the middle of the rounds, and how far the rounds are apart.
func shareTable(rows []*Result) string {
	groups := map[string][]*Result{}
	var names []string
	for _, r := range rows {
		what, side := cutLast(r.Name)
		if !slices.Contains(names, what) {
			names = append(names, what)
		}
		groups[what+side] = append(groups[what+side], r)
	}
	var w strings.Builder
	fmt.Fprintf(&w, "\n### Before and after\n\nMedian of %d rounds; ± is half of the distance between the lowest and the highest.\n\n"+
		"| What | Binary | Session queries/request | Saved | Requests/s | p50 ms | p95 ms | p99 ms | Max ms | Server CPU µs/request | Database CPU µs/request | RSS MiB |\n|---|---|---|---|---|---|---|---|---|---|---|---|\n", rounds)
	for _, what := range names {
		var before float64
		for _, side := range []string{"before", "after"} {
			g := groups[what+side]
			if len(g) == 0 {
				continue
			}
			f := func(digits int, get func(*Result) float64) string {
				mid, half := middle(g, get)
				return fmt.Sprintf("%.*f ±%.*f", digits, mid, digits, half)
			}
			queries, _ := middle(g, func(r *Result) float64 { return r.Queries })
			saved := ""
			if side == "before" {
				before = queries
			} else if before > 0 {
				saved = fmt.Sprintf("%.1f%%", 100*(1-queries/before))
			}
			fmt.Fprintf(&w, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", what, side,
				f(4, func(r *Result) float64 { return r.Queries }), saved, f(0, func(r *Result) float64 { return r.PerSecond }),
				f(2, func(r *Result) float64 { return r.P50 }), f(2, func(r *Result) float64 { return r.P95 }), f(2, func(r *Result) float64 { return r.P99 }),
				f(1, func(r *Result) float64 { return r.Max }), f(1, func(r *Result) float64 { return r.ServerCost }), f(1, func(r *Result) float64 { return r.DBCost }),
				f(0, func(r *Result) float64 { return r.RSS }))
		}
	}
	return w.String()
}

func cutLast(name string) (what, side string) {
	i := strings.LastIndex(name, ", ")
	return name[:i], name[i+2:]
}

func middle[T any](g []T, get func(T) float64) (median, half float64) {
	var v []float64
	for _, r := range g {
		v = append(v, get(r))
	}
	slices.Sort(v)
	return v[len(v)/2], (v[len(v)-1] - v[0]) / 2
}

// ---- scenario: which session_ttl?

// sweep measures every session_ttl T: a warm-up of T, then three parts of T each (at least -d). The parts follow each
// other in one server: starting again would need the warm-up again.
func (b *bench) sweep() error {
	_, zipfian, pages, _, err := b.patterns()
	if err == nil {
		err = errors.Join(b.countQueries(), b.toolLimit(pages))
	}
	if err != nil {
		return err
	}
	data := sweepData{Rate: *rate, Seed: *seedNo, Max: *cacheMax}
	if data.EntryBytes, err = b.entryBytes(); err != nil {
		return err
	}
	for _, p := range []pattern{pages, zipfian} {
		c := curve{Pattern: p.name, K: p.k, Think: think.Seconds()}
		if p.k == 1 {
			c.Think, c.Users, c.Zipf = 0, len(b.check), *zipf
		}
		for _, text := range strings.Split(*ttls, ",") {
			ttl, err := time.ParseDuration(text)
			if err != nil {
				return err
			}
			if err := b.start(options{ttl: text}); err != nil {
				return err
			}
			from := b.queries()
			plan, ends := sweepPlan(p, *rate, ttl, *secs, *seedNo)
			rows, err := b.play("sweep", fmt.Sprintf("%s, session_ttl %s", p.name, text), b.srv.addr, plan, ends, b.ask)
			if err != nil {
				return err
			}
			if b.queries() == from {
				return errors.New("pg_stat_statements does not show the statement of the session check")
			}
			pt := point{TTL: ttl.Seconds(), Simulated: simulate(plan, ttl, ends[0], ends[rounds])}
			for _, r := range rows {
				pt.Queries = append(pt.Queries, r.Queries)
				pt.P50, pt.P99 = append(pt.P50, r.P50), append(pt.P99, r.P99)
				pt.ServerCost, pt.DBCost = append(pt.ServerCost, r.ServerCost), append(pt.DBCost, r.DBCost)
			}
			c.Points = append(c.Points, pt)
		}
		data.Curves = append(data.Curves, c)
		j, _ := json.MarshalIndent(data, "", "  ") // after each pattern: a long run is not lost at the end
		if err := os.WriteFile(*sweepFile, append(j, '\n'), 0o644); err != nil {
			return err
		}
	}
	var w strings.Builder
	report(&w, data)
	fmt.Print(w.String())
	b.tables += "\n### session_ttl\n\n```\n" + w.String() + "```\n"
	return nil
}

// simulate is a cache with a fixed lifetime from the start of the entry, fed with the same plan: the part of the checks
// between from and to that need a query. Without a lifetime it is 1: it does not know how long a query runs.
func simulate(plan []arrival, ttl, from, to time.Duration) float64 {
	loaded := map[int32]time.Duration{}
	asked, queries := 0, 0
	for _, a := range plan {
		at, ok := loaded[a.who]
		miss := !ok || ttl == 0 || a.at >= at+ttl
		if miss {
			loaded[a.who] = a.at
		}
		if a.at >= from && a.at < to {
			asked++
			if miss {
				queries++
			}
		}
	}
	return float64(queries) / float64(max(asked, 1))
}

// entryBytes: how much more memory has a server that keeps all sessions than one that keeps none? With the garbage that
// Go allows itself, so it is what the machine needs, not only the size of the struct.
func (b *bench) entryBytes() (float64, error) {
	var more []float64
	for range rounds {
		var rss [2]float64
		for i, ttl := range []string{"0s", "60s"} {
			if err := b.start(options{ttl: ttl, max: len(b.check)}); err != nil {
				return 0, err
			}
			b.run("sweep", load{name: "every session once, session_ttl " + ttl, conns: 64, count: len(b.check), prep: func(int) []byte { return nil },
				do: func(c *conn, i int, _ []byte) string { return b.ask(c, i) }})
			rss[i] = memOf(b.srv.cmd.Process.Pid, "VmRSS")
		}
		more = append(more, (rss[1]-rss[0])*(1<<20)/float64(len(b.check)))
	}
	mid, half := middle(more, func(v float64) float64 { return v })
	b.note("Memory for one cached session", "%.0f ±%.0f bytes", mid, half)
	return mid, b.ctx.Err()
}

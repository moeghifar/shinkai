package main

import (
	"bytes"
	"crypto/sha256"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

func near(t *testing.T, what string, got, want, part float64) {
	t.Helper()
	if math.Abs(got-want) > part*math.Abs(want) {
		t.Errorf("%s: %.4f, want %.4f ±%.1f%%", what, got, want, 100*part)
	}
}

// The delay must be right one byte at a time, must not add up for many bytes, and must keep their order.
func TestDelayProxy(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	trips := func(addr string) (p50 float64, c net.Conn) {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(20 * time.Second))
		var all []time.Duration
		for range 200 {
			begin := time.Now()
			c.Write([]byte{1})
			if _, err := io.ReadFull(c, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
			all = append(all, time.Since(begin))
		}
		slices.Sort(all)
		return at(all, .5), c
	}
	direct, c := trips(echo.Addr().String())
	c.Close()
	for _, rtt := range []time.Duration{time.Millisecond, 5 * time.Millisecond} {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go delayProxy(l, echo.Addr().String(), rtt)
		p50, c := trips(l.Addr().String())
		defer c.Close()
		want := rtt.Seconds() * 1000
		if added := p50 - direct; added < want-.05 || added > want+.5 {
			t.Errorf("round trip %s: %.3f ms more", rtt, added)
		}
		// 64 MiB. Waiting for each 64 KiB would need more than 1000 round trips: over 5 s with 5 ms.
		data := make([]byte, 64<<20)
		rand.NewChaCha8([32]byte{1}).Read(data)
		begin := time.Now()
		go c.Write(data)
		h := sha256.New()
		if _, err := io.CopyN(h, c, int64(len(data))); err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(data); !bytes.Equal(h.Sum(nil), sum[:]) {
			t.Error("the bytes changed")
		}
		if took := time.Since(begin); rtt == 5*time.Millisecond && took > 2500*time.Millisecond {
			t.Errorf("the proxy limits the throughput: 64 MiB in %s", took)
		}
	}
}

func TestArrivals(t *testing.T) {
	p := zipfPattern("", 6, 100, 0)
	a := arrivals(p, 6000, 20*time.Second, 7)
	if !slices.Equal(a, arrivals(p, 6000, 20*time.Second, 7)) || slices.Equal(a, arrivals(p, 6000, 20*time.Second, 8)) {
		t.Error("the seed does not decide the plan")
	}
	near(t, "checks", float64(len(a)), 120_000, .03)
	// one user: exponential gaps with mean 100/1000 s, so the standard deviation is as large as the mean
	var gaps []float64
	last := map[int32]time.Duration{}
	for i := 0; i < len(a); i += 6 {
		if a[i] != a[i+5] {
			t.Fatal("a page is not 6 equal checks")
		}
		if from, ok := last[a[i].who]; ok {
			gaps = append(gaps, (a[i].at - from).Seconds())
		}
		last[a[i].who] = a[i].at
	}
	var sum, squares float64
	for _, g := range gaps {
		sum, squares = sum+g, squares+g*g
	}
	mean := sum / float64(len(gaps))
	near(t, "mean gap", mean, .1, .03)
	near(t, "deviation", math.Sqrt(squares/float64(len(gaps))-mean*mean), .1, .05)

	// Zipf with exponent 1: the first user asks 10 times as often as the tenth, and has 1/(1+1/2+...+1/1000)
	n, r, pick := make([]float64, 1000), rand.New(rand.NewPCG(1, 1)), zipfPattern("", 1, 1000, 1).pick
	for range 500_000 {
		n[pick(r)]++
	}
	near(t, "first user", n[0]/500_000, 1/7.4855, .02)
	near(t, "first to tenth", n[0]/n[9], 10, .05)
}

// A curve with a known answer: a page every 20 s, limit 60 s. μ·60 = 3, so the knee is (√4-1)·20 = 20 s.
func TestKnownKnee(t *testing.T) {
	m := curve{K: 4, Think: 20}.model(1000)
	q, slope, alive := m.at(20)
	near(t, "queries at T = 1/μ", q, 1./8, 1e-9) // half of the pages, and each is 4 checks
	near(t, "slope", slope, (1./20)/4/4, 1e-9)
	near(t, "entries", alive, 5000*(1-1/math.E), 1e-9) // 250 pages/s · 20 s = 5000 users
	knee, height := m.knee(60)
	near(t, "knee", knee, 20, 1e-6)
	near(t, "height", height, .5/.75-20./60, 1e-6)
	near(t, "best", m.best(), 20, 0)
	// saved(T) = x/(1+x), x = T/20; at 60 s 3/4. 80% of it is x/(1+x) = .6, so x = 1.5; 90%: 27/13; 95%: 57/23
	for part, x := range map[float64]float64{.8: 1.5, .9: 27. / 13, .95: 57. / 23} {
		near(t, "reach", m.reach(part, .25), 20*x, 1e-6)
	}
	if best := (curve{K: 4, Think: 600}).model(1000).best(); best != 0 {
		t.Errorf("a page every 10 minutes has no knee, but the answer is %v", best)
	}
	// the slope is the derivative, also for many different users
	z := curve{K: 1, Users: 1000, Zipf: 1}.model(500)
	a, slope, _ := z.at(3)
	b, _, _ := z.at(3.001)
	near(t, "derivative", (a-b)/.001, slope, .001)
}

// The simulated cache knows nothing of the formula, and the measured windows are those of the sweep.
func TestFormulaAgainstSimulation(t *testing.T) {
	const rate = 6000.0
	for _, c := range []curve{{K: 6, Think: 30}, {K: 1, Think: 5}, {K: 1, Users: 20_000, Zipf: 1}} {
		users := c.Users
		if c.Think > 0 {
			users = int(rate / float64(c.K) * c.Think)
		}
		p := zipfPattern("", c.K, users, c.Zipf)
		for _, ttl := range []time.Duration{time.Second, 10 * time.Second, 60 * time.Second} {
			plan, ends := sweepPlan(p, rate, ttl, 5*time.Second, 1)
			want, _, _ := c.model(rate).at(ttl.Seconds())
			for i := range rounds { // steady from the first part on
				near(t, ttl.String(), simulate(plan, ttl, ends[i], ends[i+1]), want, .025)
			}
		}
	}
}

func TestFitAndReport(t *testing.T) {
	c := curve{Pattern: "made up", K: 6, Think: 30}
	m := c.model(6000)
	for i, ttl := range []float64{0, 1, 2, 5, 10, 30, 60} {
		q, _, _ := m.at(ttl)
		if ttl == 0 {
			q = .3 // sharing without a cache misses some; the fit must not use it
		}
		noise := 1 + .01*float64(i%3-1)
		c.Points = append(c.Points, point{TTL: ttl, Queries: []float64{q * noise, q, q / noise}, P50: []float64{1}, P99: []float64{1}, ServerCost: []float64{1}, DBCost: []float64{1}})
	}
	k, think := fit(c.Points)
	near(t, "k", k, 6, .01)
	near(t, "think", think, 30, .03)
	var w strings.Builder
	report(&w, sweepData{Rate: 6000, EntryBytes: 1000, Max: 100_000, Curves: []curve{c}})
	// (√3-1)·30 = 21.96
	for _, want := range []string{"Knee: T = 21.96s", "RECOMMENDED for this pattern: session_ttl 22s"} {
		if !strings.Contains(w.String(), want) {
			t.Errorf("%q is missing in:\n%s", want, w.String())
		}
	}
	t.Log("\n" + w.String())
}

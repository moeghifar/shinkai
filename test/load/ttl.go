package main

// Which session_ttl is best? The mathematics for the results of the sweep.
//
// An entry lives T seconds from its start. A user opens pages at random moments, μ per second (Poisson). After an entry
// ends, the next page comes after 1/μ seconds on average and needs one query, so there is one query every T + 1/μ
// seconds, for μ(T + 1/μ) = 1 + μT pages. The hit ratio for single checks is h(T) = 1 - 1/(1+μT) = μT/(1+μT).
// A page makes k checks at once that share one query:
//
//	queries per check   q(T) = Σ μᵢ/(1+μᵢT) / (k Σ μᵢ)          over all users i
//	saved by a second   -q'(T) = Σ μᵢ²/(1+μᵢT)² / (k Σ μᵢ)
//	entries alive       n(T) = Σ (1-exp(-μᵢT))                  users who asked within the last T
//
// A Zipf population is the same with k = 1 and μᵢ = rate · i^-s / Σ j^-s.

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"time"
)

const (
	maxTTL   = 60.0 // seconds; the limit of the setting
	flatKnee = 0.1  // a curve that is nowhere further above the straight line has no knee
)

type sweepData struct {
	Rate       float64 // checks per second
	Seed       uint64
	Max        int // session_max
	EntryBytes float64
	Curves     []curve
}

type curve struct {
	Pattern string
	K       int     // checks at once
	Think   float64 `json:",omitempty"` // seconds between two pages of a user; Zipf has none
	Users   int     `json:",omitempty"` // Zipf only
	Zipf    float64 `json:",omitempty"`
	Points  []point
}

// point has one value for each part of the measurement.
type point struct {
	TTL                float64 // seconds
	Queries            []float64
	Simulated          float64
	P50, P99           []float64
	ServerCost, DBCost []float64
}

// class is a number of users that open pages equally often.
type class struct{ users, rate float64 }

type model struct {
	k       float64
	classes []class
}

func (c curve) model(rate float64) (m model) {
	m.k = float64(c.K)
	if c.Think > 0 {
		m.classes = []class{{rate / m.k * c.Think, 1 / c.Think}}
		return m
	}
	for _, p := range zipfShares(c.Users, c.Zipf) {
		m.classes = append(m.classes, class{1, p * rate / m.k})
	}
	return m
}

// at gives queries per check, how fast they fall with T, and the entries alive.
func (m model) at(t float64) (q, slope, alive float64) {
	pages := 0.0
	for _, c := range m.classes {
		miss := 1 / (1 + c.rate*t)
		q += c.users * c.rate * miss
		slope += c.users * c.rate * c.rate * miss * miss
		alive += c.users * -math.Expm1(-c.rate*t)
		pages += c.users * c.rate
	}
	return q / (m.k * pages), slope / (m.k * pages), alive
}

// first finds where a rising function reaches 0 between 0 and maxTTL.
func first(f func(t float64) float64) float64 {
	low, high := 0.0, maxTTL
	for range 50 {
		if mid := (low + high) / 2; f(mid) < 0 {
			low = mid
		} else {
			high = mid
		}
	}
	return high
}

// reach is the T that saves this part of what maxTTL saves; q0 is without a cache.
func (m model) reach(part, q0 float64) float64 {
	end, _, _ := m.at(maxTTL)
	return first(func(t float64) float64 { q, _, _ := m.at(t); return q0 - q - part*(q0-end) })
}

// knee is the point of the curve "saved" that is highest above the straight line from T = 0 to T = limit, both axes
// scaled to 1 (the Kneedle method). There the curve is as steep as the line, which has one solution because the curve
// only gets flatter. For one class it is T = (√(1+μ·limit) - 1)/μ. Before it a second of T saves more than the average
// second does, after it less. height is the distance to the line: small means that there is no real knee.
func (m model) knee(limit float64) (t, height float64) {
	q0, _, _ := m.at(0) // of the model: checks at once share a query already, T only adds to that
	end, _, _ := m.at(limit)
	t = first(func(t float64) float64 { _, slope, _ := m.at(t); return (q0-end)/limit - slope })
	q, _, _ := m.at(t)
	return t, (q0-q)/(q0-end) - t/limit
}

// best is the knee in whole seconds, or 0: no knee, so no lifetime is better than its neighbours, and none is needed.
func (m model) best() float64 {
	if t, height := m.knee(maxTTL); height >= flatKnee {
		return max(1, math.Round(t))
	}
	return 0
}

// fit finds k and the think time from the measurement alone: 1/q(T) = k + (k/think)·T is a straight line. Weighted with
// q², because the error of q is about the same part of q everywhere. Only for users who are all alike.
func fit(points []point) (k, think float64) {
	var w, x, y, xx, xy float64
	for _, p := range points {
		for _, q := range p.Queries {
			if p.TTL == 0 || q == 0 {
				continue
			}
			v := q * q
			w, x, y, xx, xy = w+v, x+v*p.TTL, y+v/q, xx+v*p.TTL*p.TTL, xy+v*p.TTL/q
		}
	}
	slope := (w*xy - x*y) / (w*xx - x*x)
	k = (y - slope*x) / w
	return k, k / slope
}

func self(v float64) float64 { return v }

func analyseFile(w io.Writer, name string) error {
	j, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	var d sweepData
	if err := json.Unmarshal(j, &d); err != nil {
		return err
	}
	report(w, d)
	return nil
}

func seconds(t float64) string {
	return time.Duration(t * float64(time.Second)).Round(10 * time.Millisecond).String()
}

func report(w io.Writer, d sweepData) {
	fmt.Fprintf(w, "%.0f checks/s, %.0f bytes for each cached session, session_max %d\n", d.Rate, d.EntryBytes, d.Max)
	for _, c := range d.Curves {
		m := c.model(d.Rate)
		q0, _, _ := m.at(0)
		if i := slices.IndexFunc(c.Points, func(p point) bool { return p.TTL == 0 }); i >= 0 {
			q0, _ = middle(c.Points[i].Queries, self) // measured: sharing without a cache is not perfect
		}
		fmt.Fprintf(w, "\n%s", c.Pattern)
		if c.Think > 0 {
			fmt.Fprintf(w, ", one page of a user every %s on average", seconds(c.Think))
		}
		fmt.Fprintf(w, "\n%8s  %-15s %8s %8s %7s %11s %8s %7s %9s %8s  %s\n", "T", "queries/check", "simul.", "formula", "saved", "next second", "entries", "MiB", "ended s.", "p50/p99", "CPU µs server/db")
		worst := 0.0
		for _, p := range c.Points {
			q, half := middle(p.Queries, self)
			want, slope, alive := m.at(p.TTL)
			mib := alive * d.EntryBytes / (1 << 20)
			if p.TTL > 0 {
				worst = max(worst, math.Abs(q/want-1))
			}
			p50, _ := middle(p.P50, self)
			p99, _ := middle(p.P99, self)
			server, _ := middle(p.ServerCost, self)
			db, _ := middle(p.DBCost, self)
			fmt.Fprintf(w, "%8s  %.4f ±%.4f  %8.4f %8.4f %6.1f%% %10.2f%% %8.0f %7.1f %4.1f/%-4.0f %4.2f/%-4.2f %.0f/%.0f\n", seconds(p.TTL), q, half, p.Simulated, want,
				100*(1-q/q0), 100*slope/q0, alive, mib, p.TTL/2, p.TTL, p50, p99, server, db)
		}
		fmt.Fprintf(w, "The formula is at most %.1f%% away from the measured median (T > 0).\n", 100*worst)
		if c.Think > 0 && len(c.Points) > 2 {
			k, think := fit(c.Points)
			fmt.Fprintf(w, "From the measurement alone: %.2f checks share a query (given: %d), a page every %.1f s (given: %.1f).\n", k, c.K, think, c.Think)
		}
		fmt.Fprintf(w, "Part of the saving at %.0f s:", maxTTL)
		for _, part := range []float64{.8, .9, .95} {
			fmt.Fprintf(w, "  %.0f%% at T = %s", part*100, seconds(m.reach(part, q0)))
		}
		t, height := m.knee(maxTTL)
		half, _ := m.knee(maxTTL / 2)
		q, _, alive := m.at(t)
		fmt.Fprintf(w, "\nKnee: T = %s, %.2f above the straight line. %.1f%% saved, %.0f entries. If 30 s were the longest T: %s.\n", seconds(t), height, 100*(1-q/q0), alive, seconds(half))
		if best := m.best(); best > 0 {
			q, _, alive := m.at(best)
			fmt.Fprintf(w, "RECOMMENDED for this pattern: session_ttl %.0fs, session_max at least %.0f (twice the entries alive). %.4f queries/check. An ended session stays valid %.1f s on average, at most %.0f s.\n",
				best, 2*alive, q, best/2, best)
		} else {
			fmt.Fprintf(w, "RECOMMENDED for this pattern: session_ttl 0s. The curve is nearly straight, so no T is better than the next one.\n")
		}
	}
	fmt.Fprint(w, "\nThe answer depends on how often one user opens a page AT ONE SERVER: with n servers behind an even balancer it is n times rarer.\n"+
		"The number of checks at once does not move the knee: it only makes both sides smaller, because sharing already saves (k-1)/k.\n"+
		"Left out: checks of one page that are spread over time. A T just above that spread joins them.\n"+
		"\nT, and queries/check without a cache → with it:\n  a page every")
	bursts := []int{1, 3, 6, 10}
	for _, k := range bursts {
		fmt.Fprintf(w, "%22s", fmt.Sprintf("%d at once", k))
	}
	for _, s := range []float64{1, 5, 10, 30, 60, 120, 300} {
		fmt.Fprintf(w, "\n%14s", seconds(s))
		for _, k := range bursts {
			m := curve{K: k, Think: s}.model(d.Rate)
			best := m.best()
			q0, _, _ := m.at(0)
			q, _, _ := m.at(best)
			fmt.Fprintf(w, "%22s", fmt.Sprintf("%.0fs %.3f→%.3f", best, q0, q))
		}
	}
	fmt.Fprint(w, "\n0s: no knee. session_max: at most pages/s · T entries are alive, whatever the pattern is.\n")
}

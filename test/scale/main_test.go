package main

import (
	"math"
	"math/rand/v2"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

func near(t *testing.T, name string, got, want float64) {
	t.Helper()
	if math.Abs(got-want) > math.Abs(want)*.001 {
		t.Errorf("%s = %v, want %v", name, got, want)
	}
}

func TestModel(t *testing.T) {
	for _, c := range []struct {
		leaves, fanout float64
		levels         int
		inner          float64
	}{{1, 100, 1, 0}, {2, 100, 2, 1}, {100, 100, 2, 1}, {101, 100, 3, 3}, {1e6, 100, 4, 10101}} {
		if l, p := tree(c.leaves, c.fanout); l != c.levels || p != c.inner {
			t.Errorf("tree(%v, %v) = %d, %v", c.leaves, c.fanout, l, p)
		}
	}
	near(t, "fanout", Rel{Leaf: 1e6, Internal: 10101}.fanout(), 100)
	near(t, "days", days(1e10, 1e10/day), 1)
	near(t, "20 CPU years", hashDays(1e10, .064, 1)/365.25, 20.28)
	near(t, "same hash", sameHash(1e10, 256), 4.318e-58)
	near(t, "same id", sameUUID(4096e3, 2), math.Exp2(-62))

	r := Rel{Index: true, Rows: 1000, Bytes: 72_000, Density: 72}
	low, mid, high := r.size(1e6)
	near(t, "90% full", low, 57.6e6)
	near(t, "as measured", mid, 72e6)
	near(t, "half full", high, 103.68e6)
	if low, mid, _ := (Rel{Index: true, Rows: 1, Bytes: 10, Density: 95}).size(1); low != mid {
		t.Error("the low end is above the middle")
	}
	near(t, "one session for 10", Step{Users: 100}.rows(Rel{Rows: 10}, 1e9), 1e8)
	near(t, "trend", trend(Step{Users: 1e6, CreateSec: 100}, Step{Users: 1e7, CreateSec: 90}, 1e9), 72.9)
	near(t, "no trend", trend(Step{Users: 1e6, CreateSec: 90}, Step{Users: 1e7, CreateSec: 100}, 1e9), 100)
	if human(1.5e12) != "1.5 TB" || human(12) != "12 B" || human(2.5e15) != "2.5e+03 TB" {
		t.Error(human(1.5e12), human(12), human(2.5e15))
	}
}

func TestDiskLimits(t *testing.T) {
	for _, c := range []struct {
		used, free, more float64
		ok               bool
	}{{0, 600, 0, true}, {301, 600, 0, false}, {0, 249, 0, false}, {100, 600, 199, true}, {100, 600, 201, false}, {0, 300, 60, false}} {
		if (enough(c.used*gb, c.free*gb, c.more*gb) == nil) != c.ok {
			t.Errorf("%+v", c)
		}
	}
}

func TestNumbers(t *testing.T) {
	if n, err := numbers("1,8,32"); err != nil || len(n) != 3 || n[2] != 32 {
		t.Error(n, err)
	}
	for _, bad := range []string{"0", "-1", "x", "8,1", "1e6"} {
		if _, err := numbers(bad); err == nil {
			t.Error(bad)
		}
	}
}

func TestPercentile(t *testing.T) {
	s := []time.Duration{1e6, 2e6, 3e6, 4e6}
	if at(nil, .5) != 0 || at(s, .5) != 2 || at(s, .99) != 4 {
		t.Error(at(s, .5), at(s, .99))
	}
}

func TestLikeKeepsTheLength(t *testing.T) {
	const sealed = "mc:aes-gcm-256:v1:AAAAAAAAAAAAAAAAAAAAAAAAAA=="
	r := rand.NewChaCha8([32]byte{1})
	a, b := like(sealed, r), like(sealed, r)
	if a == b || len(a) != len(sealed) || !strings.HasPrefix(a, "mc:aes-gcm-256:v1:") {
		t.Error(a, b)
	}
}

// Every statement of the product must be found, else its plan is missing in the list without a sign.
func TestStatements(t *testing.T) {
	list, unread, err := statements("../../pkg/store_pgx.go")
	if err != nil || len(unread) > 0 {
		t.Fatal(unread, err)
	}
	all := ""
	for _, s := range list {
		all += s.SQL + "\n"
		if strings.Contains(s.SQL, "clock_timestamp") && !strings.Contains(s.SQL, "shinkai_") {
			t.Error("cut:", s.SQL)
		}
	}
	if len(list) < 55 {
		t.Errorf("only %d statements", len(list))
	}
	for _, part := range []string{"INSERT INTO shinkai_otp AS o", "o.day_sends >= $11::int", "o.day_sends >= $3::int", "a.id = $2",
		"status = 'closing' AND status_until <= now() LIMIT 100", "ON CONFLICT (kind, lookup_hash)", "FROM shinkai_factors WHERE id = $1"} {
		if !strings.Contains(all, part) {
			t.Error("missing:", part)
		}
	}
}

func TestScans(t *testing.T) {
	p := plan{Type: "Hash Join", Plans: []plan{{Type: "Seq Scan", Rel: "shinkai_sessions"},
		{Type: "Index Scan", Rel: "shinkai_accounts", Index: "shinkai_accounts_pkey", Cond: "(id = $1)"},
		{Type: "Index Only Scan", Rel: "shinkai_accounts", Index: "shinkai_accounts_pkey"}}}
	if s := p.scans(); len(s) != 2 {
		t.Error(s)
	}
}

// It needs a big database, so it runs only when asked: SHINKAI_SCALE_DEFECTS=<dsn of a database that -fill has filled>.
// Purge runs every hour in every process. It must not read every account and every session each time.
func TestPurgeReadsNoWholeTable(t *testing.T) {
	*dsn = os.Getenv("SHINKAI_SCALE_DEFECTS")
	if *dsn == "" {
		t.Skip("SHINKAI_SCALE_DEFECTS is not set")
	}
	pool, err := connect(t.Context(), 2, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	all, _, err := statements("../../pkg/store_pgx.go")
	if err != nil {
		t.Fatal(err)
	}
	purge := slices.DeleteFunc(all, func(s Statement) bool { return !regexp.MustCompile(`LIMIT 1000?\b|'closing'`).MatchString(s.SQL) })
	if len(purge) != 8 {
		t.Fatalf("%d statements, not the 8 of Purge", len(purge))
	}
	bad, err := explain(t.Context(), pool, purge)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range bad {
		if strings.Contains(x, "NO INDEX") {
			t.Error(x)
		}
	}
}

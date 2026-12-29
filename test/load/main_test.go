package main

import (
	"context"
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	var s []time.Duration
	for i := range 100 {
		s = append(s, time.Duration(i+1)*time.Millisecond)
	}
	for q, want := range map[float64]float64{.5: 50, .95: 95, .99: 99, 1: 100} {
		if got := at(s, q); got != want {
			t.Errorf("p%v = %v, want %v", q, got, want)
		}
	}
	if at(nil, .5) != 0 {
		t.Error("no samples")
	}
}

// One stall of 200 ms must show in all requests that were planned during it, not only in the one that met it.
func TestOpenLoopCountsTheWait(t *testing.T) {
	b := &bench{ctx: context.Background()}
	r := b.run("test", load{addr: "none", conns: 1, rate: 100, count: 40, prep: func(int) []byte { return nil },
		do: func(_ *conn, i int, _ []byte) string {
			if i == 0 {
				time.Sleep(200 * time.Millisecond)
			}
			return "ok"
		}})
	if r.Requests != 40 || r.P95 < 150 || r.P50 > 50 && r.P50 < 1 {
		t.Errorf("%+v", r)
	}
	if r = b.run("test", load{addr: "none", conns: 1, count: 3, prep: func(int) []byte { return nil },
		do: func(*conn, int, []byte) string { return "odd" }}); r.Errors != 3 || len(b.failed) != 1 {
		t.Errorf("unexpected answers were not reported: %+v %v", r, b.failed)
	}
}

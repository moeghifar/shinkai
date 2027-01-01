package shinkai

import (
	"crypto/sha256"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func testLimiter(at *atomic.Int64) *limiter {
	l := newLimiter(RateLimitSettings{LoginPerIP: Rate{100, time.Minute}, LoginFailuresPerIP: Rate{50, 10 * time.Minute},
		LoginPerIPAndIdentifier: Rate{3, time.Minute}, CodesPerIP: Rate{10, time.Minute}})
	for _, c := range []*rateCounter{l.logins, l.codes, l.pairs, l.failures} {
		c.now = at.Load
	}
	return l
}

func ipv4(n uint32) netip.Addr {
	return netip.AddrFrom4([4]byte(binary.BigEndian.AppendUint32(nil, n)))
}

func allowed(n int, fn func() int) (ok int) {
	for range n {
		if fn() == 0 {
			ok++
		}
	}
	return ok
}

func TestLimits(t *testing.T) {
	var at atomic.Int64
	l := testLimiter(&at)
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	if n := allowed(500, func() int { return l.login(a) }); n != 100 {
		t.Error("login:", n)
	}
	if l.login(netip.MustParseAddr("::ffff:192.0.2.1")) == 0 {
		t.Error("the same address as IPv6 has its own count")
	}
	if l.login(b) != 0 || l.code(a) != 0 {
		t.Error("another address or limit is blocked too")
	}
	if n := allowed(50, func() int { return l.code(b) }); n != 10 {
		t.Error("code:", n)
	}
	if n := allowed(50, func() int { w, _ := l.pair(a, []byte("x")); return w }); n != 3 || allowed(1, func() int { w, _ := l.pair(a, []byte("y")); return w })+allowed(1, func() int { w, _ := l.pair(b, []byte("x")); return w }) != 2 {
		t.Error("pair:", n)
	}
	for range 49 {
		l.failed(a)
	}
	if allowed(1000, func() int { return l.blocked(a) }) != 1000 {
		t.Error("blocked too early, or looking counts")
	}
	l.failed(a)
	if w := l.blocked(a); w < 600 || w > 1200 || l.blocked(b) != 0 {
		t.Error("50 failures:", w)
	}
}

func TestLimitGivenBack(t *testing.T) {
	var at atomic.Int64
	l := testLimiter(&at)
	x := []byte("x")
	left := func(ip netip.Addr) int {
		n := 0
		for w, hit := l.pair(ip, x); w == 0; w, hit = l.pair(ip, x) {
			defer l.unpair(ip, x, hit)
			n++
		}
		return n
	}
	v6 := func(net byte) netip.Addr { return netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 2, 0, net, 15: 1}) }
	for _, ip := range []netip.Addr{netip.MustParseAddr("192.0.2.1"), v6(0)} {
		for range 50 { // a right password is free
			w, hit := l.pair(ip, x)
			if l.unpair(ip, x, hit); w != 0 {
				t.Fatal(ip, "refused")
			}
		}
		l.pair(ip, x)
		l.pair(ip, x)
		_, hit := l.pair(ip, x)
		if w, _ := l.pair(ip, x); w == 0 {
			t.Fatal(ip, "not full")
		}
		l.unpair(ip, x, hit)
		l.unpair(ip, x, nil)
		if n := left(ip); n != 1 {
			t.Error(ip, "2 wrong and 1 right: places left", n)
		}
		_, hit = l.pair(ip, x)
		at.Add(130_000) // a new window: nothing to take back
		l.pair(ip, x)
		l.unpair(ip, x, hit)
		if h, _ := l.pairs.cache.GetIfPresent(rateKey{net: netOf(ip, 64), id: sha256.Sum256(x)}); h.cur != 1 {
			t.Error(ip, "a hit of an older window was taken from the new one:", h)
		}
		at.Add(200_000)
	}
	// The /48 gets its hit back too: 30 for ten /64, and right passwords from others don't use them up.
	for net := byte(20); net < 60; net++ {
		_, hit := l.pair(v6(net), x)
		l.unpair(v6(net), x, hit)
	}
	n := 0
	for net := byte(20); net < 60; net++ {
		for range 3 {
			if w, _ := l.pair(v6(net), x); w == 0 {
				n++
			}
		}
	}
	if n != 30 {
		t.Error("/48:", n)
	}
}

func TestLimitIPv6(t *testing.T) {
	var at atomic.Int64
	l := testLimiter(&at)
	ip := func(net, host byte) netip.Addr {
		return netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 0, 1, 0, net, 15: host})
	}
	i := byte(0)
	if n := allowed(500, func() int { i++; return l.login(ip(0, i)) }); n != 100 {
		t.Error("one /64:", n)
	}
	// The refused ones used up nothing of the /48.
	total := 100
	for net := byte(1); net < 30; net++ {
		total += allowed(200, func() int { return l.login(ip(net, 1)) })
	}
	if total != 1000 {
		t.Error("one /48:", total)
	}
	before := l.logins.cache.EstimatedSize()
	for net := byte(100); net < 200; net++ {
		l.login(ip(net, 1))
	}
	if after := l.logins.cache.EstimatedSize(); after != before {
		t.Error("a full /48 makes new counters:", after-before)
	}
	if l.login(netip.MustParseAddr("2001:db8:2::1")) != 0 {
		t.Error("another /48 is blocked")
	}
	for range 50 {
		l.failed(ip(1, 1))
	}
	if l.blocked(ip(1, 2)) == 0 || l.blocked(ip(2, 1)) != 0 {
		t.Error("failures per /64")
	}
}

// The told seconds are true, and long spans never hold more than the limit on average.
func TestLimitWindow(t *testing.T) {
	var at atomic.Int64
	l := testLimiter(&at)
	ip := ipv4(1)
	r := rand.New(rand.NewPCG(1, 2))
	var hits []int64
	for at.Load() < 3_600_000 {
		w := l.login(ip)
		if w == 0 {
			hits = append(hits, at.Load())
			if r.IntN(300) == 0 {
				at.Add(r.Int64N(200_000)) // a pause
			}
			continue
		}
		at.Add(int64(w)*1000 - 1001) // more than a second too early
		if w > 1 && l.login(ip) == 0 {
			t.Fatal("told to wait too long:", w)
		}
		at.Add(1001)
		if l.login(ip) != 0 {
			t.Fatal("told to wait too short:", w)
		}
		hits = append(hits, at.Load())
	}
	most := 0
	for i, j := 0, 0; j < len(hits); j++ {
		for hits[j]-hits[i] >= 60_000 {
			i++
		}
		most = max(most, j-i+1)
	}
	if most > 200 || len(hits) > 61*100 {
		t.Errorf("%d in one minute, %d in one hour", most, len(hits))
	}
}

// For any state: refused means at least 1 second, and the seconds are the smallest that are enough.
func TestLimitSeconds(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 4))
	for range 100_000 {
		max, per := 1+r.Int64N(20), 1000*(1+r.Int64N(100))
		h := rateHits{prev: r.Int64N(max + 3), cur: r.Int64N(max + 3)}
		now := r.Int64N(per)
		w := int64(h.wait(now, per, max))
		then := func(s int64) int { return h.at(now+s*1000, per).wait(now+s*1000, per, max) }
		if w < 0 || then(w) != 0 || (w > 0 && then(w-1) == 0) || (w == 0) != (h.prev*(per-now)+h.cur*per <= (max-1)*per) {
			t.Fatalf("%+v max %d per %d now %d: %d", h, max, per, now, w)
		}
	}
}

func TestLimitParallel(t *testing.T) {
	var at atomic.Int64
	l := testLimiter(&at)
	for name, fn := range map[string]func() int{
		"4": func() int { return l.login(ipv4(1)) },
		"6": func() int { return l.login(netip.MustParseAddr("2001:db8::1")) },
	} {
		var ok atomic.Int64
		var wg sync.WaitGroup
		for range 1000 {
			wg.Go(func() {
				if fn() == 0 {
					ok.Add(1)
				}
			})
		}
		wg.Wait()
		if ok.Load() != 100 {
			t.Errorf("IPv%s: %d of 1000 passed", name, ok.Load())
		}
	}
}

// A flood of addresses seen once doesn't free one that is blocked, and memory stays bounded.
func TestLimitFlood(t *testing.T) {
	var at atomic.Int64
	l := testLimiter(&at)
	bad := ipv4(7)
	for range 50 {
		l.failed(bad)
	}
	for allowed(1, func() int { w, _ := l.pair(bad, []byte("x")); return w }) == 1 {
	}
	for i := range uint32(150_000) {
		l.failed(ipv4(1<<24 + i))
		l.pair(ipv4(1<<24+i), []byte("x"))
	}
	if w, _ := l.pair(bad, []byte("x")); l.blocked(bad) == 0 || w == 0 {
		t.Error("the flood freed a blocked address")
	}
	l.failures.cache.CleanUp()
	if n := l.failures.cache.EstimatedSize(); n > countersPerKind {
		t.Error(n, "counters")
	}
}

func BenchmarkLimiterOneIP(b *testing.B) {
	l := testLimiter(new(atomic.Int64))
	l.logins.max = 1 << 40
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			l.login(ipv4(1))
		}
	})
}

func BenchmarkLimiterManyIPs(b *testing.B) {
	l := testLimiter(new(atomic.Int64))
	b.RunParallel(func(pb *testing.PB) {
		for i := rand.Uint32(); pb.Next(); i++ {
			l.login(ipv4(i))
		}
	})
}

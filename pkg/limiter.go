package shinkai

import (
	"crypto/sha256"
	"net/netip"
	"time"

	"github.com/maypok86/otter/v2"
)

type limiter struct {
	logins, codes, pairs, failures, refreshes, unknowns *rateCounter
}

func newLimiter(s RateLimitSettings) *limiter {
	return &limiter{newRateCounter(s.LoginPerIP), newRateCounter(s.CodesPerIP),
		newRateCounter(s.LoginPerIPAndIdentifier), newRateCounter(s.LoginFailuresPerIP),
		newRateCounter(s.RefreshPerIP), newRateCounter(Rate{10, time.Minute})}
}

func (l *limiter) refresh(ip netip.Addr) int  { return l.refreshes.take(ip, nil) }
func (l *limiter) unknown(ip netip.Addr) bool { return l.unknowns.take(ip, nil) == 0 }

func (l *limiter) login(ip netip.Addr) int { return l.logins.take(ip, nil) }
func (l *limiter) code(ip netip.Addr) int  { return l.codes.take(ip, nil) }
func (l *limiter) pair(ip netip.Addr, identifier []byte) (int, []int64) {
	if w := l.pairs.look(ip, identifier); w > 0 {
		return w, nil
	}
	return l.pairs.add(ip, identifier, false)
}
func (l *limiter) unpair(ip netip.Addr, identifier []byte, hit []int64) {
	l.pairs.each(ip, identifier, func(k rateKey, _ int64) int {
		if len(hit) == 0 {
			return 0
		}
		start := hit[0]
		hit = hit[1:]
		l.pairs.cache.ComputeIfPresent(k, func(h rateHits) (rateHits, otter.ComputeOp) {
			if h.start != start || h.cur == 0 {
				return h, otter.CancelOp
			}
			h.cur--
			return h, otter.WriteOp
		})
		return 0
	})
}
func (l *limiter) blocked(ip netip.Addr) int { return l.failures.look(ip, nil) }
func (l *limiter) failed(ip netip.Addr)      { l.failures.add(ip, nil, true) }

const countersPerKind = 25_000

type rateKey struct {
	net netip.Prefix
	id  [sha256.Size]byte
}

type rateCounter struct {
	max   int64
	per   int64
	now   func() int64
	cache *otter.Cache[rateKey, rateHits]
}

type rateHits struct{ start, prev, cur int64 }

func newRateCounter(r Rate) *rateCounter {
	base := time.Now()
	return &rateCounter{
		max: int64(r.Max), per: r.Per.Milliseconds(),
		now: func() int64 { return time.Since(base).Milliseconds() },
		cache: otter.Must(&otter.Options[rateKey, rateHits]{
			MaximumSize:      countersPerKind,
			InitialCapacity:  countersPerKind,
			ExpiryCalculator: otter.ExpiryWriting[rateKey, rateHits](2 * r.Per),
		}),
	}
}

func (h rateHits) at(now, per int64) rateHits {
	switch age := now - h.start; {
	case age >= 2*per:
		return rateHits{start: now}
	case age >= per:
		return rateHits{start: h.start + per, prev: h.cur}
	}
	return h
}

func (h rateHits) wait(now, per, max int64) int {
	left := h.start + per - now
	if h.prev*left+h.cur*per <= (max-1)*per {
		return 0
	}
	var ms int64
	if h.cur < max {
		ms = left - (max-1-h.cur)*per/h.prev
	} else {
		ms = left + per - (max-1)*per/h.cur
	}
	return int((ms + 999) / 1000)
}

func netOf(ip netip.Addr, bits int) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits)
	return p
}

func (c *rateCounter) each(ip netip.Addr, id []byte, fn func(rateKey, int64) int) int {
	k := rateKey{net: netOf(ip, 64)}
	if id != nil {
		k.id = sha256.Sum256(id)
	}
	if w := fn(k, c.max); w > 0 || !k.net.Addr().Is6() {
		return w
	}
	k.net = netOf(ip, 48)
	return fn(k, 10*c.max)
}

func (c *rateCounter) look(ip netip.Addr, id []byte) int {
	return c.each(ip, id, func(k rateKey, max int64) int {
		h, ok := c.cache.GetIfPresent(k)
		if !ok {
			return 0
		}
		now := c.now()
		return h.at(now, c.per).wait(now, c.per, max)
	})
}

func (c *rateCounter) take(ip netip.Addr, id []byte) int {
	if w := c.look(ip, id); w > 0 {
		return w
	}
	w, _ := c.add(ip, id, false)
	return w
}

func (c *rateCounter) add(ip netip.Addr, id []byte, always bool) (int, []int64) {
	var starts []int64
	w := c.each(ip, id, func(k rateKey, max int64) (wait int) {
		c.cache.Compute(k, func(h rateHits, found bool) (rateHits, otter.ComputeOp) {
			now := c.now()
			if !found {
				h.start = now
			}
			h = h.at(now, c.per)
			if !always {
				if wait = h.wait(now, c.per, max); wait > 0 {
					return h, otter.CancelOp
				}
			}
			h.cur++
			starts = append(starts, h.start)
			return h, otter.WriteOp
		})
		return wait
	})
	return w, starts
}

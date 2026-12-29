package shinkai

import (
	"crypto/sha256"
	"net/netip"
	"time"

	"github.com/maypok86/otter/v2"
)

// limiter counts requests in memory, per server. Every method returns 0 if allowed, else the seconds to wait.
//
// Each kind of limit has its own 25,000 counters, 100,000 together, so a flood of one kind can't push out another.
// When a kind is full, otter drops what was used least often and longest ago. Limit, measured: a blocked
// address that keeps trying stays blocked through 3,000,000 new addresses, a quiet one through about 300,000 seen once,
// or 60,000 with 5 hits each. More than that within one window needs a botnet, or about 600 IPv6 /48 networks.
// The counts in PostgreSQL still hold then.
type limiter struct {
	logins, codes, pairs, failures *rateCounter
}

func newLimiter(s RateLimitSettings) *limiter {
	return &limiter{newRateCounter(s.LoginPerIP), newRateCounter(s.CodesPerIP),
		newRateCounter(s.LoginPerIPAndIdentifier), newRateCounter(s.LoginFailuresPerIP)}
}

func (l *limiter) login(ip netip.Addr) int { return l.logins.take(ip, nil) } // every login request
func (l *limiter) code(ip netip.Addr) int  { return l.codes.take(ip, nil) }  // requests for a code
func (l *limiter) pair(ip netip.Addr, identifier []byte) int { // unknown devices only
	return l.pairs.take(ip, identifier)
}
func (l *limiter) blocked(ip netip.Addr) int { return l.failures.look(ip, nil) } // too many failures; unknown devices only; counts nothing
func (l *limiter) failed(ip netip.Addr)      { l.failures.add(ip, nil, true) }   // note a failure

const countersPerKind = 100_000 / 4

type rateKey struct {
	net netip.Prefix
	id  [sha256.Size]byte
}

// rateCounter is an approximate sliding window: the hits of this window, plus those of the window before, weighted
// by how much of it is still inside the last `per`. Like with a fixed window, the worst case is
// twice the limit in one span, but only with all hits at the end of a window and then at the slowly freed pace.
type rateCounter struct {
	max   int64
	per   int64 // milliseconds
	now   func() int64
	cache *otter.Cache[rateKey, rateHits]
}

type rateHits struct{ start, prev, cur int64 }

func newRateCounter(r Rate) *rateCounter {
	base := time.Now() // monotonic: a clock change moves nothing
	return &rateCounter{
		max: int64(r.Max), per: r.Per.Milliseconds(),
		now: func() int64 { return time.Since(base).Milliseconds() },
		cache: otter.Must(&otter.Options[rateKey, rateHits]{
			MaximumSize:      countersPerKind,
			InitialCapacity:  countersPerKind, // with it, otter counts how often a key is used from the start, not only when half full
			ExpiryCalculator: otter.ExpiryWriting[rateKey, rateHits](2 * r.Per),
		}),
	}
}

// at moves the window forward to now.
func (h rateHits) at(now, per int64) rateHits {
	switch age := now - h.start; {
	case age >= 2*per:
		return rateHits{start: now}
	case age >= per:
		return rateHits{start: h.start + per, prev: h.cur}
	}
	return h
}

// wait is 0 if one more hit is allowed, else the seconds until it is. h must be at now.
func (h rateHits) wait(now, per, max int64) int {
	left := h.start + per - now // of this window; also the part of the last one that still counts
	if h.prev*left+h.cur*per <= (max-1)*per {
		return 0
	}
	var ms int64
	if h.cur < max { // the last window must fade
		ms = left - (max-1-h.cur)*per/h.prev
	} else { // first this window must end, then it must fade
		ms = left + per - (max-1)*per/h.cur
	}
	return int((ms + 999) / 1000)
}

// netOf is the network that counts as one client: an IPv4 address, or bits of an IPv6 address.
func netOf(ip netip.Addr, bits int) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits) // an invalid address: all share the zero prefix
	return p
}

// each calls fn for every counter of a client: the address, and for IPv6 the /64 and the /48 with 10 times the limit.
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
		h, ok := c.cache.GetIfPresent(k) // also tells otter that this counter is in use
		if !ok {
			return 0
		}
		now := c.now()
		return h.at(now, c.per).wait(now, c.per, max)
	})
}

// take counts one request if it is allowed. A refused one isn't counted, so the seconds told are true.
// It looks first: a full /48 can't make new counters, and a full /64 uses up nothing of its /48.
func (c *rateCounter) take(ip netip.Addr, id []byte) int {
	if w := c.look(ip, id); w > 0 {
		return w
	}
	return c.add(ip, id, false)
}

func (c *rateCounter) add(ip netip.Addr, id []byte, always bool) int {
	return c.each(ip, id, func(k rateKey, max int64) (wait int) {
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
			return h, otter.WriteOp
		})
		return wait
	})
}

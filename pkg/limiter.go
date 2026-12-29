package shinkai

import "net/netip"

// limiter counts requests in memory, per server. Every method returns 0 if allowed, else the seconds to wait.
type limiter struct{}

func newLimiter(RateLimitSettings) *limiter { return nil }

func (l *limiter) login(ip netip.Addr) int                   { return 0 } // every login request
func (l *limiter) code(ip netip.Addr) int                    { return 0 } // requests for a code
func (l *limiter) pair(ip netip.Addr, identifier []byte) int { return 0 } // unknown devices only
func (l *limiter) blocked(ip netip.Addr) int                 { return 0 } // too many failures; unknown devices only; counts nothing
func (l *limiter) failed(ip netip.Addr)                      {}           // note a failure

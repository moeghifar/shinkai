package shinkai

import (
	"slices"
	"time"
)

// counter is one count of wrong tries: a method, for whom, and its rule.
type counter struct {
	kind string // the method, with "device:" in front for a known device
	hash []byte
	rule CountRule
}

// ruleOf writes a Throttle in the form of the counting statement.
func ruleOf(method string, t Throttle) CountRule {
	r := CountRule{TriesPerDelay: t.TriesPerDelay, Delays: durations(t.Delays), ResetAfter: t.ResetAfter.D()}
	if t.Final.Action != "lock" {
		r.FinalWait = t.Final.Wait.D()
	}
	if method == MethodPIN { // one try per delay; the login ends after each round, so there is no wait then
		round := slices.Clone(r.Delays)
		r.TriesPerDelay, r.Delays = 1, nil
		for i := range t.NewLogins + 1 {
			if i > 0 {
				r.Delays = append(r.Delays, time.Duration(0))
			}
			r.Delays = append(r.Delays, round...)
		}
	}
	return r
}

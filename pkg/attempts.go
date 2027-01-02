package shinkai

import (
	"context"
	"slices"
	"strings"
	"time"
)

type counter struct {
	kind string
	hash []byte
	rule CountRule
}

func endsLogin(method string) bool { return method == MethodPIN || method == MethodAuthenticator }

func ruleOf(method string, t Throttle) CountRule {
	r := CountRule{TriesPerDelay: t.TriesPerDelay, Delays: durations(t.Delays), ResetAfter: t.ResetAfter.D(), LockAfter: t.LockAfter}
	if t.Final.Action != "lock" {
		r.FinalWait = t.Final.Wait.D()
	}
	if method == MethodPIN {
		r.TriesPerDelay = 1
	}
	if endsLogin(method) {
		round := slices.Clone(r.Delays)
		r.Delays = nil
		for i := range t.NewLogins + 1 {
			if i > 0 {
				r.Delays = append(r.Delays, time.Duration(0))
			}
			r.Delays = append(r.Delays, round...)
		}
	}
	return r
}

func (s *Shinkai) counter(method string, lookup []byte, a *Account, dev []byte) counter {
	c := counter{kind: method, hash: lookup, rule: ruleOf(method, s.set.throttle(method))}
	switch {
	case a != nil && a.KnownDevice:
		c.kind, c.hash, c.rule.AccountID = "device:"+method, s.keys.hash("device", a.ID[:], dev), &a.ID
	case method != MethodPassword && !settingIsCode(method):
		c.hash, c.rule.AccountID = s.keys.hash("account", a.ID[:]), &a.ID
	}
	return c
}

func (s *Shinkai) lock(ctx context.Context, c counter, a *Account, n Counted) {
	if a == nil || strings.HasPrefix(c.kind, "device:") || !n.Forever && n.BlockedFor < time.Minute {
		return
	}
	until := time.Now().Add(n.BlockedFor)
	if n.Forever {
		until = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	}
	s.emit(ctx, Event{Action: "account", Method: c.kind, Result: "locked", AccountID: a.ID})
	if err := s.store.SetLocked(ctx, a.ID, &until, c.kind); err != nil {
		s.log.WarnContext(ctx, "shinkai: block not shown on the account", "error", err.Error())
	}
}

func (s *Shinkai) count(ctx context.Context, ev *Event, c counter, code string) (Counted, error) {
	try, err := s.store.Count(ctx, c.kind, c.hash, c.rule)
	if err == nil && !try.OK {
		ev.Reason, err = "blocked", blocked(code, try)
	}
	return try, err
}

func blocked(code string, n Counted) error {
	if n.Forever {
		return wait(code, 0)
	}
	return wait(code, max(1, seconds(n.BlockedFor)))
}

func (s *Shinkai) clear(ctx context.Context, tx Store, a *Account, dev []byte, methods []string, all bool) error {
	var kinds []string
	for _, m := range methods {
		if a.KnownDevice {
			m = "device:" + m
		}
		kinds = append(kinds, m)
	}
	hashes := [][]byte{s.keys.hash("device", a.ID[:], dev)}
	if !a.KnownDevice {
		hashes = [][]byte{s.keys.hash("account", a.ID[:])}
		if all {
			for _, h := range a.Verified {
				hashes = append(hashes, h)
			}
		}
	}
	if err := tx.ClearCounts(ctx, kinds, hashes); err != nil || a.KnownDevice {
		return err
	}
	return tx.SetLocked(ctx, a.ID, nil, methods...)
}

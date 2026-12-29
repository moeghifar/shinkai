package shinkai

import (
	"math/rand/v2"
	"slices"
	"testing"
	"time"
)

// Random configs, accounts and orders of events. A login may only end if the rules below hold. They are written
// again here on purpose, straight from the docs, and don't call need's helpers.
func TestNoShortcut(t *testing.T) {
	pick := func(v ...string) string { return v[rand.IntN(len(v))] }
	flip := func() bool { return rand.IntN(2) == 0 }
	n, sessions, setups, refused := 1_000_000, 0, 0, 0
	if testing.Short() {
		n = 50_000
	}
	for range n {
		o := LoginOption{Steps: []string{pick(MethodPassword, MethodEmailOTP, MethodPhoneOTP)}, WithoutEmail: pick("", "refuse", "skip")}
		for _, s := range []string{MethodEmailOTP, MethodPhoneOTP, MethodPIN} {
			if flip() && s != o.Steps[0] {
				o.Steps = append(o.Steps, s)
			}
		}
		r := rules{mode: pick("off", "optional", "required"), confirm: pick("auto", "login"), options: []LoginOption{o}}
		if flip() {
			r.methods = []string{MethodAuthenticator}
		}
		if r.mode != "off" {
			r.options[0].MFA = pick("", "optional", "required")
		}
		mode := r.mode
		if m := r.options[0].MFA; m != "" {
			mode = m
		}
		if mode == "required" && r.methods == nil {
			continue // refused at start
		}
		off := pick("", MethodEmailOTP, MethodPhoneOTP)
		if slices.Contains(o.Steps, off) {
			off = ""
		}
		r.set = func(m string) bool { return m != off }
		a := has{Email: flip(), Phone: flip(), PIN: flip(), Grace: rand.IntN(4) == 0}
		if flip() {
			a.Factors = []string{MethodAuthenticator}
		}
		first := o.Steps[0]
		if first == MethodEmailOTP && !a.Email || first == MethodPhoneOTP && !a.Phone {
			continue
		}
		if act, m := r.need(first, nil, has{}); act != actVerify || m[0] != first {
			t.Fatal("an unknown address is treated differently")
		}
		var done []string
		hadFactor, hadPIN, added := len(a.Factors) > 0, a.PIN, false
		for i := 0; ; i++ {
			if i > 10 {
				t.Fatal("never ends", r, a, done)
			}
			act, m := r.need(first, done, a)
			if rand.IntN(20) == 0 && !hadFactor && !added { // a method is added in another session meanwhile
				a.Factors, hadFactor = []string{MethodAuthenticator}, true
				continue
			}
			did := func(m string) bool { return slices.Contains(done, m) }
			strong, code := did(MethodAuthenticator) || did(MethodRecoveryCode), did(MethodEmailOTP) || did(MethodPhoneOTP)
			if act == actRefuse {
				refused++
				break
			}
			if act == actDone {
				sessions++
				for _, s := range o.Steps {
					gone := o.WithoutEmail == "skip" && (s == MethodEmailOTP && !a.Email || s == MethodPhoneOTP && !a.Phone)
					if !did(s) && !gone {
						t.Fatal("step missing", s, r, a, done)
					}
				}
				if hadFactor && mode != "off" && !strong || mode == "required" && !strong && !a.Grace {
					t.Fatal("MFA skipped", r, a, done)
				}
				break
			}
			x := m[rand.IntN(len(m))]
			if did(x) {
				t.Fatal("asked twice", x, r, a, done)
			}
			if act == actSetup {
				setups++
				if r.confirm == "auto" && (a.Email || a.Phone) && !code && !strong {
					t.Fatal("setup without a code", r, a, done)
				}
				if x == MethodPIN {
					if hadPIN {
						t.Fatal("PIN replaced")
					}
					a.PIN = true
				} else {
					if hadFactor {
						t.Fatal("setup although a method exists")
					}
					a.Factors, added = []string{x}, true
				}
			}
			done = append(done, x)
		}
	}
	if sessions < n/10 || setups < n/100 || refused < n/100 {
		t.Fatal("the test tries too little", sessions, setups, refused)
	}
	t.Log("sessions", sessions, "setups", setups, "refused", refused)
}

func TestAAL(t *testing.T) {
	for _, c := range []struct {
		done []string
		want int
	}{{[]string{MethodPassword}, 1}, {[]string{MethodPassword, MethodPIN, MethodEmailOTP}, 1}, {[]string{MethodEmailOTP, MethodAuthenticator}, 1},
		{[]string{MethodPassword, MethodAuthenticator}, 2}, {[]string{MethodPassword, MethodRecoveryCode}, 2}} {
		if got := aal(c.done); got != c.want {
			t.Error(c.done, got)
		}
	}
}

func TestGrace(t *testing.T) {
	m := &MigrationSettings{Since: "2027-01-15", GraceDays: 14, GraceLogins: 5}
	day := func(s string) time.Time { v, _ := time.Parse(time.DateOnly, s); return v }
	for i, c := range []struct {
		created, now string
		used, left   int
	}{{"2026-05-01", "2027-01-20", 0, 5}, {"2026-05-01", "2027-01-20", 4, 1}, {"2026-05-01", "2027-01-20", 5, 0},
		{"2026-05-01", "2027-01-29", 0, 0}, {"2027-01-15", "2027-01-20", 0, 0}} {
		if _, left := m.grace(day(c.created), day(c.now), c.used); left != c.left {
			t.Error(i, left, c.left)
		}
	}
	if _, left := (*MigrationSettings)(nil).grace(time.Time{}, time.Now(), 0); left != 0 {
		t.Error("grace without migration")
	}
}

func TestPINRule(t *testing.T) {
	r := ruleOf(MethodPIN, Throttle{Delays: []Duration{Duration(time.Second), Duration(2 * time.Minute), Duration(5 * time.Minute)}, NewLogins: 2, Final: Final{"wait", Duration(24 * time.Hour)}})
	s, m, f := time.Second, 2*time.Minute, 5*time.Minute
	if !slices.Equal(r.Delays, []time.Duration{s, m, f, 0, s, m, f, 0, s, m, f}) || r.TriesPerDelay != 1 || r.FinalWait != 24*time.Hour {
		t.Error(r)
	}
}

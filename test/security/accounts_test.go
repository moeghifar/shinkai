package security

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	shinkai "github.com/moeghifar/shinkai/pkg"
	"golang.org/x/crypto/bcrypt"
)

// people makes one address of every kind. The names have the same length.
func (s *svc) people() []string {
	h, _ := bcrypt.GenerateFromPassword([]byte(password), 12)
	verified := shinkai.WithVerified("email")
	s.person("known00@example.com")
	s.create("unverif@example.com", shinkai.WithPassword(password))
	id := s.person("suspend@example.com")
	s.exec(`UPDATE shinkai_accounts SET status='suspended', session_version=session_version+1, login_version=login_version+1 WHERE id=$1`, id)
	id = s.person("closing@example.com")
	s.exec(`UPDATE shinkai_accounts SET status='closing', status_until=now()+interval '9 days' WHERE id=$1`, id)
	s.create("nopassw@example.com", verified)
	s.create("bcrypt0@example.com", verified, shinkai.WithPasswordHash(string(h)))
	return []string{"unknown@example.com", "known00@example.com", "unverif@example.com", "suspend@example.com", "closing@example.com",
		"nopassw@example.com", "bcrypt0@example.com"}
}

// plain is a whole answer without what is random in every answer: ids, tickets, the date.
func plain(t *testing.T, a answer) string {
	t.Helper()
	h := map[string]string{}
	for k, v := range a.header {
		h[k] = strings.Join(v, "|")
	}
	for _, k := range []string{"Date", "X-Request-Id"} {
		h[k] = fmt.Sprint("len ", len(h[k]))
	}
	delete(h, "Retry-After") // the same number is in the body, and compared there
	var body map[string]any
	if err := json.Unmarshal(a.body, &body); err != nil {
		t.Errorf("no JSON: %q", a.body)
	}
	size := len(a.body)
	if x, _ := body["ticket"].(string); x != "" {
		body["ticket"] = fmt.Sprint("len ", len(x))
	}
	round := func(m map[string]any) { // seconds left differ by the time between two requests
		for _, k := range []string{"retry_after", "resend_after"} {
			if v, ok := m[k].(float64); ok {
				m[k] = math.Round(v / 20)
				size = 0
			}
		}
	}
	round(body)
	if e, ok := body["errors"].([]any); ok {
		o := e[0].(map[string]any)
		if x, _ := o["id"].(string); x != "" {
			o["id"] = fmt.Sprint("len ", len(x))
		}
		if m, ok := o["meta"].(map[string]any); ok {
			round(m)
		}
	}
	if size == 0 {
		delete(h, "Content-Length")
	}
	b, _ := json.Marshal([]any{a.status, h, body, size})
	return string(b)
}

// compare runs the same script for every address at the same time and compares every answer with the first address.
func compare(t *testing.T, addresses []string, script func(address string) []answer) {
	t.Helper()
	all := parallel(len(addresses), func(i int) []answer { return script(addresses[i]) })
	n := 0
	for i := 1; i < len(all); i++ {
		if len(all[i]) != len(all[0]) {
			t.Errorf("%s: %d answers, %s: %d", addresses[i], len(all[i]), addresses[0], len(all[0]))
			continue
		}
		for k := range all[i] {
			n++
			if a, b := plain(t, all[0][k]), plain(t, all[i][k]); a != b {
				t.Errorf("answer %d differs\n%s: %s\n%s: %s", k+1, addresses[0], a, addresses[i], b)
			}
		}
	}
	t.Logf("compared %d pairs of whole answers", n)
}

func TestSameAnswersPassword(t *testing.T) {
	s := newService(t)
	everybody := s.people()
	t.Run("wrong password until blocked and after", func(t *testing.T) {
		compare(t, everybody, func(e string) (out []answer) {
			for range 13 {
				out = append(out, s.client().password(e, wrongPW))
			}
			if out[9].code() != "LOGIN-INVALID" || out[10].code() != "LOGIN-RATE-LIMITED" {
				t.Errorf("no block after 10: %v %v", out[9], out[10])
			}
			return out
		})
	})
	t.Run("right password", func(t *testing.T) {
		s.exec(`DELETE FROM shinkai_attempts`)
		refused := []string{"unknown@example.com", "unverif@example.com", "suspend@example.com", "closing@example.com", "nopassw@example.com"}
		compare(t, refused, func(e string) (out []answer) {
			for range 12 { // stays counted, so it blocks like a wrong one
				out = append(out, s.client().password(e, password))
			}
			return out
		})
		if a := s.client().password("known00@example.com", password); a.status != 200 {
			t.Errorf("control: %v", a)
		}
	})
	t.Run("limit per IP and address", func(t *testing.T) {
		s.exec(`DELETE FROM shinkai_attempts`)
		compare(t, everybody, func(e string) (out []answer) {
			c := s.client()
			for range 5 {
				out = append(out, c.password(e, wrongPW))
			}
			return out
		})
	})
	if n := scan[int](s, `SELECT count(*) FROM shinkai_sessions`); n != 1 {
		t.Errorf("%d sessions, want the one of the control", n)
	}
}

var codeFirst = []object{methods("email_otp"), options(option("", "identifier_password"), option("", "email_otp"))}

func TestSameAnswersCode(t *testing.T) {
	s := newService(t, codeFirst...)
	everybody := s.people()
	script := func(e string) (out []answer) {
		c := s.client()
		first := c.email(e)
		out = append(out, first, c.call("challenge", first.ticket(), "email_otp"))
		for range 7 { // 5 of this code, then a dead code
			out = append(out, c.call("step", first.ticket(), "email_otp", "code", "000000"))
		}
		out = append(out, c.call("step", first.ticket(), "pin", "pin", pin), c.call("setup", first.ticket(), "pin"),
			c.call("step", first.ticket(), "mfa_authenticator", "code", "000000"))
		other := s.client() // a stranger looks at the waits
		return append(out, other.email(e), other.email(e))
	}
	for i, d := range []time.Duration{0, 71 * time.Second, 121 * time.Second, 301 * time.Second, 901 * time.Second} {
		s.later(d)
		t.Run(fmt.Sprint("round ", i+1), func(t *testing.T) { compare(t, everybody, script) })
	}
	if n := scan[int](s, `SELECT count(DISTINCT (day_sends, lane)) FROM shinkai_otp`); n != 1 {
		t.Errorf("the rows of the sending places differ")
	}
	for _, e := range []string{"unknown", "unverif", "suspend", "closing"} {
		if n := len(s.mail.all(e + "@example.com")); n > 0 {
			t.Errorf("%s got %d mails", e, n)
		}
	}
	if n := len(s.mail.all("known00@example.com")); n != 5 {
		t.Errorf("control: known got %d mails, want 5", n)
	}
	t.Run("right code of a person who was suspended meanwhile", func(t *testing.T) {
		s.later(25 * time.Hour)
		s.exec(`DELETE FROM shinkai_attempts`)
		c, u := s.client(), s.client()
		a, b := c.email("known00@example.com"), u.email("unknown@example.com")
		code := s.mail.code(t, "known00@example.com", 6)
		s.exec(`UPDATE shinkai_accounts SET status='suspended', session_version=session_version+1, login_version=login_version+1
			WHERE id IN (SELECT account_id FROM shinkai_otp WHERE status='sent' AND account_id IS NOT NULL)`)
		right, wrong := c.call("step", a.ticket(), "email_otp", "code", code), u.call("step", b.ticket(), "email_otp", "code", "000000")
		if plain(t, right) != plain(t, wrong) {
			t.Errorf("suspended, right code: %v\nunknown: %v", right, wrong)
		}
		if n := s.liveSessions(nil); n > 0 {
			t.Errorf("%d sessions", n)
		}
	})
}

// A stranger looks at the count of an address before and after its owner logs in.
func TestOwnerLogsInWhileStrangerWatches(t *testing.T) {
	stranger := func(s *svc, address string, n int) (out []string) {
		for range n {
			out = append(out, s.client().password(address, wrongPW).code())
		}
		return out
	}
	for _, kind := range []string{"known device", "new device"} {
		t.Run("password, "+kind, func(t *testing.T) {
			s := newService(t)
			s.person("known00@example.com")
			owner := s.client()
			if kind == "known device" {
				want(t, "first login", owner.password("known00@example.com", password), 200, "")
			}
			seen := map[string][]string{}
			for _, e := range []string{"unknown@example.com", "known00@example.com"} {
				seen[e] = stranger(s, e, 9)
			}
			want(t, "owner", owner.password("known00@example.com", password), 200, "")
			for _, e := range []string{"unknown@example.com", "known00@example.com"} {
				seen[e] = append(seen[e], stranger(s, e, 3)...)
			}
			if a, b := seen["unknown@example.com"], seen["known00@example.com"]; !slices.Equal(a, b) {
				t.Errorf("FINDING a stranger sees that somebody logged in, so the account exists\nunknown %v\nknown   %v", a[9:], b[9:])
			}
		})
	}
	t.Run("code by email, new device", func(t *testing.T) {
		s := newService(t, codeFirst...)
		s.person("known00@example.com")
		seen := map[string][]string{}
		both := []string{"unknown@example.com", "known00@example.com"}
		guess := func(n int) {
			s.later(2 * time.Minute)
			for _, e := range both {
				c := s.client()
				a := c.email(e)
				seen[e] = append(seen[e], fmt.Sprint(a.status, " ", a.number("resend_after")/20))
				for range n {
					seen[e] = append(seen[e], c.call("step", a.ticket(), "email_otp", "code", "000000").code())
				}
			}
		}
		guess(4)
		s.later(3 * time.Minute)
		guess(5) // 9 wrong
		s.later(6 * time.Minute)
		owner := s.client()
		a := owner.email("known00@example.com")
		s.client().email("unknown@example.com") // the harmless twin asks too
		want(t, "owner", owner.call("step", a.ticket(), "email_otp", "code", s.mail.code(t, "known00@example.com", 3)), 200, "")
		s.exec(`UPDATE shinkai_otp SET resend_at = resend_at - interval '16 minutes', day_start = day_start - interval '16 minutes'`)
		guess(4)
		if a, b := seen[both[0]], seen[both[1]]; !slices.Equal(a, b) {
			t.Errorf("FINDING a stranger sees that somebody logged in\nunknown %v\nknown   %v", a[11:], b[11:])
		}
	})
}

// ---- time

// rank is the probability that a value of b is larger than one of a (0.5 = no difference), and z of the
// Mann-Whitney test. |z| > 4 is no chance.
func rank(a, b []float64) (auc, z float64) {
	var u float64
	for _, x := range a {
		for _, y := range b {
			switch {
			case y > x:
				u++
			case y == x:
				u += 0.5
			}
		}
	}
	n, m := float64(len(a)), float64(len(b))
	return u / (n * m), (u - n*m/2) / math.Sqrt(n*m*(n+m+1)/12)
}

func median(v []float64) float64 { v = slices.Sorted(slices.Values(v)); return v[len(v)/2] }

// times asks for every address n times, mixed, and returns the milliseconds.
func times(addresses []string, n, workers int, ask func(address string) answer) map[string][]float64 {
	out, jobs := map[string][]float64{}, make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for e := range jobs {
				ms := float64(ask(e).took.Microseconds()) / 1000
				mu.Lock()
				out[e] = append(out[e], ms)
				mu.Unlock()
			}
		})
	}
	for range n {
		for _, i := range rand.Perm(len(addresses)) {
			jobs <- addresses[i]
		}
	}
	close(jobs)
	wg.Wait()
	return out
}

func report(t *testing.T, base string, got map[string][]float64) (worst float64) {
	for _, e := range slices.Sorted(maps.Keys(got)) {
		auc, z := rank(got[base], got[e])
		t.Logf("%-22s n=%d median %.2f ms  AUC %.3f  z %+.1f", e, len(got[e]), median(got[e]), auc, z)
		if e != base {
			worst = max(worst, math.Abs(auc-0.5))
		}
	}
	return worst
}

func TestTiming(t *testing.T) {
	if !full {
		t.Skip("SHINKAI_SECURITY_FULL is not set")
	}
	for _, tt := range []struct {
		min string
		n   int
	}{{"500ms", 120}, {"100ms", 600}} {
		s := newService(t, append(codeFirst, object{"login": object{"min_answer_time": tt.min}})...)
		everybody := s.people()
		stop := make(chan struct{}) // no address gets blocked
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				case <-time.After(50 * time.Millisecond):
					s.db.Exec(ctx, `UPDATE shinkai_attempts SET tries = 0, banned_until = NULL`)
				}
			}
		})
		t.Run("wrong password, "+tt.min, func(t *testing.T) {
			got := times(everybody, tt.n, 6, func(e string) answer { return s.client().password(e, wrongPW) })
			if tt.min == "100ms" { // bcrypt 12 is slower than this: the control, it must be seen
				if auc, z := rank(got[everybody[0]], got["bcrypt0@example.com"]); z < 6 {
					t.Errorf("control: bcrypt is not seen (AUC %.2f, z %.1f), so this test sees nothing", auc, z)
				}
				delete(got, "bcrypt0@example.com")
			}
			if worst := report(t, everybody[0], got); worst > 0.12 {
				t.Errorf("answer times separate the addresses: AUC is %.2f away from 0.5", worst)
			}
		})
		t.Run("code first step, "+tt.min, func(t *testing.T) {
			got := times(everybody, tt.n, 6, func(e string) answer { return s.client().email(e) })
			if worst := report(t, everybody[0], got); worst > 0.12 {
				t.Errorf("answer times separate the addresses: AUC is %.2f away from 0.5", worst)
			}
		})
		type open struct {
			c      *client
			ticket string
		}
		running := map[string]open{}
		for _, e := range everybody {
			c := s.client()
			running[e] = open{c, c.email(e).ticket()}
		}
		for _, call := range []string{"challenge", "step"} {
			t.Run(call+", "+tt.min, func(t *testing.T) {
				got := times(everybody, tt.n, 6, func(e string) answer {
					o := running[e]
					c := *o.c
					c.ip = nextIP()
					if call == "step" {
						return c.call("step", o.ticket, "email_otp", "code", "000000")
					}
					return c.call("challenge", o.ticket, "email_otp")
				})
				if worst := report(t, everybody[0], got); worst > 0.12 {
					t.Errorf("answer times separate the addresses: AUC is %.2f away from 0.5", worst)
				}
			})
		}
		close(stop)
		wg.Wait()
		s.stop()
	}
}

// An imported hash that is slower than min_answer_time. A known risk, see .docs/review.md: this only measures it.
func TestSlowImportedHash(t *testing.T) {
	if !full {
		t.Skip("SHINKAI_SECURITY_FULL is not set")
	}
	s := newService(t, object{"login": object{"min_answer_time": "500ms"}})
	h, _ := bcrypt.GenerateFromPassword([]byte(password), 14)
	s.create("bcrypt0@example.com", shinkai.WithVerified("email"), shinkai.WithPasswordHash(string(h)))
	both := []string{"unknown@example.com", "bcrypt0@example.com"}
	got := times(both, 10, 1, func(e string) answer {
		s.exec(`DELETE FROM shinkai_attempts`)
		return s.client().password(e, wrongPW)
	})
	if worst := report(t, both[0], got); worst > 0.12 {
		t.Logf("known risk: the answer time shows the account (AUC %.2f away from 0.5)", worst)
	}
}

// The queue for hashing places makes a small difference of the work longer than min_answer_time. Default settings, 2 processors.
// The imported form is a known risk, see .docs/review.md; an account with the current form must not show.
func TestTimingThroughTheQueue(t *testing.T) {
	if !full {
		t.Skip("SHINKAI_SECURITY_FULL is not set")
	}
	s := prepare(t, object{"login": object{"min_answer_time": "500ms"}})
	h, _ := bcrypt.GenerateFromPassword([]byte(password), 12)
	s.person("known00@example.com")
	s.create("bcrypt0@example.com", shinkai.WithVerified("email"), shinkai.WithPasswordHash(string(h)))
	s.start("GOMAXPROCS=2")
	ask := func(e string) answer {
		s.exec(`DELETE FROM shinkai_attempts`)
		ip := nextIP()
		var last answer
		for _, a := range parallel(7, func(i int) answer {
			c, to := s.client(), e
			if c.ip = ip; i > 2 { // the others only fill the queue
				to = fmt.Sprintf("fill%d@example.com", i)
			}
			return c.password(to, wrongPW)
		}) {
			if a.took > last.took {
				last = a
			}
		}
		return last
	}
	// The control: this test does see a difference where there is one.
	if seen := report(t, "unknown@example.com", times([]string{"unknown@example.com", "bcrypt0@example.com"}, 20, 1, ask)); seen < 0.4 {
		t.Errorf("control: the imported form is not seen (%.2f), so this test proves nothing", seen)
	}
	// By chance the result moves by 1/sqrt(6n): 0.037 for 120. So 0.12 is no chance, and 30 would be too few.
	if worst := report(t, "unknown@example.com", times([]string{"unknown@example.com", "known00@example.com"}, 120, 1, ask)); worst > 0.12 {
		t.Errorf("FINDING 7 requests at once from one IP show the account (AUC %.2f away from 0.5)", worst)
	}
}

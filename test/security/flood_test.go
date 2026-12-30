package security

import (
	"bytes"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A flood of wrong passwords on a small server. Do known devices still get in? Do others?
func TestHashingFlood(t *testing.T) {
	if !full {
		t.Skip("SHINKAI_SECURITY_FULL is not set")
	}
	for name, many := range map[string]bool{"one IP": false, "many IPs": true} {
		t.Run(name, func(t *testing.T) {
			s := prepare(t, object{"login": object{"min_answer_time": "500ms"}})
			const people = 12
			var cs [people]*client
			for i := range cs {
				s.person(fmt.Sprintf("p%d@example.com", i))
			}
			s.start("GOMAXPROCS=4")
			for i := range cs {
				cs[i] = s.client()
				want(t, "first login", cs[i].password(fmt.Sprintf("p%d@example.com", i), password), 200, "")
			}
			var stop atomic.Bool
			var mu sync.Mutex
			var wg sync.WaitGroup
			flood := map[string]int{}
			ip := nextIP()
			for w := range 200 {
				wg.Go(func() {
					for i := 0; !stop.Load(); i++ {
						c := s.client()
						if !many {
							c.ip = ip
						}
						a := c.password(fmt.Sprintf("f%d-%d@example.com", w, i), wrongPW)
						mu.Lock()
						flood[a.String()]++
						mu.Unlock()
					}
				})
			}
			time.Sleep(time.Second)
			known, fresh := map[string]int{}, map[string]int{}
			var slow []time.Duration
			for range 5 {
				for i, a := range parallel(2*people, func(i int) answer {
					c := cs[i%people]
					if i >= people {
						c = s.client()
					}
					return c.password(fmt.Sprintf("p%d@example.com", i%people), password)
				}) {
					if i < people {
						known[a.String()]++
						slow = append(slow, a.took)
					} else {
						fresh[a.String()]++
					}
				}
				time.Sleep(300 * time.Millisecond)
			}
			stop.Store(true)
			wg.Wait()
			slices.Sort(slow)
			t.Logf("flood %v", flood)
			t.Logf("known devices %v, median %v, longest %v", known, slow[len(slow)/2], slow[len(slow)-1])
			t.Logf("new devices   %v", fresh)
			if known["200 "] < 5*people*9/10 {
				t.Errorf("known devices don't get in during the flood: %v", known)
			}
			if !many && fresh["200 "] < 5*people*9/10 {
				t.Errorf("one IP keeps others out: %v", fresh)
			}
		})
	}
}

// What can one IP write into the tables in a minute, and how long does it stay?
func TestTableGrowth(t *testing.T) {
	s := newService(t, codeFirst...)
	s.person("ana@example.com")
	ip := nextIP()
	from := func(f func(c *client, i int) answer) map[string]int {
		return tally(parallel(200, func(i int) answer { c := s.client(); c.ip = ip; return f(c, i) }))
	}
	t.Logf("200 wrong passwords, all addresses different: %v", from(func(c *client, i int) answer { return c.password(fmt.Sprintf("n%d@example.com", i), wrongPW) }))
	ip = nextIP()
	t.Logf("200 codes, all addresses different: %v", from(func(c *client, i int) answer { return c.email(fmt.Sprintf("m%d@example.com", i)) }))
	rows := func(table string) int { return scan[int](s, `SELECT count(*) FROM `+table) }
	a, o, l := rows("shinkai_attempts"), rows("shinkai_otp"), rows("shinkai_logins")
	t.Logf("rows in the first minute: attempts %d, otp %d, logins %d", a, o, l)
	if a > 100 || o > 10 || l > 10 {
		t.Errorf("more rows than the limits per IP and minute allow")
	}
	// after 31 days nothing of this matters: reset_after of the password is 30 days
	s.exec(`UPDATE shinkai_attempts SET updated_at = updated_at - interval '31 days', reset_at = reset_at - interval '31 days', banned_until = NULL`)
	s.exec(`UPDATE shinkai_otp SET requested_at = requested_at - interval '31 days', resend_at = resend_at - interval '31 days'`)
	s.exec(`UPDATE shinkai_logins SET expires_at = now() - interval '1 second'`)
	s.stop()
	s.start() // cleans up at the start
	time.Sleep(time.Second)
	t.Logf("rows after 31 days: attempts %d, otp %d, logins %d", rows("shinkai_attempts"), rows("shinkai_otp"), rows("shinkai_logins"))
	if rows("shinkai_otp")+rows("shinkai_logins") > 0 {
		t.Error("old codes or logins are not deleted")
	}
	if n := rows("shinkai_attempts"); n > 0 {
		t.Errorf("FINDING %d counts of addresses without an account stay after reset_after; the code keeps them for 365 days", n)
	}
}

// Requests that are refused before any limit: do they cost others anything?
func TestGarbageFlood(t *testing.T) {
	if !full {
		t.Skip("SHINKAI_SECURITY_FULL is not set")
	}
	s := prepare(t)
	s.person("ana@example.com")
	s.start("GOMAXPROCS=4")
	owner, bad := s.client(), s.client()
	want(t, "before", owner.password("ana@example.com", password), 200, "")
	signed := bad.firstBody("identifier_password", "ana@example.com", password)
	body := bytes.Replace(signed, []byte("ana@"), []byte("anb@"), 1)
	firstSigs.Store(string(body), firstSig(signed)) // the signature of the other body: it is checked, and wrong
	want(t, "wrong signature", bad.send("POST", "/v1/login", body), 400, "LOGIN-VALIDATION")
	var stop atomic.Bool
	var n atomic.Int64
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			for !stop.Load() {
				bad.send("POST", "/v1/login", body)
				n.Add(1)
			}
		})
	}
	time.Sleep(time.Second)
	for range 10 {
		if a := owner.password("ana@example.com", password); a.status != 200 {
			t.Errorf("during the flood: %v after %v", a, a.took)
		} else {
			t.Logf("login during the flood: %v", a.took)
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("%d refused requests from one IP, no limit", n.Load())
}

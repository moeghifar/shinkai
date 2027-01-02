// Package e2e tests the real program over real HTTP, as a black box. See README.md.
package e2e

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestE2E(t *testing.T) {
	start := time.Now()
	if f := os.Getenv("SHINKAI_E2E_REPORT"); f != "" {
		defer func() {
			if err := writeReport(f, time.Since(start)); err != nil {
				t.Error(err)
			}
		}()
	}
	t.Run("all", func(t *testing.T) { // ends when every parallel group has ended
		for _, g := range []struct {
			name string
			f    func(t *testing.T)
		}{
			{"1 login options", testOptions},
			{"2 login rules", testLogin},
			{"3 PIN", testPIN},
			{"4 MFA and setup", testMFA},
			{"5 messages", testMessages},
			{"6 sessions", testSessions},
			{"7 accounts and command line", testAccounts},
			{"8 service", testService},
			{"9 examples", testExamples},
			{"10 refresh and logout", testRefresh},
		} {
			t.Run(g.name, func(t *testing.T) { t.Parallel(); g.f(t) })
		}
	})
	t.Run("11 whole run", testWholeRun) // needs a quiet machine, and everything that was seen before
}

func testWholeRun(t *testing.T) {
	testTiming(t)
	now := func(name, refs string, f func(c *C)) {
		t.Run(name, func(t *testing.T) { checkNow(t, name, refs, f) })
	}
	now("no log line of any process shows a planted secret", "login 13, messages 6", func(c *C) {
		w.logs.Lock()
		defer w.logs.Unlock()
		size, bad := 0, map[string]bool{}
		for _, o := range w.logs.all {
			s := o.String()
			size += len(s)
			for _, l := range leaks("the log", s) {
				bad[l] = true
			}
			if strings.Contains(s, "panic") {
				bad["a log has a panic"] = true
			}
			if strings.Contains(s, "DATA RACE") {
				bad["a log has a data race"] = true
			}
		}
		for l := range bad {
			c.Errorf("%s", l)
		}
		if size < 100_000 {
			c.Errorf("only %d bytes of log were read", size)
		}
		c.proved("%d logs, %d KiB, searched for %d secrets", len(w.logs.all), size>>10, len(secrets.m))
	})
	now("no table shows a planted secret or a plain password hash", "account 3, messages 6", func(c *C) {
		scanned.Lock()
		defer scanned.Unlock()
		for _, l := range scanned.found {
			c.Errorf("%s", l)
		}
		if scanned.rows < 500 {
			c.Errorf("only %d rows were read", scanned.rows)
		}
		c.proved("%d rows of all databases, as text and as hex", scanned.rows)
	})
	now("the search for secrets finds a secret", "", func(c *C) {
		s := secret("orang.kontrol" + digits(8) + "@example.com")
		p := secret(newPIN())
		if len(leaks("x", "to="+s)) == 0 || len(leaks("x", `{"pin":"`+p+`"}`)) == 0 || len(leaks("x", "a1b2c3")) != 0 {
			c.Errorf("the control case fails")
		}
		c.proved("control case")
	})
	now("mail and SMS providers saw no mistake", "messages 11, messages 10", func(c *C) {
		w.inbox.mu.Lock()
		defer w.inbox.mu.Unlock()
		for _, p := range w.inbox.problem {
			c.Errorf("%s", p)
		}
		c.proved("%d messages: always encrypted, one receiver, no redirect followed", len(w.inbox.list))
	})
	now("every answer and every valid request matches openapi.yaml", "login 14", func(c *C) {
		for _, p := range w.contract.problems() {
			c.Errorf("%s", p)
		}
		c.proved("%d answers and %d request bodies", w.contract.answers, w.contract.requests)
	})
	now("the contract check finds a wrong answer", "", func(c *C) {
		for ref, body := range map[string]string{
			"#/components/schemas/Missing":       `{"ticket":"x","expires_in":900,"next":{"action":"verify","methods":["pin"]}}`,
			"#/components/schemas/Session":       `{}`,
			"#/components/schemas/ErrorDocument": `{"errors":[{"status":"401","code":"NEW-CODE","title":"x"}]}`,
			"#/components/schemas/Options":       `{"first_steps":["pin"],"identifiers":[],"phone_channels":[],"more":1}`,
		} {
			if w.contract.valid(ref, []byte(body)) == nil {
				c.Errorf("%s accepts a wrong body", ref)
			}
		}
		c.proved("control case")
	})
}

type accept struct{ ref, asks, elsewhere, note string }

// acceptance has every acceptance test of the pages in .docs. The report adds the cases that name it.
var acceptance = []accept{
	{"login 1", "Each login option works. With any step left out, repeated or swapped, there is no session", "TestNoShortcut (every combination)", ""},
	{"login 2", "The same step 40 times at once is accepted once, 40 finishes give one session", "", ""},
	{"login 3", "Unknown, wrong password and suspended: same answer, same time", "TestPasswordLogin", ""},
	{"login 4", "40 wrong guesses at once: at most as many checks as throttle allows", "TestPasswordThrottle, TestStoreCount", ""},
	{"login 5", "A block for unknown devices never stops a known device or a session", "", ""},
	{"login 6", "A password change, suspension or removed method during a login gives no session", "", "Suspend and SetPassword aren't built: done with SQL. The reset of PIN and MFA uses the Go functions"},
	{"login 7", "A passkey, code or ticket of another account is refused in every step", "", "Passkeys aren't built"},
	{"login 8", "Device signature missing, too old, or for another call or body", "TestDeviceSignature", ""},
	{"login 9", "Other content types, unknown, repeated or differently spelled fields, too large bodies", "TestHTTPRequestRules, TestStrictJSON", ""},
	{"login 10", "Another website, and mobile from a web page", "TestHTTPOrigin", ""},
	{"login 11", "A made-up X-Forwarded-For doesn't change the counted IP", "TestHTTPClientIP", ""},
	{"login 12", "A database failure or a crash never becomes a login", "", ""},
	{"login 13", "No log line or event contains a planted secret", "TestMsgCanary (events)", "Over HTTP only logs can be seen, OnEvent can't"},
	{"login 14", "Every answer matches openapi.yaml", "", ""},
	{"pin-and-mfa 1", "Over 30 days no more than 12 wrong PINs a day", "TestPINRule, TestPIN (more days)", "Here one day: 12 wrong PINs, then the wait of 24 hours"},
	{"pin-and-mfa 2", "Wrong PINs in a login end only that login, never a session", "", ""},
	{"pin-and-mfa 3", "Authenticator code, recovery code, challenge or signature works once, also in parallel", "TestTOTPSteps, TestStoreFactors", "Challenges to sign aren't built"},
	{"pin-and-mfa 4", "The examples of RFC 6238", "TestTOTPVectors", "Can't be seen over HTTP"},
	{"pin-and-mfa 5", "One wrong signature of a device lock", "", "Not built: the device lock is refused at start"},
	{"pin-and-mfa 6", "A method is never added without the code by message when an address exists", "TestNoShortcut", ""},
	{"pin-and-mfa 7", "Two logins that add a method at once: one wins", "", ""},
	{"pin-and-mfa 8", "Setup is never offered to someone who has a method", "TestNoShortcut", ""},
	{"pin-and-mfa 9", "The grace period ends for everybody on the fixed date", "TestGrace", "Old accounts are made with SQL: created_at"},
	{"session 1", "Unknown, expired, replaced and signed-out tokens give the same answer", "TestHTTPSession", ""},
	{"session 2", "No session survives a new password or status, also during a login or a refresh, and also after the status is active again", "TestStoreSessions, TestStoreStatusEndsSessions", "The change is made with SQL"},
	{"session 3", "Parallel logins never use more places than allowed", "TestStorePlaces", ""},
	{"session 4", "A database error never lets anyone in", "TestHTTPSession", ""},
	{"session 5", "WithAAL(2) refuses AAL1 and an old AAL2", "TestHTTPSession", "The example has no MFA, so AAL2 on a page is only tested in pkg; the lowered AAL is seen in GET /session"},
	{"session 6", "Refresh works once, and again only within retry_window. 40 at once leave one working pair", "TestStoreRefresh, TestRefresh, TestRefreshRace", ""},
	{"session 7", "A refresh token without the device key gives nothing and ends the session. The right key with an old nonce ends nothing", "TestRefresh, TestRefreshWeb", ""},
	{"session 8", "No refresh after max_age, idle_timeout, a logout or an account change, also at the same moment", "TestRefreshEnds, TestStoreRefresh", "The times are moved with SQL"},
	{"session 9", "A lost device key: the session is dead and the device counts as new", "TestLostDeviceKey", ""},
	{"session 10", "All of this also with the session cache on", "TestSessionCacheEnds, test/security", ""},
	{"logout 1", "After a logout both tokens are refused at once, on every server; with the session cache the access token on other servers after session_ttl", "TestSessionCacheEnds", ""},
	{"logout 2", "Logging out twice, or without a session, gives 204", "TestHTTPLogout", ""},
	{"logout 3", "The person's other devices stay signed in. After sign out everywhere none is", "TestLogoutAndList", ""},
	{"logout 4", "A request from another website gives 403, and the session keeps working", "TestHTTPLogout", ""},
	{"logout 5", "A database failure gives 500 and keeps the cookies", "TestHTTPLogout", ""},
	{"logout 6", "A logout and 40 refreshes at the same moment: no session is left", "TestRefreshRace", ""},
	{"messages 1", "2,000 requests at once: one row, one message, known and unknown alike", "TestStorePlaces", ""},
	{"messages 2", "Refused 69 seconds after the last, accepted after 70", "TestMsgAskAndCheck, TestStorePlaces", "Here with resend_after 30 s, the smallest allowed"},
	{"messages 3", "A code works once, only in its login, not after 5 wrong tries or ttl", "TestMsgAskAndCheck, TestStoreCodes", "ttl 1 minute"},
	{"messages 4", "A stranger can't break a code already sent", "TestMsgAskAndCheck", ""},
	{"messages 5", "The waits a stranger sees are the same whether the owner logs in or not", "TestStorePlaces", ""},
	{"messages 6", "Database, logs and events never contain a code", "TestMsgCanary", ""},
	{"messages 7", "30 events at once give one notice that says 30; one during sending isn't lost", "TestStoreNotices (event during sending)", ""},
	{"messages 8", "A rolled back change sends nothing; a mail server that is down undoes nothing", "TestMsgNotice (rollback)", ""},
	{"messages 9", "Many notices of one kind never delay another kind", "TestStoreNotices", "Not tested here: needs more than per_day notices over hours"},
	{"messages 10", "Line breaks never add a header or a receiver", "TestMsgSMTPInjection", ""},
	{"messages 11", "Sending without encryption or a redirect of an API is refused", "TestMsgSMTP, TestMsgAPI", ""},
	{"account 1", "Creating one email many times at once: only one can verify it", "TestStoreAccounts", ""},
	{"account 2", "Weak passwords are refused with the reason", "TestNewPassword", ""},
	{"account 3", "A copy of the database has no readable secret and no testable hash", "TestSealOpen", ""},
	{"account 4", "An encrypted value copied into another row can't be opened", "TestSealOpen", ""},
	{"account 5", "An unverified email or phone never logs in", "", ""},
}

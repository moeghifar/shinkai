package shinkai

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

// RFC 6238, appendix B.
func TestTOTPVectors(t *testing.T) {
	seed := strings.Repeat("1234567890", 7)
	for _, v := range []struct {
		at                   int64
		sha1, sha256, sha512 string
	}{
		{59, "94287082", "46119246", "90693936"},
		{1111111109, "07081804", "68084774", "25091201"},
		{1111111111, "14050471", "67062674", "99943326"},
		{1234567890, "89005924", "91819424", "93441116"},
		{2000000000, "69279037", "90698825", "38618901"},
		{20000000000, "65353130", "77737706", "47863826"},
	} {
		for alg, c := range map[string]struct {
			size int
			code string
		}{"sha1": {20, v.sha1}, "sha256": {32, v.sha256}, "sha512": {64, v.sha512}} {
			for digits := 6; digits <= 8; digits++ {
				step, ok := checkTOTP([]byte(seed[:c.size]), totpParams{alg, digits, 30}, 0, 0, c.code[8-digits:], time.Unix(v.at, 0), 0)
				if !ok || step != v.at/30 {
					t.Errorf("%s %d digits at %d: %d %v", alg, digits, v.at, step, ok)
				}
			}
		}
	}
}

func TestTOTPSteps(t *testing.T) {
	secret, p, now := []byte("12345678901234567890"), totpParams{"sha1", 6, 30}, time.Unix(1111111111, 0)
	cur := now.Unix() / 30
	code := func(step int64) string { return totpCode(totpHashes["sha1"], secret, step, 6) }
	for _, c := range []struct {
		name        string
		code        string
		back, ahead int
		last        int64
		step        int64 // 0 = refused
	}{
		{"current", code(cur), 1, 0, 0, cur},
		{"before", code(cur - 1), 1, 0, 0, cur - 1},
		{"before, not allowed", code(cur - 1), 0, 0, 0, 0},
		{"two before", code(cur - 2), 1, 0, 0, 0},
		{"next", code(cur + 1), 1, 0, 0, 0},
		{"next, allowed", code(cur + 1), 1, 1, 0, cur + 1},
		{"used", code(cur), 1, 0, cur, 0},
		{"older than the used one", code(cur - 1), 1, 0, cur, 0},
		{"after the used one", code(cur), 1, 0, cur - 1, cur},
		{"empty", "", 1, 0, 0, 0},
		{"short", code(cur)[1:], 1, 0, 0, 0},
		{"long", code(cur) + "0", 1, 0, 0, 0},
		{"space", " " + code(cur), 1, 0, 0, 0},
	} {
		if step, ok := checkTOTP(secret, p, c.back, c.ahead, c.code, now, c.last); step != c.step || ok != (c.step != 0) {
			t.Errorf("%s: %d %v", c.name, step, ok)
		}
	}
	for _, bad := range []totpParams{{}, {"md5", 6, 30}, {"sha1", 5, 30}, {"sha1", 0, 30}, {"sha1", 9, 30}, {"sha1", 6, 0}} {
		if _, ok := checkTOTP(secret, bad, 1, 0, "", now, 0); ok {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, ok := checkTOTP(nil, p, 1, 0, totpCode(totpHashes["sha1"], nil, cur, 6), now, 0); ok {
		t.Error("empty secret accepted")
	}
}

func TestNewTOTP(t *testing.T) {
	for alg, size := range map[string]int{"sha1": 20, "sha256": 32, "sha512": 64} {
		set := &AuthenticatorSettings{Default: alg, Digits: 6, Period: Duration(30 * time.Second)}
		name := "Kopi & Teh: 100% #1/2?+"
		secret, p, text, link := newTOTP(set, name)
		back, err := base32Text.DecodeString(text)
		if len(secret) != size || err != nil || string(back) != string(secret) || p != (totpParams{alg, 6, 30}) {
			t.Error(alg, len(secret), p, err)
		}
		u, err := url.Parse(link)
		if err != nil || strings.ContainsAny(link, "+ ") {
			t.Fatal(link, err)
		}
		q := u.Query()
		if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/"+name || q.Get("issuer") != name || q.Get("secret") != text ||
			q.Get("algorithm") != strings.ToUpper(alg) || q.Get("digits") != "6" || q.Get("period") != "30" || len(q) != 5 {
			t.Error(link)
		}
		if other, _, _, _ := newTOTP(set, name); string(other) == string(secret) {
			t.Error("the same secret twice")
		}
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes := newRecoveryCodes(10)
	seen := map[string]bool{}
	for _, c := range codes {
		clean := cleanRecoveryCode(c)
		if len(clean) != 26 || seen[clean] || clean != strings.ReplaceAll(c, "-", "") {
			t.Error(c, clean)
		}
		seen[clean] = true
		for _, typed := range []string{strings.ToLower(c), " " + strings.ReplaceAll(c, "-", " ") + "\r\n", clean, strings.ReplaceAll(c, "-", "\u2013")} {
			if cleanRecoveryCode(typed) != clean {
				t.Errorf("%q", typed)
			}
		}
	}
	if len(seen) != 10 {
		t.Error(len(seen), "codes")
	}
	a := strings.Repeat("A", 26)
	for _, junk := range []string{"", "-", a[1:], a + "A", a[1:] + "B", a[1:] + "1", a[1:] + "=", a[2:] + "é", a[1:] + "ı", a[1:] + "\xff", a + strings.Repeat(" ", 500)} {
		if got := cleanRecoveryCode(junk); got != "" {
			t.Errorf("%q: %q", junk, got)
		}
	}
}

func FuzzCleanRecoveryCode(f *testing.F) {
	f.Add(newRecoveryCodes(1)[0])
	f.Add(strings.Repeat("a", 26))
	f.Fuzz(func(t *testing.T, s string) {
		c := cleanRecoveryCode(s)
		if raw, err := base32Text.DecodeString(c); c != "" && (len(c) != 26 || err != nil || base32Text.EncodeToString(raw) != c || cleanRecoveryCode(c) != c) {
			t.Fatalf("%q: %q", s, c)
		}
	})
}

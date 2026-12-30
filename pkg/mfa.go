package shinkai

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"hash"
	"net/url"
	"strings"
	"time"
	"unicode"
)

type totpParams struct {
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"`
}

var totpHashes = map[string]func() hash.Hash{"sha1": sha1.New, "sha256": sha256.New, "sha512": sha512.New}

var base32Text = base32.StdEncoding.WithPadding(base32.NoPadding)

func newTOTP(set *AuthenticatorSettings, service string) (secret []byte, p totpParams, text, otpauth string) {
	p = totpParams{Algorithm: set.Default, Digits: set.Digits, Period: int(set.Period.D() / time.Second)}
	secret = make([]byte, totpHashes[p.Algorithm]().Size())
	rand.Read(secret)
	text = base32Text.EncodeToString(secret)
	name := strings.ReplaceAll(url.QueryEscape(service), "+", "%20")
	otpauth = fmt.Sprintf("otpauth://totp/%s?secret=%s&issuer=%s&algorithm=%s&digits=%d&period=%d",
		name, text, name, strings.ToUpper(p.Algorithm), p.Digits, p.Period)
	return secret, p, text, otpauth
}

func checkTOTP(secret []byte, p totpParams, back, ahead int, code string, now time.Time, last int64) (step int64, ok bool) {
	newHash := totpHashes[p.Algorithm]
	if newHash == nil || p.Digits < 6 || p.Digits > 8 || p.Period < 1 || len(secret) == 0 {
		return 0, false
	}
	current := now.Unix() / int64(p.Period)
	for s := current - int64(back); s <= current+int64(ahead); s++ {
		same := subtle.ConstantTimeCompare([]byte(totpCode(newHash, secret, s, p.Digits)), []byte(code)) == 1
		if same && s > last {
			step, ok = s, true
		}
	}
	return step, ok
}

func totpCode(newHash func() hash.Hash, secret []byte, step int64, digits int) string {
	m := hmac.New(newHash, secret)
	m.Write(binary.BigEndian.AppendUint64(nil, uint64(step)))
	sum := m.Sum(nil)
	n := binary.BigEndian.Uint32(sum[sum[len(sum)-1]&15:]) & 0x7fffffff
	return fmt.Sprintf("%010d", n)[10-digits:]
}

func newRecoveryCodes(n int) []string {
	codes := make([]string, n)
	for i := range codes {
		raw := make([]byte, 16)
		rand.Read(raw)
		t := base32Text.EncodeToString(raw)
		codes[i] = t[:5] + "-" + t[5:10] + "-" + t[10:15] + "-" + t[15:20] + "-" + t[20:]
	}
	return codes
}

func cleanRecoveryCode(typed string) string {
	if len(typed) > 200 {
		return ""
	}
	t := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r) || unicode.Is(unicode.Pd, r):
			return -1
		case 'a' <= r && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, typed)
	raw, err := base32Text.DecodeString(t)
	if err != nil || len(raw) != 16 || base32Text.EncodeToString(raw) != t {
		return ""
	}
	return t
}

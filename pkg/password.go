package shinkai

import (
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/moeghifar/libgo/pkg/xerr"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// hasher does the expensive work for passwords and PINs, with a limited number of places.
// The work runs in the goroutine of the caller. Work that has started isn't stopped by ctx.
type hasher struct {
	set     HashSettings
	maxWait time.Duration
	never   string // see dummy

	places int   // hashes at once
	perIP  int   // of them for one IP
	open   int   // of them for unknown devices
	memory int64 // bytes for all hashes at once

	mu      sync.Mutex
	used    int
	usedBy  map[netip.Prefix]int
	unknown int
	usedMem int64
	waiting []*hashPlace // in order
}

// who asks for a hashing place: one IP gets at most a quarter, and a quarter is kept for known devices.
type who struct {
	IP    netip.Addr
	Known bool
}

// hashPlace is one place, or the wish for one. ready closes when it is given.
type hashPlace struct {
	net   netip.Prefix
	known bool
	mem   int64
	ready chan struct{}
}

func newHasher(h HashSettings, maxParallel int, maxWait time.Duration) *hasher {
	return newHasherWithMemory(h, maxParallel, maxWait, memoryLimit()/2)
}

func newHasherWithMemory(h HashSettings, maxParallel int, maxWait time.Duration, memory int64) *hasher {
	places := maxParallel
	if places <= 0 {
		places = max(1, runtime.GOMAXPROCS(0)*3/4) // with all of them, a rush of logins makes every session check wait
	}
	if h.Algorithm == "scrypt" {
		places = int(max(1, min(int64(places), memory/scryptMemory(h.LN, 8, h.P))))
	}
	n := &hasher{set: h, maxWait: maxWait, places: places, perIP: max(1, places/4), open: max(1, places-max(1, places/4)),
		memory: memory, usedBy: map[netip.Prefix]int{}}
	salt, key := make([]byte, 16), make([]byte, n.keyLen())
	rand.Read(salt)
	rand.Read(key)
	n.never = n.encode(salt, key)
	return n
}

// memoryLimit of this process: GOMEMLIMIT or the container (cgroup 2), the smaller one.
func memoryLimit() int64 {
	limit := debug.SetMemoryLimit(-1)
	if b, err := os.ReadFile("/sys/fs/cgroup/memory.max"); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil { // or "max"
			limit = min(limit, n)
		}
	}
	if limit <= 0 {
		return math.MaxInt64
	}
	return limit
}

func scryptMemory(ln, r, p int) int64 { return 128 * int64(r) * (int64(1)<<ln + int64(p)) }

// fits needs the lock. Memory never stops the only hash, else a small server could never check it.
func (h *hasher) fits(p *hashPlace) bool {
	return h.used < h.places && (!p.net.IsValid() || h.usedBy[p.net] < h.perIP) && (p.known || h.unknown < h.open) &&
		(h.used == 0 || p.mem <= h.memory-h.usedMem)
}

// take needs the lock. n is 1, or -1 to give the place back.
func (h *hasher) take(p *hashPlace, n int) {
	h.used += n
	h.usedMem += int64(n) * p.mem
	if !p.known {
		h.unknown += n
	}
	if h.usedBy[p.net] += n; h.usedBy[p.net] == 0 {
		delete(h.usedBy, p.net)
	}
}

// acquire waits for a place. Without an error, the caller must call release.
func (h *hasher) acquire(ctx context.Context, w who, mem int64) (*hashPlace, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := &hashPlace{net: netOf(w.IP, 64), known: w.Known, mem: mem, ready: make(chan struct{})}
	h.mu.Lock()
	if h.fits(p) {
		h.take(p, 1)
		h.mu.Unlock()
		return p, nil
	}
	h.waiting = append(h.waiting, p)
	h.mu.Unlock()

	timer := time.NewTimer(h.maxWait)
	defer timer.Stop()
	var err error
	select {
	case <-p.ready:
		return p, nil
	case <-timer.C:
		err = fail(CodeBusy, nil)
	case <-ctx.Done():
		err = ctx.Err()
	}
	h.mu.Lock()
	i := slices.Index(h.waiting, p)
	if i >= 0 {
		h.waiting = slices.Delete(h.waiting, i, i+1)
	}
	h.mu.Unlock()
	if i < 0 { // it was given in this very moment
		h.release(p)
	}
	return nil, err
}

// ponytail: walks the whole queue; it holds at most the requests of max_wait, which the limits per IP keep short.
// release gives the place back, and all free places to those who wait longest and may have one.
func (h *hasher) release(p *hashPlace) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.take(p, -1)
	h.waiting = slices.DeleteFunc(h.waiting, func(w *hashPlace) bool {
		if !h.fits(w) {
			return false
		}
		h.take(w, 1)
		close(w.ready)
		return true
	})
}

// make returns a new hash in the current form. The error is CodeBusy if no place got free in time.
func (h *hasher) make(ctx context.Context, w who, secret string) (string, error) {
	var mem int64
	if h.set.Algorithm == "scrypt" {
		mem = scryptMemory(h.set.LN, 8, h.set.P)
	}
	place, err := h.acquire(ctx, w, mem)
	if err != nil {
		return "", err
	}
	defer h.release(place)
	salt := make([]byte, 16)
	rand.Read(salt)
	var key []byte
	switch h.set.Algorithm {
	case "pbkdf2-sha256":
		key, err = pbkdf2.Key(sha256.New, secret, salt, h.set.Iterations, h.keyLen())
	case "pbkdf2-sha384":
		key, err = pbkdf2.Key(sha512.New384, secret, salt, h.set.Iterations, h.keyLen())
	case "scrypt":
		key, err = scrypt.Key([]byte(secret), salt, 1<<h.set.LN, 8, h.set.P, h.keyLen())
	default:
		err = errHashForm
	}
	if err != nil {
		return "", err
	}
	return h.encode(salt, key), nil
}

func (h *hasher) keyLen() int {
	if h.set.Algorithm == "pbkdf2-sha384" {
		return 48
	}
	return 32
}

// prefix is the algorithm and its settings, as they stand in front of every hash of the current form.
func (h *hasher) prefix() string {
	if h.set.Algorithm == "scrypt" {
		return fmt.Sprintf("$scrypt$ln=%d,r=8,p=%d$", h.set.LN, h.set.P)
	}
	return fmt.Sprintf("$%s$i=%d$", h.set.Algorithm, h.set.Iterations)
}

func (h *hasher) encode(salt, key []byte) string {
	return h.prefix() + hashBase64.EncodeToString(salt) + "$" + hashBase64.EncodeToString(key)
}

// verify checks any supported form. outdated: store it again in the current form.
func (h *hasher) verify(ctx context.Context, w who, secret, encoded string) (ok, outdated bool, err error) {
	check, mem, err := parseHash(encoded)
	if err != nil {
		return false, false, err
	}
	place, err := h.acquire(ctx, w, mem)
	if err != nil {
		return false, false, err
	}
	defer h.release(place)
	if ok, err = check(secret); err != nil || !ok {
		return false, false, err
	}
	// bcrypt never saw what comes after 72 bytes, so it may contain a typo: such a hash stays.
	unsure := strings.HasPrefix(encoded, "$2") && len(secret) > 72
	return true, !strings.HasPrefix(encoded, h.prefix()) && !unsure, nil
}

// dummy is a hash in the current form that nothing matches: the same work for unknown accounts.
// Its key is random bytes, not the hash of something.
func (h *hasher) dummy() string { return h.never }

var (
	errHashForm = errors.New("shinkai: unknown or refused form of a password hash")
	hashBase64  = base64.RawStdEncoding.Strict()
)

const hashTail = `\$([A-Za-z0-9+/]{11,86})\$([A-Za-z0-9+/]{22,86})\z`

var (
	pbkdf2Form = regexp.MustCompile(`\A\$pbkdf2-(sha256|sha384)\$i=([1-9][0-9]{0,6})` + hashTail)
	scryptForm = regexp.MustCompile(`\A\$scrypt\$ln=([1-9][0-9]?),r=([1-9][0-9]?),p=([1-9][0-9]?)` + hashTail)
	argon2Form = regexp.MustCompile(`\A\$argon2id\$v=19\$m=([1-9][0-9]{0,6}),t=([1-9][0-9]?),p=([1-9][0-9]?)` + hashTail)
	bcryptForm = regexp.MustCompile(`\A\$2[aby]\$([01][0-9])\$[./A-Za-z0-9]{53}\z`)
)

// parseHash finds the algorithm by the start of the text and refuses what costs too much, before any work.
// mem is the memory that check needs.
func parseHash(encoded string) (check func(secret string) (bool, error), mem int64, err error) {
	if m := bcryptForm.FindStringSubmatch(encoded); m != nil {
		if cost, _ := strconv.Atoi(m[1]); cost < bcrypt.MinCost || cost > 14 {
			return nil, 0, errHashForm
		}
		return func(secret string) (bool, error) {
			err := bcrypt.CompareHashAndPassword([]byte(encoded), []byte(secret))
			if errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
				return false, nil
			}
			return err == nil, err
		}, 0, nil
	}

	var derive func(secret string, salt []byte, size int) ([]byte, error)
	num := func(s string) int { n, _ := strconv.Atoi(s); return n }
	var tail []string
	if m := pbkdf2Form.FindStringSubmatch(encoded); m != nil {
		rounds := num(m[2])
		if rounds > 5_000_000 {
			return nil, 0, errHashForm
		}
		tail = m[3:]
		derive = func(secret string, salt []byte, size int) ([]byte, error) {
			if m[1] == "sha384" {
				return pbkdf2.Key(sha512.New384, secret, salt, rounds, size)
			}
			return pbkdf2.Key(sha256.New, secret, salt, rounds, size)
		}
	} else if m := scryptForm.FindStringSubmatch(encoded); m != nil {
		ln, r, p := num(m[1]), num(m[2]), num(m[3])
		if ln > 18 || r > 8 || p > 8 {
			return nil, 0, errHashForm
		}
		tail, mem = m[4:], scryptMemory(ln, r, p)
		derive = func(secret string, salt []byte, size int) ([]byte, error) {
			return scrypt.Key([]byte(secret), salt, 1<<ln, r, p, size)
		}
	} else if m := argon2Form.FindStringSubmatch(encoded); m != nil {
		kib, t, p := num(m[1]), num(m[2]), num(m[3])
		if kib > 256*1024 || t > 10 || p > 16 {
			return nil, 0, errHashForm
		}
		tail, mem = m[4:], int64(kib)*1024
		derive = func(secret string, salt []byte, size int) ([]byte, error) {
			return argon2.IDKey([]byte(secret), salt, uint32(t), uint32(kib), uint8(p), uint32(size)), nil
		}
	} else {
		return nil, 0, errHashForm
	}

	salt, e1 := hashBase64.DecodeString(tail[0])
	want, e2 := hashBase64.DecodeString(tail[1])
	if e1 != nil || e2 != nil {
		return nil, 0, errHashForm
	}
	return func(secret string) (bool, error) {
		got, err := derive(secret, salt, len(want))
		return err == nil && subtle.ConstantTimeCompare(got, want) == 1, err
	}, mem, nil
}

// normalize is NFC. Every password passes it before make and verify.
func normalize(password string) string { return norm.NFC.String(password) }

//go:embed passwords_common.txt
var commonText string

var commonPasswords = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for p := range strings.Lines(commonText) {
		m[strings.TrimSpace(p)] = true
	}
	return m
})

// refuse builds the answer for a new password or PIN. detail never contains the value.
func refuse(code, pointer, detail string) error {
	e := fail(code, nil)
	e.Detail = detail
	e.Source = &xerr.ErrorSource{Pointer: pointer}
	return e
}

// foldText is the form in which values are compared.
func foldText(s string) string { return strings.ToLower(normalize(strings.TrimSpace(s))) }

// checkNewPassword returns *xerr.Error CodeAccountInvalid with pointer /password and the reason as Detail.
func checkNewPassword(set *PasswordSettings, service, password string, personal []string) error {
	bad := func(detail string) error { return refuse(CodeAccountInvalid, "/password", detail) }
	password = normalize(password)
	switch {
	case !utf8.ValidString(password):
		return bad("The password isn't valid text.")
	case utf8.RuneCountInString(password) < set.MinLen:
		return bad(fmt.Sprintf("The password needs at least %d characters.", set.MinLen))
	case len(password) > set.MaxLen:
		return bad(fmt.Sprintf("The password can have at most %d bytes.", set.MaxLen))
	}

	low := strings.ToLower(password)
	runes := []rune(low)
	period := smallestPeriod(runes)
	if (period <= 4 && period < len(runes)) || isRun(runes) {
		return bad("The password is a simple pattern.")
	}
	// "passwordpassword" is refused like "password".
	for _, p := range []string{strings.TrimSpace(low), strings.TrimSpace(string(runes[:period]))} {
		if commonPasswords()[p] {
			return bad("The password is too common.")
		}
		if p == foldText(service) || slices.ContainsFunc(set.Blocklist, func(b string) bool { return p == foldText(b) }) {
			return bad("This password is not allowed.")
		}
	}
	for _, v := range personal {
		v = foldText(v)
		local, _, _ := strings.Cut(v, "@")
		if strings.HasPrefix(v, "+") && len(v) > 8 { // a phone number, also without the country code
			local = v[len(v)-8:]
		}
		for _, part := range []string{v, local} {
			if utf8.RuneCountInString(part) >= 4 && strings.Contains(low, part) {
				return bad("The password contains your own data.")
			}
		}
	}
	return nil
}

// isRun: at most two pieces such as aaaaaaa, 1234567890 or gfedcba.
func isRun(s []rune) bool {
	breaks := 0
	for i := 1; i < len(s); i++ {
		d := s[i] - s[i-1]
		if (d < -1 || d > 1) && !(s[i-1] == '9' && s[i] == '0') && !(s[i-1] == '0' && s[i] == '9') {
			breaks++
		}
	}
	return breaks <= 1 && len(s) >= 6
}

// The most used PINs that no rule below finds.
var commonPINs = strings.Fields(`
	1004 1122 1313 1998 2001 2580 6969 1123 1230 1236 1379 1397 7410 8520 1133 1144 1155 2233 3344 5566 7788 8899
	10203 11223 12233 12321 13579 14789 11122 25800 52013 54320 78963 98765 12344 11112
	100200 101010 102030 110110 111222 111333 112211 112233 112358 121314 123321 123654 123789 124578 131421 142536
	147258 147852 147896 159357 159753 168168 200000 222333 223344 246810 258000 258046 258369 258456 321654 332211
	333444 334455 336699 445566 456123 456789 520131 520520 554433 556677 654123 665544 667788 696969 741852 753951
	778899 789123 789456 789654 852456 887766 951753 963852 987456 998877 100000 100001 111112 123455 123457 123450
	1111222 1112233 1122334 5201314 1234321 1472583 7894561 1234566 1234568
	11112222 11223344 12344321 12341234 14725836 87654322 11111112 12345679 78945612 147258369 987456321 789456123
	123123321 112233445 1122334455 1234554321 1029384756 147852369 741852963`)

// checkNewPIN returns CodePINValidation.
func checkNewPIN(set *PINSettings, pin string, personal []string) error {
	bad := func(detail string) error { return refuse(CodePINValidation, "/pin", detail) }
	if len(pin) < set.MinLength || len(pin) > set.MaxLength || strings.Trim(pin, "0123456789") != "" {
		if set.MinLength == set.MaxLength {
			return bad(fmt.Sprintf("The PIN needs %d digits.", set.MinLength))
		}
		return bad(fmt.Sprintf("The PIN needs %d to %d digits.", set.MinLength, set.MaxLength))
	}
	steady := true // 111111, 123456, 098765, 246802: the same step from digit to digit
	for i := 2; i < len(pin); i++ {
		steady = steady && (pin[i]-pin[i-1]+10)%10 == (pin[1]-pin[0]+10)%10
	}
	if steady || smallestPeriod([]byte(pin)) <= len(pin)/2 || slices.Contains(commonPINs, pin) {
		return bad("This PIN is too easy to guess.")
	}
	for _, v := range personal {
		digits := strings.Map(func(r rune) rune {
			if r < '0' || r > '9' {
				return -1
			}
			return r
		}, v)
		if strings.Contains(digits, pin) || slices.Contains(datePINs(v), pin) {
			return bad("The PIN is part of your own data.")
		}
	}
	return nil
}

// datePINs are the PINs people make from a date such as a birthday. Empty if v isn't a date.
func datePINs(v string) (pins []string) {
	v = strings.TrimSpace(v)
	if len(v) > 10 && v[4] == '-' && (v[10] == 'T' || v[10] == ' ') {
		v = v[:10] // the date of a time stamp
	}
	v = strings.Join(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("-/., ", r) }), "-")
	for _, in := range []string{"2006-1-2", "2-1-2006", "1-2-2006", "2-1-06", "1-2-06", "20060102", "02012006", "01022006",
		"2-January-2006", "2-Jan-2006", "January-2-2006", "Jan-2-2006"} {
		t, err := time.Parse(in, v)
		if err != nil {
			continue
		}
		for _, out := range []string{"0201", "0102", "2006", "020106", "010206", "060102", "200601", "012006",
			"02012006", "01022006", "20060102"} {
			pins = append(pins, t.Format(out))
		}
	}
	return pins
}

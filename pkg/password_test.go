package shinkai

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/moeghifar/libgo/pkg/xerr"
	"golang.org/x/crypto/bcrypt"
)

var (
	quickHash = HashSettings{Algorithm: "pbkdf2-sha256", Iterations: 1000}
	stranger  = who{IP: netip.MustParseAddr("192.0.2.1")}
)

// Made with other programs than this one.
var hashVectors = [][2]string{
	{"kopi hitam tanpa gula", "$pbkdf2-sha256$i=600000$AAECAwQFBgcICQoLDA0ODw$5ro7ghQdPEZW/eeQBIFsC+k9pwTM4rfA1AZO66HtXPg"},
	{"kopi hitam tanpa gula", "$pbkdf2-sha384$i=220000$AAECAwQFBgcICQoLDA0ODw$goiR6DXsaLQEMEt/x4NS6MIqzzNINtkmsU3FFuFb8PoL2bT/VNvOAMTuZJtQciJo"},
	{"kopi hitam tanpa gula", "$scrypt$ln=17,r=8,p=1$AAECAwQFBgcICQoLDA0ODw$w+jIcneygFLruIDF9rX/p4Qa/iudd3PEbYKSFiQNOZE"},
	{"kopi hitam tanpa gula", "$2b$12$Owm70FM8mlKp05fNnFQhIeeN9yGkZuRPOY4ETyWQg/Epeb.kVg3Bu"},
	{"kopi hitam tanpa gula", "$2a$12$VkdJoaJdwm.5VYG1trn2VeZW88TtOvRiQ96qhTdVgmzfr5BRfAzTy"},
	{"kopi hitam tanpa gula", "$2y$12$JFF80.yBXzcjgro0uaUJZ.48eqVjxkack.4LEbfw0nRofE96i4KRy"},
	{"password", "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc"},
}

func TestHashVectors(t *testing.T) {
	h := newHasher(HashSettings{Algorithm: "pbkdf2-sha256", Iterations: 600000}, 0, time.Second)
	for i, v := range hashVectors {
		ok, outdated, err := h.verify(t.Context(), stranger, v[0], v[1])
		if !ok || err != nil || outdated != (i > 0) {
			t.Errorf("%s: ok %v outdated %v err %v", v[1], ok, outdated, err)
		}
		if ok, outdated, err := h.verify(t.Context(), stranger, v[0]+"x", v[1]); ok || outdated || err != nil {
			t.Errorf("%s: wrong password: ok %v outdated %v err %v", v[1], ok, outdated, err)
		}
	}
}

func TestHashMake(t *testing.T) {
	for _, set := range []HashSettings{quickHash, {Algorithm: "pbkdf2-sha384", Iterations: 1000}, {Algorithm: "scrypt", LN: 10, P: 1}} {
		h := newHasher(set, 1, time.Second)
		a, err := h.make(t.Context(), stranger, "teh manis")
		b, _ := h.make(t.Context(), stranger, "teh manis")
		if err != nil || a == b {
			t.Fatal("no salt", err)
		}
		if ok, outdated, err := h.verify(t.Context(), stranger, "teh manis", a); !ok || outdated || err != nil {
			t.Error(set.Algorithm, ok, outdated, err)
		}
		if ok, _, err := h.verify(t.Context(), stranger, "teh manis", h.dummy()); ok || err != nil || len(h.dummy()) != len(a) ||
			!strings.HasPrefix(h.dummy(), h.prefix()) || h.dummy() != h.dummy() {
			t.Error(set.Algorithm, "dummy", ok, err)
		}
		set.Iterations, set.P = set.Iterations+1, set.P+1
		if ok, outdated, _ := newHasher(set, 1, time.Second).verify(t.Context(), stranger, "teh manis", a); !ok || !outdated {
			t.Error(set.Algorithm, "new setting not seen")
		}
	}
	if _, err := newHasher(HashSettings{Algorithm: "md5"}, 1, time.Second).make(t.Context(), stranger, "x"); err == nil {
		t.Error("unknown algorithm made a hash")
	}
}

func TestBcryptOver72Bytes(t *testing.T) {
	long := strings.Repeat("a", 72)
	b, _ := bcrypt.GenerateFromPassword([]byte(long), 4)
	h := newHasher(quickHash, 1, time.Second)
	if ok, outdated, _ := h.verify(t.Context(), stranger, long, string(b)); !ok || !outdated {
		t.Error("72 bytes must be stored again")
	}
	if ok, outdated, _ := h.verify(t.Context(), stranger, long+"typo", string(b)); !ok || outdated {
		t.Error("more than 72 bytes must not be stored again")
	}
}

var refusedHashes = func() []string {
	s, h := "AAECAwQFBgcICQoLDA0ODw", strings.Repeat("A", 43)
	tail := s + "$" + h
	return []string{"", "x", "plain", "$", "$$$$", "$2b$31$" + strings.Repeat("a", 53), "$2b$15$" + strings.Repeat("a", 53),
		"$2b$03$" + strings.Repeat("a", 53), "$2x$10$" + strings.Repeat("a", 53), "$2b$10$" + strings.Repeat("a", 52),
		"$2b$10$" + strings.Repeat("a", 53) + "\n",
		"$argon2id$v=19$m=262145,t=1,p=1$" + tail, "$argon2id$v=19$m=65536,t=11,p=1$" + tail, "$argon2id$v=19$m=65536,t=1,p=17$" + tail,
		"$argon2id$v=19$m=65536,t=0,p=1$" + tail, "$argon2id$v=19$m=65536,t=1,p=0$" + tail,
		"$argon2id$v=16$m=65536,t=2,p=1$" + tail, "$argon2i$v=19$m=65536,t=2,p=1$" + tail,
		"$pbkdf2-sha256$i=5000001$" + tail, "$pbkdf2-sha256$i=99999999999999999999$" + tail, "$pbkdf2-sha256$i=0$" + tail,
		"$pbkdf2-sha256$i=-1$" + tail, "$pbkdf2-sha256$i=0600000$" + tail, "$pbkdf2-sha1$i=600000$" + tail,
		"$pbkdf2-sha256$i=600000$" + s + "$", "$pbkdf2-sha256$i=600000$$" + h, "$pbkdf2-sha256$i=600000$" + tail + "\n",
		"$pbkdf2-sha256$i=600000$" + s + "$" + h[:42] + "B", // unused bits set: a second text for one hash
		"$pbkdf2-sha256$i=600000$" + s + "$" + h + "=", " $pbkdf2-sha256$i=600000$" + tail,
		"$scrypt$ln=19,r=8,p=1$" + tail, "$scrypt$ln=17,r=9,p=1$" + tail, "$scrypt$ln=17,r=8,p=9$" + tail, "pbkdf2_sha256$600000$salt$" + h}
}()

func TestHashRefusedBeforeWork(t *testing.T) {
	h := newHasher(quickHash, 1, time.Hour)
	h.used = h.places // no place is free, so any work would hang
	for _, e := range refusedHashes {
		if ok, _, err := h.verify(t.Context(), stranger, "a", e); ok || !errors.Is(err, errHashForm) {
			t.Errorf("%q: %v %v", e, ok, err)
		}
	}
}

func FuzzHashForm(f *testing.F) {
	for _, v := range hashVectors {
		f.Add(v[1])
	}
	for _, e := range refusedHashes {
		f.Add(e)
	}
	h := newHasher(quickHash, 1, time.Second)
	f.Fuzz(func(t *testing.T, e string) {
		_, mem, err := parseHash(e)
		if err != nil {
			return
		}
		if mem > scryptMemory(18, 8, 8) {
			t.Fatalf("too much memory: %q", e)
		}
		if small := pbkdf2Form.FindStringSubmatch(e); mem < 1<<20 && (small == nil || len(small[2]) < 4) && !strings.HasPrefix(e, "$2") {
			if ok, _, _ := h.verify(context.Background(), stranger, "a", e); ok {
				t.Fatalf("matched: %q", e)
			}
		}
	})
}

func addr(n byte) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, n}) }

func TestHashPlaces(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := newHasher(quickHash, 8, 2*time.Second)
		take := func(w who) *hashPlace {
			t.Helper()
			p, err := h.acquire(t.Context(), w, 0)
			if err != nil {
				t.Fatal("no place:", err)
			}
			return p
		}
		busy := func(why string, w who) {
			t.Helper()
			start := time.Now()
			_, err := h.acquire(t.Context(), w, 0)
			if !IsCode(err, CodeBusy) || time.Since(start) != 2*time.Second {
				t.Errorf("%s: %v after %v", why, err, time.Since(start))
			}
			if e := fail(CodeFailed, nil); !errors.As(err, &e) || e.Meta["retry_after"] != 2 { // says when to try again
				t.Errorf("%s: LOGIN-BUSY without retry_after: %v", why, e.Meta)
			}
		}
		one := netip.MustParseAddr("2001:db8::1")
		places := []*hashPlace{take(who{IP: one}), take(who{IP: one})}
		busy("a third place for one /64", who{IP: netip.MustParseAddr("2001:db8::2")})
		busy("a third place for one IP, known", who{IP: one, Known: true})
		for i := range byte(4) {
			places = append(places, take(who{IP: addr(i)}))
		}
		busy("the places kept for known devices", who{IP: addr(9)})
		places = append(places, take(who{IP: addr(9), Known: true}), take(who{IP: addr(10), Known: true}))
		busy("a ninth place", who{IP: addr(11), Known: true})

		// Waiting: the first who may have the place gets it.
		var order []string
		var wg sync.WaitGroup
		wait := func(name string, w who) {
			wg.Go(func() {
				if p, err := h.acquire(t.Context(), w, 0); err == nil {
					order = append(order, name)
					time.Sleep(time.Millisecond)
					h.release(p)
				}
			})
			synctest.Wait()
		}
		wait("same net", who{IP: one})
		wait("other", who{IP: addr(12)})
		h.release(places[2]) // of another IP: "same net" still has 2
		wg.Wait()
		if len(order) != 1 || order[0] != "other" {
			t.Error("order", order)
		}
		ctx, cancel := context.WithCancel(t.Context())
		wg.Go(func() {
			if _, err := h.acquire(ctx, who{IP: one}, 0); !errors.Is(err, context.Canceled) {
				t.Error("cancel:", err)
			}
		})
		synctest.Wait()
		cancel()
		wg.Wait()
		if _, err := h.acquire(ctx, who{IP: addr(99)}, 0); err == nil {
			t.Error("a dead ctx got a place")
		}
		for i, p := range places {
			if i != 2 {
				h.release(p)
			}
		}
		if h.used != 0 || h.unknown != 0 || h.usedMem != 0 || len(h.usedBy) != 0 || len(h.waiting) != 0 {
			t.Errorf("places lost: %+v", h)
		}
	})
}

func TestHashPlacesSmall(t *testing.T) {
	for _, c := range []struct{ parallel, places, perIP, open int }{{1, 1, 1, 1}, {2, 2, 1, 1}, {3, 3, 1, 2}, {4, 4, 1, 3}, {9, 9, 2, 7}} {
		if h := newHasher(quickHash, c.parallel, 0); h.places != c.places || h.perIP != c.perIP || h.open != c.open {
			t.Errorf("%+v: %d %d %d", c, h.places, h.perIP, h.open)
		}
	}
	const mib = 1 << 20
	s := HashSettings{Algorithm: "scrypt", LN: 17, P: 1} // 128 MiB
	for _, c := range []struct {
		memory int64
		places int
	}{{64 * mib, 1}, {600 * mib, 4}, {1 << 50, 32}} {
		if h := newHasherWithMemory(s, 32, 0, c.memory); h.places != c.places {
			t.Errorf("%d MiB: %d places", c.memory/mib, h.places)
		}
	}
	// Imported hashes with much memory, while the config needs none.
	h := newHasherWithMemory(quickHash, 32, time.Millisecond, 300*mib)
	big, err := h.acquire(t.Context(), who{IP: addr(1)}, 400*mib)
	if err != nil {
		t.Fatal("the only hash must always run")
	}
	if _, err := h.acquire(t.Context(), who{IP: addr(2)}, mib); !IsCode(err, CodeBusy) {
		t.Error("memory limit passed:", err)
	}
	h.release(big)
}

func TestHashPanicGivesPlaceBack(t *testing.T) {
	h := newHasher(HashSettings{Algorithm: "pbkdf2-sha256", Iterations: 1}, 1, time.Millisecond)
	h.set = HashSettings{Algorithm: "scrypt", LN: -1} // a negative shift panics
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic, the test tests nothing")
			}
		}()
		h.make(t.Context(), stranger, "x")
	}()
	if h.used != 0 || len(h.usedBy) != 0 {
		t.Error("place lost")
	}
}

// Many at once, with timeouts and cancels: never more than allowed, nothing lost.
func TestHashPlacesParallel(t *testing.T) {
	h := newHasher(quickHash, 8, 3*time.Millisecond)
	var now, most, done, refused atomic.Int64
	var wg sync.WaitGroup
	for i := range 2000 {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(t.Context(), time.Duration(i%7+1)*time.Millisecond)
			defer cancel()
			p, err := h.acquire(ctx, who{IP: addr(byte(i % 50)), Known: i%3 == 0}, 0)
			if err != nil {
				refused.Add(1)
				return
			}
			n := now.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			time.Sleep(100 * time.Microsecond)
			now.Add(-1)
			done.Add(1)
			h.release(p)
		})
	}
	wg.Wait()
	if most.Load() > 8 || done.Load() == 0 || h.used != 0 || h.unknown != 0 || len(h.usedBy) != 0 || len(h.waiting) != 0 {
		t.Errorf("most %d, done %d, refused %d, left %d", most.Load(), done.Load(), refused.Load(), h.used)
	}
}

func TestNewPassword(t *testing.T) {
	set := &PasswordSettings{MinLen: 15, MaxLen: 64, Blocklist: []string{"Tokoku-Rahasia-2026"}}
	short := &PasswordSettings{MinLen: 8, MaxLen: 64}
	personal := []string{"Budi.Santoso@example.com", "+6281234567890", "Bogor", "abc", "", "@"}
	for _, c := range []struct {
		set  *PasswordSettings
		pw   string
		good bool
	}{
		{set, "kopi hitam tanpa gula", true},
		{set, "abc kopi hitam tanpa gula", true}, // personal value of 3 characters
		{set, "kopi hitam 14c", false},
		{set, "kopi hitam 15ch", true},
		{set, strings.Repeat("é", 14), false},                     // 28 bytes, 14 characters
		{set, "kopi hitam 14" + "e\u0301", false},                 // 15 code points before NFC, 14 after
		{set, "ñandú kopi hitam", true},                           //
		{set, "kopi hitam " + strings.Repeat("ab cd", 11), false}, // 66 bytes
		{set, "kopi hitam tanpa \xff gula", false},
		{set, "aaaaaaaaaaaaaaaa", false},
		{set, "               ", false},
		{set, "abcabcabcabcabcabc", false},
		{set, "xK9#xK9#xK9#xK9#", false},
		{set, "234567890123456789", false},
		{set, "zyxwvutsrqponmlk", false},
		{set, "aaaaaaaa11111111", false},
		{set, "PasswordPassword", false},
		{set, "passwordpasswordpass", false},
		{set, "CorrectHorseBatteryStaple", false},
		{set, "correct horse battery staple", false},
		{set, "QWERTYUIOPasdfghjkl", false},
		{set, "tokoku-rahasia-2026", false},
		{set, "TokokuTokokuTokoku", false}, // the service name
		{set, "my budi.santoso login", false},
		{set, "BUDI.SANTOSO@example.com", false},
		{set, "rumah bogor nomor satu", false},
		{set, "nomor 081234567890 saya", false}, // the phone number as it is typed
		{short, "Tokoku", false},
		{short, "Sunshine1", false},
		{short, "abcd1234", false},
		{short, "vK3-qpZw", true},
	} {
		err := checkNewPassword(c.set, "Tokoku", c.pw, personal)
		if c.good != (err == nil) {
			t.Errorf("%q: %v", c.pw, err)
		}
		var x *xerr.Error
		if err != nil && (!errors.As(err, &x) || x.Code != CodeAccountInvalid || x.Source.Pointer != "/password" || x.Detail == "" ||
			strings.Contains(x.Detail, c.pw)) {
			t.Errorf("%q: bad error", c.pw)
		}
	}
	if err := checkNewPassword(short, "Warung Kopi", "WARUNG kopi", nil); err == nil {
		t.Error("service name accepted")
	}
	for p := range commonPasswords() {
		if p != strings.ToLower(normalize(p)) || len(p) < 8 {
			t.Errorf("list entry %q can never match", p)
		}
	}
}

func TestNewPIN(t *testing.T) {
	six, wide := &PINSettings{MinLength: 6, MaxLength: 6}, &PINSettings{MinLength: 4, MaxLength: 8}
	personal := []string{"1990-05-17", "+6281234598760", "3171234567890001", "Budi"}
	for _, c := range []struct {
		set  *PINSettings
		pin  string
		good bool
	}{
		{six, "804913", true}, {six, "170591", true}, {six, "728405", true},
		{six, "80491", false}, {six, "8049132", false}, {six, "", false}, {six, "80a913", false}, {six, "80491\n", false}, {six, "٨٠٤", false},
		{six, "111111", false}, {six, "000000", false}, {six, "123456", false}, {six, "654321", false}, {six, "567890", false},
		{six, "890123", false}, {six, "210987", false}, {six, "246802", false}, {six, "121212", false}, {six, "123123", false},
		{six, "112112", false}, {six, "112233", false}, {six, "159753", false},
		{six, "170590", false}, {six, "051790", false}, {six, "900517", false}, {six, "199005", false}, // the birthday
		{six, "345987", false}, {six, "317123", false}, // inside the phone number and an id number
		{wide, "17051990", false}, {wide, "05171990", false}, {wide, "19900517", false}, {wide, "1705", false}, {wide, "0517", false},
		{wide, "1990", false}, {wide, "8049", true}, {wide, "12341234", false}, {wide, "80498049", false}, {wide, "80491362", true},
	} {
		err := checkNewPIN(c.set, c.pin, personal)
		if c.good != (err == nil) || (err != nil && !IsCode(err, CodePINValidation)) {
			t.Errorf("%q: %v", c.pin, err)
		}
	}
	for _, v := range []string{"17/05/1990", "17-5-1990", "05/17/1990", "1990.05.17", "17 May 1990", "17 january 1990", "May 17, 1990",
		"1990-05-17T00:00:00Z", "1990-05-17 08:00:00", "19900517", "17/5/90"} {
		want := "170590"
		if strings.Contains(v, "january") {
			want = "170190"
		}
		if checkNewPIN(six, want, []string{v}) == nil {
			t.Errorf("birthday %q not seen", v)
		}
	}
}

func BenchmarkHashDefault(b *testing.B) {
	h := newHasher(HashSettings{Algorithm: "pbkdf2-sha256", Iterations: 600000}, 0, time.Minute)
	for b.Loop() {
		h.make(b.Context(), stranger, "kopi hitam tanpa gula")
	}
}

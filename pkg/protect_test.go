package shinkai

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moeghifar/mainecoon/token"
)

// keyStore is only the key methods, in memory. Tx rolls back.
type keyStore struct {
	Store
	mu       sync.Mutex
	rows     map[int64]KeyRow
	accounts bool
	fail     string
	locked   bool
}

func (s *keyStore) Tx(ctx context.Context, fn func(Store) error) error {
	s.mu.Lock() // like the advisory lock: one after the other
	defer s.mu.Unlock()
	old := maps.Clone(s.rows)
	s.locked = false
	err := fn(s)
	if err != nil {
		s.rows = old
	}
	return err
}
func (s *keyStore) err(op string) error {
	if s.fail == op {
		return errors.New("database is down")
	}
	return nil
}
func (s *keyStore) LockKeys(context.Context) error { s.locked = true; return s.err("lock") }
func (s *keyStore) Keys(context.Context) ([]KeyRow, error) {
	if !s.locked {
		return nil, errors.New("read without the lock")
	}
	return slices.Collect(maps.Values(s.rows)), s.err("keys")
}
func (s *keyStore) InsertKey(_ context.Context, k KeyRow) error {
	if _, ok := s.rows[k.ID]; ok {
		return errors.New("duplicate id")
	}
	if s.rows == nil {
		s.rows = map[int64]KeyRow{}
	}
	s.rows[k.ID] = k
	return s.err("insert")
}
func (s *keyStore) RewrapKey(_ context.Context, id int64, w string) error {
	r := s.rows[id]
	r.Wrapped = w
	s.rows[id] = r
	return s.err("rewrap")
}
func (s *keyStore) HasAccounts(context.Context) (bool, error) { return s.accounts, s.err("accounts") }

var (
	masterA = mustHex("8f3a1c5be2097d46b1f05e8a937c24d6601be94f7a35c8d20e9b7146fd52a803")
	masterB = mustHex("24d6601be94f7a35c8d20e9b7146fd52a8038f3a1c5be2097d46b1f05e8a937c")
)

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func newKeys(t testing.TB) (*keyStore, *protector) {
	t.Helper()
	st := &keyStore{}
	p, err := loadKeys(context.Background(), st, masterA, nil)
	if err != nil {
		t.Fatal(err)
	}
	return st, p
}

func TestMasterKeyRefused(t *testing.T) {
	count, down := make([]byte, 32), make([]byte, 32)
	for i := range count {
		count[i], down[i] = byte(i), byte(200-i)
	}
	for name, k := range map[string][]byte{
		"nil": nil, "short": masterA[:31], "long": append(slices.Clone(masterA), 1), "zero": make([]byte, 32),
		"equal": bytes.Repeat([]byte{7}, 32), "ab": bytes.Repeat([]byte("ab"), 16), "abc": bytes.Repeat([]byte("abc"), 11)[:32],
		"half": bytes.Repeat(masterA[:16], 2), "counting": count, "down": down,
	} {
		st := &keyStore{}
		if _, err := loadKeys(t.Context(), st, k, nil); err == nil || len(st.rows) != 0 {
			t.Errorf("%s accepted", name)
		}
		if _, err := loadKeys(t.Context(), st, masterA, k); err == nil && len(k) > 0 {
			t.Errorf("%s accepted as previous", name)
		}
	}
}

func TestKeysFirstStartInParallel(t *testing.T) {
	st := &keyStore{}
	ps := make([]*protector, 20)
	var wg sync.WaitGroup
	for i := range ps {
		wg.Go(func() { ps[i], _ = loadKeys(t.Context(), st, masterA, nil) })
	}
	wg.Wait()
	if len(st.rows) != 3 {
		t.Fatal(len(st.rows), "keys")
	}
	sealed, _, _ := ps[0].seal("t", "f", "o", []byte("x"))
	for _, p := range ps {
		if v, err := p.open("t", "f", "o", sealed); err != nil || string(v) != "x" || !bytes.Equal(p.hash("a"), ps[0].hash("a")) || !bytes.Equal(p.otp, ps[0].otp) {
			t.Fatal("different keys")
		}
	}
	if bytes.Equal(ps[0].lookup, ps[0].otp) || bytes.Equal(ps[0].lookup, ps[0].encrypt[ps[0].newest]) {
		t.Error("one key for two purposes")
	}
}

func TestKeysMasterChange(t *testing.T) {
	st, p := newKeys(t)
	st.accounts = true
	before := maps.Clone(st.rows)
	if _, err := loadKeys(t.Context(), st, masterB, nil); err == nil {
		t.Fatal("wrong master key accepted")
	}
	if _, err := loadKeys(t.Context(), st, masterB, slices.Concat(masterB[1:], masterB[:1])); err == nil {
		t.Fatal("wrong previous key accepted")
	}
	st.fail = "rewrap"
	if _, err := loadKeys(t.Context(), st, masterB, masterA); err == nil || !maps.Equal(before, st.rows) {
		t.Fatal("half a change was kept")
	}
	st.fail = ""
	p2, err := loadKeys(t.Context(), st, masterB, masterA)
	if err != nil || !bytes.Equal(p.lookup, p2.lookup) {
		t.Fatal("change of the master key:", err)
	}
	for id, r := range st.rows {
		if r.Wrapped == before[id].Wrapped {
			t.Error("key not wrapped again")
		}
	}
	again := maps.Clone(st.rows)
	if _, err := loadKeys(t.Context(), st, masterB, masterA); err != nil || !maps.Equal(again, st.rows) {
		t.Error("second start with the old key still set:", err)
	}
	if _, err := loadKeys(t.Context(), st, masterB, nil); err != nil {
		t.Error("without the old key:", err)
	}
	if _, err := loadKeys(t.Context(), st, masterA, nil); err == nil {
		t.Error("the old key still works")
	}
}

func TestKeysMissingOrChanged(t *testing.T) {
	for id := int64(1); id <= 3; id++ {
		st, _ := newKeys(t)
		delete(st.rows, id)
		st.accounts = true
		if _, err := loadKeys(t.Context(), st, masterA, nil); err == nil || len(st.rows) != 2 {
			t.Error("missing key accepted", id)
		}
		st.accounts = false
		if _, err := loadKeys(t.Context(), st, masterA, nil); err != nil || len(st.rows) != 3 {
			t.Error("without accounts a new key is fine:", err)
		}
	}
	change := func(name string, fn func(map[int64]KeyRow)) {
		st, _ := newKeys(t)
		fn(st.rows)
		if _, err := loadKeys(t.Context(), st, masterA, nil); err == nil {
			t.Error(name, "accepted")
		}
	}
	change("swapped purpose", func(r map[int64]KeyRow) {
		a, b := r[1], r[2]
		a.Purpose, b.Purpose = b.Purpose, a.Purpose
		r[1], r[2] = a, b
	})
	change("moved id", func(r map[int64]KeyRow) { k := r[1]; k.ID = 9; delete(r, 1); r[9] = k })
	change("id too large", func(r map[int64]KeyRow) { k := r[1]; k.ID = 1 << 32; delete(r, 1); r[k.ID] = k })
	change("garbage", func(r map[int64]KeyRow) { r[1] = KeyRow{1, "encrypt", "mc:aes-gcm-256:v1:AAAA"} })
	change("second lookup key", func(r map[int64]KeyRow) {
		w, _ := wrapKey(masterA, "lookup", 9, masterB)
		r[9] = KeyRow{9, "lookup", w}
	})
	for _, op := range []string{"lock", "keys", "insert", "accounts"} {
		if p, err := loadKeys(t.Context(), &keyStore{fail: op}, masterA, nil); err == nil || p != nil {
			t.Error("database error ignored:", op)
		}
	}
}

func TestSealOpen(t *testing.T) {
	st, p := newKeys(t)
	sealed, id, err := p.seal("shinkai_identity", "email", "42", []byte("budi@example.com"))
	if err != nil || id != 1 || strings.Contains(sealed, "budi") {
		t.Fatal(sealed, id, err)
	}
	if again, _, _ := p.seal("shinkai_identity", "email", "42", []byte("budi@example.com")); again == sealed {
		t.Error("the same text twice")
	}
	// A newer key: used for new data, the old one still opens.
	for _, n := range []int64{7, 8} {
		for _, purpose := range []string{"encrypt", "otp"} {
			k := bytes.Clone(masterB)
			k[0] = byte(n)
			nid := n
			if purpose == "otp" {
				nid += 10
			}
			w, _ := wrapKey(masterA, purpose, nid, k)
			st.rows[nid] = KeyRow{nid, purpose, w}
		}
	}
	for range 10 { // the rows come in any order
		q, err := loadKeys(t.Context(), st, masterA, nil)
		if err != nil {
			t.Fatal(err)
		}
		if v, err := q.open("shinkai_identity", "email", "42", sealed); err != nil || string(v) != "budi@example.com" {
			t.Error("old key:", err)
		}
		if s, id, _ := q.seal("t", "f", "o", nil); id != 8 || !strings.HasPrefix(s, "mc:aes-gcm-256:v8:") || q.otp[0] != 8 {
			t.Error("not the newest key", id)
		}
	}
	other, _ := token.Encrypt("chacha20-poly1305", p.encrypt[1], 1, []byte("x"), dataBinding("t", "f", "o"))
	if _, err := p.open("t", "f", "o", other); err == nil {
		t.Error("another algorithm with our key was opened")
	}
	last := sealed[:len(sealed)-6] + "AAAAAA"
	for name, c := range map[string][4]string{
		"table": {"shinkai_accounts", "email", "42", sealed}, "field": {"shinkai_identity", "phone", "42", sealed},
		"owner": {"shinkai_identity", "email", "43", sealed}, "moved border": {"shinkai_identity", "email4", "2", sealed},
		"changed": {"shinkai_identity", "email", "42", last}, "unknown key": {"shinkai_identity", "email", "42", strings.Replace(sealed, ":v1:", ":v2:", 1)},
		"other algorithm": {"shinkai_identity", "email", "42", strings.Replace(sealed, "aes-gcm-256", "chacha20-poly1305", 1)},
		"empty":           {"shinkai_identity", "email", "42", ""}, "plain text": {"shinkai_identity", "email", "42", "budi@example.com"},
	} {
		if v, err := p.open(c[0], c[1], c[2], c[3]); !errors.Is(err, errOpen) || v != nil {
			t.Errorf("%s: opened, %v", name, err)
		}
	}
}

func TestHashParts(t *testing.T) {
	_, p := newKeys(t)
	b := func(s string) []byte { return []byte(s) }
	seen := map[string]int{}
	for i, h := range [][]byte{p.hash("a", b("bc")), p.hash("ab", b("c")), p.hash("a", b("b"), b("c")), p.hash("a", b("bc"), nil),
		p.hash("a", nil, b("bc")), p.hash("a"), p.hash("a", nil), p.hash("b", b("bc"))} {
		if j, ok := seen[string(h)]; ok || len(h) != 32 {
			t.Error("the same hash:", i, j)
		}
		seen[string(h)] = i
	}
	if !bytes.Equal(p.hash("a", b("bc")), p.hash("a", b("bc"))) {
		t.Error("not stable")
	}
}

func TestCode(t *testing.T) {
	_, p := newKeys(t)
	at := time.Date(2027, 1, 15, 8, 0, 0, 123456000, time.UTC)
	lookup, salt := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	want := p.code("login", lookup, salt, at, 10)
	if p.code("login", lookup, salt, at.Add(999).In(time.FixedZone("WIB", 7*3600)), 10) != want {
		t.Error("the time from PostgreSQL gives another code")
	}
	for name, got := range map[string]string{
		"purpose": p.code("verify", lookup, salt, at, 10), "address": p.code("login", salt, salt, at, 10),
		"salt": p.code("login", lookup, lookup, at, 10), "time": p.code("login", lookup, salt, at.Add(time.Microsecond), 10),
		"border": p.code("login", append(slices.Clone(lookup), 2), salt[1:], at, 10),
	} {
		if got == want {
			t.Error(name, "isn't bound")
		}
	}
	zeros := 0
	for d := 6; d <= 10; d++ {
		for i := range 300 {
			c := p.code("login", lookup, salt, at.Add(time.Duration(i)*time.Second), d)
			if len(c) != d || strings.Trim(c, "0123456789") != "" {
				t.Fatalf("%d digits: %q", d, c)
			}
			if c[0] == '0' {
				zeros++
			}
		}
	}
	if zeros < 75 || zeros > 250 { // about 150 of 1500
		t.Error("leading zeros:", zeros)
	}
	defer func() {
		if recover() == nil {
			t.Error("0 digits gave a code")
		}
	}()
	p.code("login", lookup, salt, at, 0)
}

func TestToken(t *testing.T) {
	a, h := newToken()
	if b, _ := newToken(); a == b || len(a) != 43 || !bytes.Equal(tokenHash(string(a)), h) || len(h) != 32 {
		t.Fatal("token")
	}
	x := strings.Repeat("A", 43)
	for _, bad := range []string{"", x[:42], x + "A", x + "=", x[:42] + "B", x[:42] + "+", x[:42] + "/", x[:42] + "\n", "\r" + x[:42], x[:42] + " ", x[:41] + "é"} {
		if tokenHash(bad) != nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if tokenHash(x) == nil {
		t.Error("canonical text refused")
	}
}

func FuzzTokenHash(f *testing.F) {
	f.Add(strings.Repeat("A", 43))
	f.Add(strings.Repeat("A", 42) + "\n")
	f.Fuzz(func(t *testing.T, s string) {
		if tokenHash(s) != nil {
			if raw, err := base64.RawURLEncoding.DecodeString(s); err != nil || base64.RawURLEncoding.EncodeToString(raw) != s {
				t.Fatalf("not canonical: %q", s)
			}
		}
	})
}

func FuzzOpen(f *testing.F) {
	_, p := newKeys(f)
	good, _, _ := p.seal("t", "f", "o", []byte("teh"))
	f.Add(good, "o")
	f.Add("mc:aes-gcm-256:v1:AAAA", "o")
	f.Fuzz(func(t *testing.T, s, owner string) {
		if _, err := p.open("t", "f", owner, s); err == nil && (s != good || owner != "o") {
			t.Fatalf("opened %q for %q", s, owner)
		}
	})
}

func BenchmarkCode(b *testing.B) {
	_, p := newKeys(b)
	lookup, salt, at := make([]byte, 32), make([]byte, 32), time.Now()
	for b.Loop() {
		p.code("login", lookup, salt, at, 6)
	}
}

func BenchmarkTokenHash(b *testing.B) {
	tok, _ := newToken()
	for b.Loop() {
		tokenHash(string(tok))
	}
}

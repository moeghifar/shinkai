package shinkai

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/moeghifar/mainecoon/token"
)

const (
	keySize  = 32
	tokenAlg = "aes-gcm-256"
)

var errOpen = errors.New("shinkai: encrypted value can't be opened")

// protector holds the data keys, unwrapped with the master key.
type protector struct {
	encrypt map[uint32][]byte // by id: old keys still open
	newest  uint32            // the encrypt key for new data
	lookup  []byte
	otp     []byte
}

// loadKeys unwraps the keys, or makes the first ones. Refuses a bad master key, and missing keys while accounts exist.
func loadKeys(ctx context.Context, st Store, master, previous []byte) (*protector, error) {
	if err := checkMasterKey("master key", master); err != nil {
		return nil, err
	}
	if len(previous) > 0 {
		if err := checkMasterKey("previous master key", previous); err != nil {
			return nil, err
		}
	}
	var p *protector
	err := st.Tx(ctx, func(tx Store) error {
		p = &protector{encrypt: map[uint32][]byte{}}
		if err := tx.LockKeys(ctx); err != nil {
			return err
		}
		rows, err := tx.Keys(ctx)
		if err != nil {
			return err
		}
		var last int64
		newest := map[string]int64{}
		for _, r := range rows {
			if r.ID < 1 || r.ID > math.MaxUint32 {
				return fmt.Errorf("shinkai: key %d: id out of range", r.ID)
			}
			key, err := unwrapKey(master, r)
			if err != nil && len(previous) > 0 {
				if key, err = unwrapKey(previous, r); err == nil {
					var wrapped string
					if wrapped, err = wrapKey(master, r.Purpose, r.ID, key); err == nil {
						err = tx.RewrapKey(ctx, r.ID, wrapped)
					}
				}
			}
			if err != nil {
				return fmt.Errorf("shinkai: key %d (%s): %w", r.ID, r.Purpose, err)
			}
			// Existing hashes fit only one lookup key, so a second one would hide accounts.
			if r.Purpose == "lookup" && p.lookup != nil {
				return errors.New("shinkai: more than one lookup key")
			}
			last = max(last, r.ID)
			if err := p.add(r.Purpose, r.ID, key, r.ID > newest[r.Purpose]); err != nil {
				return err
			}
			newest[r.Purpose] = max(newest[r.Purpose], r.ID)
		}
		for _, purpose := range []string{"encrypt", "lookup", "otp"} {
			if newest[purpose] != 0 {
				continue
			}
			if used, err := tx.HasAccounts(ctx); err != nil {
				return err
			} else if used {
				return fmt.Errorf("shinkai: the %s key is missing, but accounts exist", purpose)
			}
			if last++; last > math.MaxUint32 {
				return errors.New("shinkai: no key id left")
			}
			key := make([]byte, keySize)
			rand.Read(key)
			wrapped, err := wrapKey(master, purpose, last, key)
			if err != nil {
				return err
			}
			if err := tx.InsertKey(ctx, KeyRow{ID: last, Purpose: purpose, Wrapped: wrapped}); err != nil {
				return err
			}
			if err := p.add(purpose, last, key, true); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return p, nil
}

func (p *protector) add(purpose string, id int64, key []byte, newest bool) error {
	switch purpose {
	case "encrypt":
		p.encrypt[uint32(id)] = key
		if newest {
			p.newest = uint32(id)
		}
	case "lookup":
		p.lookup = key
	case "otp":
		if newest {
			p.otp = key
		}
	default:
		return fmt.Errorf("shinkai: key %d has an unknown purpose", id)
	}
	return nil
}

// checkMasterKey refuses keys that are obviously not random: a short unit repeated (all zero is one of them),
// or bytes that count up or down.
func checkMasterKey(name string, k []byte) error {
	if len(k) != keySize {
		return fmt.Errorf("shinkai: %s must be exactly %d bytes", name, keySize)
	}
	counting := true
	for i := 2; i < len(k); i++ {
		counting = counting && k[i]-k[i-1] == k[1]-k[0]
	}
	if counting || smallestPeriod(k) <= keySize/2 {
		return fmt.Errorf("shinkai: %s is a pattern, use %d random bytes", name, keySize)
	}
	return nil
}

// smallestPeriod is the length of the shortest unit that s repeats; the last repeat may be cut. len(s) if none.
func smallestPeriod[T comparable](s []T) int {
	for n := 1; n < len(s); n++ {
		i := n
		for i < len(s) && s[i] == s[i-n] {
			i++
		}
		if i == len(s) {
			return n
		}
	}
	return len(s)
}

func wrapKey(master []byte, purpose string, id int64, key []byte) (string, error) {
	return token.Encrypt(tokenAlg, master, 1, key, keyBinding(purpose, id))
}

func unwrapKey(master []byte, r KeyRow) ([]byte, error) {
	key, err := openToken(func(uint32) ([]byte, error) { return master, nil }, r.Wrapped, keyBinding(r.Purpose, r.ID))
	if err != nil || len(key) != keySize {
		return nil, errors.New("can't be unwrapped: wrong master key, or the row was changed")
	}
	return key, nil
}

func keyBinding(purpose string, id int64) []byte {
	return joinParts([]byte("shinkai/v1/key"), []byte(purpose), binary.BigEndian.AppendUint64(nil, uint64(id)))
}

// openToken hides the reason: the errors of the library can quote the input.
func openToken(keys token.Keyring, sealed string, aad []byte) ([]byte, error) {
	if !strings.HasPrefix(sealed, "mc:"+tokenAlg+":") {
		return nil, errOpen
	}
	plain, err := token.Decrypt(keys, sealed, aad)
	if err != nil {
		return nil, errOpen
	}
	return plain, nil
}

// joinParts puts the length before every part, so that no two lists of parts give the same bytes.
func joinParts(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = binary.BigEndian.AppendUint64(out, uint64(len(p)))
		out = append(out, p...)
	}
	return out
}

func dataBinding(table, field, owner string) []byte {
	return joinParts([]byte("shinkai/v1/data"), []byte(table), []byte(field), []byte(owner))
}

// seal encrypts with the newest key, bound to table, field and owner (an account id or a hex hash).
func (p *protector) seal(table, field, owner string, plain []byte) (sealed string, keyID int64, err error) {
	sealed, err = token.Encrypt(tokenAlg, p.encrypt[p.newest], p.newest, plain, dataBinding(table, field, owner))
	if err != nil {
		return "", 0, errors.New("shinkai: value can't be encrypted")
	}
	return sealed, int64(p.newest), nil
}

func (p *protector) open(table, field, owner, sealed string) ([]byte, error) {
	return openToken(func(id uint32) ([]byte, error) {
		if k := p.encrypt[id]; k != nil {
			return k, nil
		}
		return nil, errOpen
	}, sealed, dataBinding(table, field, owner))
}

func macParts(key []byte, purpose string, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(joinParts([]byte("shinkai/v1/" + purpose)))
	m.Write(joinParts(parts...))
	return m.Sum(nil)
}

// hash is HMAC-SHA256 with the lookup key over the purpose and the length-prefixed parts.
func (p *protector) hash(purpose string, parts ...[]byte) []byte {
	return macParts(p.lookup, purpose, parts...)
}

// code calculates a code by message. purpose: login, confirm, verify.
// The time counts in microseconds, as PostgreSQL stores it.
func (p *protector) code(purpose string, lookup, salt []byte, at time.Time, digits int) string {
	if digits < 6 || digits > 10 {
		panic("shinkai: a code has 6 to 10 digits") // an empty code would match an empty answer
	}
	sum := macParts(p.otp, "otp", []byte(purpose), lookup, salt, binary.BigEndian.AppendUint64(nil, uint64(at.UnixMicro())))
	mod := uint64(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, binary.BigEndian.Uint64(sum)%mod)
}

var tokenEncoding = base64.RawURLEncoding.Strict()

// newToken is 32 random bytes as base64url, and what is stored: its SHA-256.
func newToken() (token Secret, hash []byte) {
	raw := make([]byte, 32)
	rand.Read(raw)
	sum := sha256.Sum256(raw)
	return Secret(tokenEncoding.EncodeToString(raw)), sum[:]
}

// tokenHash of a presented token. nil if it isn't 43 characters of canonical base64url.
func tokenHash(token string) []byte {
	if len(token) != 43 {
		return nil
	}
	raw, err := tokenEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 { // shorter: the decoder skipped a line break
		return nil
	}
	sum := sha256.Sum256(raw)
	return sum[:]
}

package shinkai

import (
	"context"
	"time"
)

// protector holds the data keys, unwrapped with the master key.
type protector struct{}

// loadKeys unwraps the keys, or makes the first ones. Refuses a bad master key, and missing keys while accounts exist.
func loadKeys(ctx context.Context, st Store, master, previous []byte) (*protector, error) {
	return nil, errTodo
}

// seal encrypts with the newest key, bound to table, field and owner (an account id or a hex hash).
func (p *protector) seal(table, field, owner string, plain []byte) (sealed string, keyID int64, err error) {
	return "", 0, errTodo
}
func (p *protector) open(table, field, owner, sealed string) ([]byte, error) { return nil, errTodo }

// hash is HMAC-SHA256 with the lookup key over the purpose and the length-prefixed parts.
func (p *protector) hash(purpose string, parts ...[]byte) []byte { return nil }

// code calculates a code by message. purpose: login, confirm, verify.
func (p *protector) code(purpose string, lookup, salt []byte, at time.Time, digits int) string {
	return ""
}

// newToken is 32 random bytes as base64url, and what is stored: its SHA-256.
func newToken() (token Secret, hash []byte) { return "", nil }

// tokenHash of a presented token. nil if it isn't 43 characters of canonical base64url.
func tokenHash(token string) []byte { return nil }

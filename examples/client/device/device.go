// Package device signs login calls like a phone or browser does. A real app keeps the private key in
// Secure Enclave, Android Keystore or WebCrypto; here it is only in memory.
package device

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"
)

type Device struct{ key *ecdsa.PrivateKey }

// Fields is the field "device" of the first step. It converts to shinkai.Device: shinkai.Device(fields).
type Fields struct {
	Type      string `json:"type"` // web, mobile
	Key       string `json:"key"`
	SignedAt  string `json:"signed_at"`
	Signature string `json:"signature"`
}

func New() (*Device, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Device{key}, nil
}

// PublicKey is the uncompressed point: 65 bytes, as base64url.
func (d *Device) PublicKey() string {
	b, err := d.key.PublicKey.Bytes()
	if err != nil {
		panic(err) // only for a key that New did not make
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// FirstStep signs the 5 lines of POST /v1/login. identifier is exactly the text that is sent, empty if none.
func (d *Device) FirstStep(deviceType, method, identifier string, at time.Time) Fields {
	f := Fields{Type: deviceType, Key: d.PublicKey(), SignedAt: at.UTC().Format(time.RFC3339)}
	f.Signature = d.Sign("shinkai/v1/login", method, identifier, f.Type, f.SignedAt)
	return f
}

// TicketCall is the header Device-Signature of every later call: 2 lines, the name of the call and the hash of the body.
// call is the name, such as shinkai/v1/login/step, also if your app uses other paths.
func (d *Device) TicketCall(call string, body []byte) string {
	sum := sha256.Sum256(body)
	return d.Sign(call, base64.RawURLEncoding.EncodeToString(sum[:]))
}

// Sign returns r and s, 32 bytes each, as base64url.
func (d *Device) Sign(lines ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	r, s, err := ecdsa.Sign(rand.Reader, d.key, sum[:])
	if err != nil {
		panic(err) // only for a key that New did not make
	}
	b := make([]byte, 64)
	r.FillBytes(b[:32])
	s.FillBytes(b[32:])
	return base64.RawURLEncoding.EncodeToString(b)
}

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
	Type     string `json:"type"` // web, mobile
	Key      string `json:"key"`
	SignedAt string `json:"signed_at"`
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

// FirstStep is the field "device" of POST /v1/login: who calls, and when. Put it into the body, then sign the
// finished body with SignCall("shinkai/v1/login", body).
func (d *Device) FirstStep(deviceType string, at time.Time) Fields {
	return Fields{Type: deviceType, Key: d.PublicKey(), SignedAt: at.UTC().Format(time.RFC3339)}
}

// SignCall is the header Device-Signature of every call: 2 lines, the name of the call and the hash of the body.
// call is the name, such as shinkai/v1/login or shinkai/v1/login/step, also if your app uses other paths.
// body must be exactly the bytes that are sent.
func (d *Device) SignCall(call string, body []byte) string {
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

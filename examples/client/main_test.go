package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/moeghifar/shinkai/examples/client/device"
)

// verify checks a signature like a server does, with nothing from the device package.
func verify(t *testing.T, key, signature string, lines ...string) bool {
	t.Helper()
	k, err1 := base64.RawURLEncoding.Strict().DecodeString(key)
	s, err2 := base64.RawURLEncoding.Strict().DecodeString(signature)
	if err1 != nil || err2 != nil || len(k) != 65 || len(s) != 64 {
		t.Fatalf("key %d bytes, signature %d bytes, %v %v", len(k), len(s), err1, err2)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), k)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(s[:32]), new(big.Int).SetBytes(s[32:]))
}

// The server of this test plays a script: which call must come, with which fields, and what it answers.
type turn struct {
	path   string
	fields map[string]string
	status int
	answer string
}

func TestLogin(t *testing.T) {
	const problem = `{"errors":[{"status":"0","code":"%","title":"no"}]}`
	missing := func(ticket, action, methods, more string) string {
		return `{"ticket":"` + ticket + `","expires_in":900,"next":{"action":"` + action + `","methods":[` + methods + `]}` + more + `}`
	}
	const done = `{"session_id":"01a2bd04-0d9a-7e51-9bf4-1aa32cf62ba7","access_token":"at","recovery_codes":["r1"]}`

	tests := []struct {
		name, method string
		typed        []string
		script       []turn
		wrong        string
	}{
		{"password, new PIN, new authenticator", "identifier_password", []string{"kopi", "493027", "", "111111", "123456"}, []turn{
			{"/v1/login", map[string]string{"password": "kopi", "identifier": "budi@example.com"}, 202, missing("t1", "setup", `"pin"`, "")},
			{"/v1/login/setup", map[string]string{"ticket": "t1", "method": "pin"}, 204, ""},
			{"/v1/login/step", map[string]string{"ticket": "t1", "method": "pin", "pin": "493027"}, 202, missing("t2", "setup", `"mfa_passkey","mfa_authenticator"`, "")},
			{"/v1/login/setup", map[string]string{"ticket": "t2", "method": "mfa_authenticator"}, 202, `{"secret":"ABC","otpauth_url":"otpauth://x"}`},
			{"/v1/login/step", map[string]string{"ticket": "t2", "code": "111111"}, 401, strings.Replace(problem, "%", "MFA-INVALID", 1)},
			{"/v1/login/step", map[string]string{"ticket": "t2", "code": "123456"}, 200, done},
		}, ""},
		{"code by email, sent again", "email_otp", []string{"", "123456"}, []turn{
			{"/v1/login", map[string]string{"method": "email_otp"}, 202, missing("t1", "verify", `"email_otp"`, `,"sent":true,"resend_after":70`)},
			{"/v1/login/challenge", map[string]string{"ticket": "t1", "method": "email_otp"}, 202, `{"sent":false,"resend_after":60}`},
			{"/v1/login/step", map[string]string{"ticket": "t1", "code": "123456"}, 200, done},
		}, ""},
		{"code as later step is asked for", "identifier_password", []string{"kopi", "123456"}, []turn{
			{"/v1/login", nil, 202, missing("t1", "verify", `"email_otp"`, "")},
			{"/v1/login/challenge", nil, 202, `{"sent":true,"resend_after":70}`},
			{"/v1/login/step", nil, 200, done},
		}, ""},
		{"choice", "identifier_password", []string{"kopi", "nonsense", "recovery_code", "R1"}, []turn{
			{"/v1/login", nil, 202, missing("t1", "verify", `"mfa_authenticator","recovery_code"`, "")},
			{"/v1/login/step", map[string]string{"method": "recovery_code", "code": "R1"}, 200, done},
		}, ""},
		{"PIN locked ends the login", "identifier_password", []string{"kopi", "1", "2"}, []turn{
			{"/v1/login", nil, 202, missing("t1", "verify", `"pin"`, "")},
			{"/v1/login/step", nil, 401, strings.Replace(problem, "%", "PIN-LOCKED", 1)},
		}, "PIN-LOCKED"},
		{"wrong password", "identifier_password", []string{"kopi"}, []turn{
			{"/v1/login", nil, 401, strings.Replace(problem, "%", "LOGIN-INVALID", 1)},
		}, "LOGIN-INVALID"},
		{"only a passkey", "identifier_password", []string{"kopi"}, []turn{
			{"/v1/login", nil, 202, missing("t1", "verify", `"mfa_passkey"`, "")},
		}, "can't do"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var key string
			calls := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(r.Body)
				if calls >= len(tt.script) || r.URL.Path != tt.script[calls].path || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("call %d to %s was not expected", calls, r.URL.Path)
					w.WriteHeader(http.StatusTeapot)
					return
				}
				turn := tt.script[calls]
				calls++
				var got map[string]any
				if err := json.Unmarshal(body, &got); err != nil {
					t.Error(err)
				}
				for k, v := range turn.fields {
					if got[k] != v {
						t.Errorf("%s: %s = %v, want %s", turn.path, k, got[k], v)
					}
				}
				if turn.path == "/v1/login" {
					d := got["device"].(map[string]any)
					key = d["key"].(string)
					if d["type"] != "mobile" || d["signed_at"] == "" {
						t.Error("the device of the first step is wrong")
					}
				}
				sum := sha256.Sum256(body)
				if !verify(t, key, r.Header.Get("Device-Signature"), "shinkai"+turn.path, base64.RawURLEncoding.EncodeToString(sum[:])) {
					t.Errorf("the signature of %s is wrong", turn.path)
				}
				w.WriteHeader(turn.status)
				io.WriteString(w, turn.answer)
			}))
			defer srv.Close()

			dev, err := device.New()
			if err != nil {
				t.Fatal(err)
			}
			typed := tt.typed
			c := &client{base: srv.URL, http: srv.Client(), dev: dev, channel: "sms", out: io.Discard, ask: func(string) (string, error) {
				if len(typed) == 0 {
					return "", errors.New("asked too often")
				}
				s := typed[0]
				typed = typed[1:]
				return s, nil
			}}
			s, err := c.login(tt.method, "budi@example.com")
			if tt.wrong != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wrong) {
					t.Errorf("err = %v, want %q", err, tt.wrong)
				}
			} else if err != nil || s.AccessToken != "at" {
				t.Errorf("not signed in: %v", err)
			}
			if calls != len(tt.script) {
				t.Errorf("%d calls, want %d", calls, len(tt.script))
			}
		})
	}
}

// After the login: a signed refresh with the token in the body, and a logout with the token as bearer.
func TestRefreshAndLogout(t *testing.T) {
	dev, err := device.New()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/v1/session/refresh":
			sum := sha256.Sum256(body)
			if string(body) != `{"refresh_token":"rt"}` || r.Method != http.MethodPost || r.Header.Get("Origin") != "" ||
				!verify(t, dev.PublicKey(), r.Header.Get("Device-Signature"), "shinkai/v1/session/refresh", base64.RawURLEncoding.EncodeToString(sum[:])) {
				t.Errorf("refresh: body %s", body)
			}
			io.WriteString(w, `{"access_token":"at2","refresh_token":"rt2","refresh_nonce":"n2"}`)
		case "/v1/logout":
			if len(body) != 0 || r.Method != http.MethodPost || r.Header.Get("Authorization") != "Bearer rt2" || r.URL.RawQuery != "" {
				t.Errorf("logout: body %q, Authorization %q", body, r.Header.Get("Authorization"))
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"errors":[{"status":"401","code":"SESSION-INVALID","title":"no"}]}`)
		}
	}))
	defer srv.Close()
	c := &client{base: srv.URL, http: srv.Client(), dev: dev, out: io.Discard}
	s, err := c.refresh("rt")
	if err != nil || s.AccessToken != "at2" || s.RefreshToken != "rt2" {
		t.Fatal(s, err)
	}
	if err := c.logout(s.RefreshToken); err != nil {
		t.Fatal(err)
	}
	if _, err := c.session(s.AccessToken); err == nil || !strings.Contains(err.Error(), "SESSION-INVALID") {
		t.Error("the session after the logout:", err)
	}
	if calls != 3 {
		t.Error(calls, "calls")
	}
}

func TestCheckURL(t *testing.T) {
	for u, ok := range map[string]bool{
		"https://login.example.com": true, "http://localhost:8080": true, "http://127.0.0.1:1": true, "http://[::1]:1": true,
		"http://login.example.com": false, "http://localhost.example.com": false, "ftp://localhost": false, "": false,
	} {
		if (checkURL(u) == nil) != ok {
			t.Errorf("%q: want ok = %v", u, ok)
		}
	}
}

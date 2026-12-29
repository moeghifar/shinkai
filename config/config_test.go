package config

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"testing"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

func TestDecodeKey(t *testing.T) {
	key := bytes.Repeat([]byte{0xfb, 0xff, 0x01, 0x7e}, 8) // has + / - _ in base64
	short, long := key[:31], append(bytes.Clone(key), 1)
	tests := []struct {
		name, value string
		ok          bool
	}{
		{"base64", base64.StdEncoding.EncodeToString(key), true},
		{"base64 without padding", base64.RawStdEncoding.EncodeToString(key), true},
		{"base64url", base64.URLEncoding.EncodeToString(key), true},
		{"base64url without padding", base64.RawURLEncoding.EncodeToString(key), true},
		{"hex", hex.EncodeToString(key), true},
		{"HEX", strings.ToUpper(hex.EncodeToString(key)), true},
		{"line feed at the end", hex.EncodeToString(key) + "\n", true},
		{"empty", "", false},
		{"spaces", "  ", false},
		{"31 bytes", base64.StdEncoding.EncodeToString(short), false},
		{"33 bytes", base64.StdEncoding.EncodeToString(long), false},
		{"31 bytes hex", hex.EncodeToString(short), false},
		{"48 bytes base64", strings.Repeat("Z", 64), false},
		{"32 characters", strings.Repeat("k", 32), false},
		{"not base64", strings.Repeat("!", 43), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := decodeKey("SHINKAI_MASTER_KEY", shinkai.Secret(tt.value))
			if tt.ok != (err == nil) || tt.ok && !bytes.Equal(got, key) {
				t.Fatalf("ok = %v, want %v", err == nil, tt.ok)
			}
			if err == nil {
				return
			}
			if !strings.Contains(err.Error(), "SHINKAI_MASTER_KEY") {
				t.Errorf("the error doesn't name the setting: %v", err)
			}
			if v := strings.TrimSpace(tt.value); v != "" && strings.Contains(err.Error(), v) {
				t.Error("the error holds the key")
			}
		})
	}
}

func TestLoad(t *testing.T) {
	tests := []struct {
		name  string
		env   map[string]string
		wrong string // part of the error
	}{
		{"defaults", nil, ""},
		{"port 0", map[string]string{"APP_PORT": "0"}, "APP_PORT"},
		{"port too big", map[string]string{"APP_PORT": "70000"}, "APP_PORT"},
		{"port text", map[string]string{"APP_PORT": "http"}, "Port"},
		{"pool 0", map[string]string{"DB_MAX_POOL": "0"}, "DB_MAX_POOL"},
		{"half a key pair", map[string]string{"SHINKAI_TLS_CERT": "cert.pem"}, "SHINKAI_TLS_KEY"},
		{"key pair", map[string]string{"SHINKAI_TLS_CERT": "cert.pem", "SHINKAI_TLS_KEY": "key.pem"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clean(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			var c Config
			err := load(&c)
			if (err == nil) != (tt.wrong == "") || err != nil && !strings.Contains(err.Error(), tt.wrong) {
				t.Fatalf("err = %v, want %q", err, tt.wrong)
			}
			if tt.name == "defaults" && (c.App.Port != 8080 || c.Database.MaxPoolSize != 10 || c.Database.Insecure) {
				t.Errorf("defaults: %+v", c)
			}
		})
	}
}

func TestSecretsStayOut(t *testing.T) {
	const planted = "planted-secret"
	clean(t)
	t.Setenv("DB_DSN", planted)
	t.Setenv("SHINKAI_MASTER_KEY", planted)
	t.Setenv("SHINKAI_PREVIOUS_MASTER_KEY", planted)
	var c Config
	if err := load(&c); err != nil || c.Database.DSN != planted {
		t.Fatalf("not loaded: %v", err)
	}
	if s := fmt.Sprintf("%v %+v %#v", c, c, c); strings.Contains(s, planted) {
		t.Error("printing the config shows a secret")
	}

	if err := os.WriteFile(".env", []byte("SHINKAI_MASTER_KEY "+planted+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := load(&c); err == nil || strings.Contains(err.Error(), planted) {
		t.Errorf("a broken .env must be refused without quoting it, got: %v", err)
	}
}

// clean gives a test its own folder, without .env, and none of our variables.
func clean(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, k := range []string{"APP_ENV", "APP_PORT", "DB_DSN", "DB_MAX_POOL", "LOG_LEVEL", "LOG_FORMAT", "SHINKAI_CONFIG", "SHINKAI_DB_INSECURE",
		"SHINKAI_MASTER_KEY", "SHINKAI_PREVIOUS_MASTER_KEY", "SHINKAI_TLS_CERT", "SHINKAI_TLS_KEY"} {
		t.Setenv(k, "")
	}
}

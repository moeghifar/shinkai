// Package config reads the environment of the standalone service. How a login works is in the JSON file, see SHINKAI_CONFIG.
package config

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/moeghifar/libgo/pkg/envy"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

// Config has no required tags: `key` and `health` work without a database.
type Config struct {
	// AppVersion is injected from the linker at runtime. It has no env tag,
	// so envy skips it.
	AppVersion string

	App struct {
		Env     string `env:"APP_ENV" default:"local"`
		Host    string `env:"APP_HOST"` // empty: every address of this machine
		Port    int    `env:"APP_PORT" default:"8080"`
		TLSCert string `env:"SHINKAI_TLS_CERT"` // files; empty: a proxy in front does TLS
		TLSKey  string `env:"SHINKAI_TLS_KEY"`
	}

	Database struct {
		DSN         shinkai.Secret `env:"DB_DSN"`
		MaxPoolSize int            `env:"DB_MAX_POOL" default:"10"`
		Insecure    bool           `env:"SHINKAI_DB_INSECURE" default:"false"`
	}

	// Empty: as in the JSON file.
	Log struct {
		Level  string `env:"LOG_LEVEL"`
		Format string `env:"LOG_FORMAT"`
	}

	Shinkai struct {
		File              string         `env:"SHINKAI_CONFIG"` // empty: the defaults
		MasterKey         shinkai.Secret `env:"SHINKAI_MASTER_KEY"`
		PreviousMasterKey shinkai.Secret `env:"SHINKAI_PREVIOUS_MASTER_KEY"`
	}
}

func Load() Config {
	var c Config
	if err := load(&c); err != nil {
		panic("config: " + err.Error())
	}
	return c
}

func load(c *Config) error {
	err := envy.Load(c)
	var number *strconv.NumError
	if err != nil && !errors.As(err, &number) {
		return errors.New("the .env file can't be read") // the cause may quote a secret from the file
	}
	if err != nil {
		return err
	}
	if c.App.Port < 1 || c.App.Port > 65535 {
		return errors.New("APP_PORT must be from 1 to 65535")
	}
	if c.Database.MaxPoolSize < 1 || c.Database.MaxPoolSize > 1000 {
		return errors.New("DB_MAX_POOL must be from 1 to 1000")
	}
	if (c.App.TLSCert == "") != (c.App.TLSKey == "") {
		return errors.New("SHINKAI_TLS_CERT and SHINKAI_TLS_KEY belong together")
	}
	return nil
}

// Settings reads the JSON file.
func (c Config) Settings() (*shinkai.Settings, error) {
	b := []byte("{}")
	if c.Shinkai.File != "" {
		var err error
		if b, err = os.ReadFile(c.Shinkai.File); err != nil {
			return nil, fmt.Errorf("SHINKAI_CONFIG: %w", err)
		}
	}
	s, err := shinkai.ParseSettings(b)
	if err != nil {
		return nil, fmt.Errorf("settings: %w", err)
	}
	return s, nil
}

// MasterKeys decodes both keys. previous is nil if it isn't set.
func (c Config) MasterKeys() (master, previous []byte, err error) {
	if master, err = decodeKey("SHINKAI_MASTER_KEY", c.Shinkai.MasterKey); err != nil {
		return nil, nil, err
	}
	if c.Shinkai.PreviousMasterKey != "" {
		previous, err = decodeKey("SHINKAI_PREVIOUS_MASTER_KEY", c.Shinkai.PreviousMasterKey)
	}
	return master, previous, err
}

// decodeKey reads 32 bytes as hex or base64, standard or url. The length tells them apart. Errors never hold the value.
func decodeKey(name string, value shinkai.Secret) ([]byte, error) {
	s := strings.TrimSpace(string(value))
	if s == "" {
		return nil, fmt.Errorf("%s is not set. Make one with: shinkai key", name)
	}
	var b []byte
	var err error
	if len(s) == 64 {
		b, err = hex.DecodeString(s)
	} else {
		s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(s, "="))
		b, err = base64.RawStdEncoding.Strict().DecodeString(s)
	}
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes as base64 or hex", name)
	}
	return b, nil
}

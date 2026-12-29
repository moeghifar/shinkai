package shinkai

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"encoding/json"
)

// Settings is the JSON config file. ParseSettings reads it on top of the defaults,
// so an empty object is a working config: email and password, no MFA.
type Settings struct {
	ServiceName    string                       `json:"service_name"`
	Identity       IdentitySettings             `json:"identity"`
	Login          LoginSettings                `json:"login"`
	Methods        MethodSettings               `json:"methods"`
	MFA            MFASettings                  `json:"mfa"`
	Session        SessionSettings              `json:"session"`
	RateLimit      RateLimitSettings            `json:"rate_limit"`
	Delivery       DeliverySettings             `json:"delivery"`
	Notices        NoticeSettings               `json:"notices"`
	I18n           I18nSettings                 `json:"i18n"`
	Messages       map[string]map[string]string `json:"messages"` // locale → code → text
	TrustedOrigins []string                     `json:"trusted_origins"`
	TrustedProxies []string                     `json:"trusted_proxies"`
	Show           ShowSettings                 `json:"show"`
	Log            LogSettings                  `json:"log"`
}

type IdentitySettings struct {
	Identifiers []Identifier    `json:"identifiers"`
	Schema      json.RawMessage `json:"schema"`
}

// Identifier is a field people can log in with.
type Identifier struct {
	Field   string `json:"field"`
	Type    string `json:"type"` // email, phone, username, text
	Country string `json:"country,omitempty"`
}

type LoginSettings struct {
	Options       []LoginOption `json:"options"`
	TicketTTL     Duration      `json:"ticket_ttl"`
	MinAnswerTime Duration      `json:"min_answer_time"`
}

type LoginOption struct {
	Steps        []string `json:"steps"`
	MFA          string   `json:"mfa,omitempty"`           // "" = mfa.mode, optional, required
	WithoutEmail string   `json:"without_email,omitempty"` // "" = refuse, skip
}

// MethodSettings: nil means the method has no settings and can't be used.
type MethodSettings struct {
	Password      *PasswordSettings        `json:"identifier_password"`
	EmailOTP      *OTPSettings             `json:"email_otp"`
	PhoneOTP      *OTPSettings             `json:"phone_otp"`
	Authenticator *AuthenticatorSettings   `json:"mfa_authenticator"`
	Passkey       *PasskeySettings         `json:"mfa_passkey"`
	DeviceLock    *DeviceLockSettings      `json:"mfa_device_lock"`
	RecoveryCodes *RecoverySettings        `json:"recovery_codes"`
	PIN           *PINSettings             `json:"pin"`
	OIDC          map[string]*OIDCSettings `json:"oidc"`
}

type PasswordSettings struct {
	MinLen      int          `json:"min_len"`
	MaxLen      int          `json:"max_len"`
	Blocklist   []string     `json:"blocklist"`
	Hash        HashSettings `json:"hash"`
	MaxParallel int          `json:"max_parallel"` // 0 = number of processors
	MaxWait     Duration     `json:"max_wait"`
	Throttle    Throttle     `json:"throttle"`
}

type HashSettings struct {
	Algorithm  string `json:"algorithm"`            // pbkdf2-sha256, pbkdf2-sha384, scrypt
	Iterations int    `json:"iterations,omitempty"` // pbkdf2
	LN         int    `json:"ln,omitempty"`         // scrypt: N = 2^ln
	P          int    `json:"p,omitempty"`          // scrypt
}

// Throttle is the one rule for wrong tries.
type Throttle struct {
	TriesPerDelay int        `json:"tries_per_delay,omitempty"` // PIN: always 1
	Delays        []Duration `json:"delays"`
	NewLogins     int        `json:"new_logins,omitempty"` // PIN only
	Final         Final      `json:"final"`
	ResetAfter    Duration   `json:"reset_after"`
}

type Final struct {
	Action string   `json:"action"` // wait, lock
	Wait   Duration `json:"wait,omitempty"`
}

type OTPSettings struct {
	Channels     []string   `json:"channels,omitempty"` // phone only
	Digits       int        `json:"digits"`
	TTL          Duration   `json:"ttl"`
	TriesPerCode int        `json:"tries_per_code"`
	ResendAfter  []Duration `json:"resend_after"`
	PerDay       int        `json:"per_day"`
	Throttle     Throttle   `json:"throttle"`
}

type AuthenticatorSettings struct {
	Kind       string   `json:"kind"` // totp
	Algorithms []string `json:"algorithms"`
	Default    string   `json:"default"`
	Digits     int      `json:"digits"`
	Period     Duration `json:"period"`
	SkewSteps  struct {
		Back  int `json:"back"`
		Ahead int `json:"ahead"`
	} `json:"skew_steps"`
	Throttle Throttle `json:"throttle"`
}

type PasskeySettings struct {
	RPID    string   `json:"rp_id"`
	Origins []string `json:"origins"`
}

type DeviceLockSettings struct {
	Algorithms []string `json:"algorithms"`
}

type RecoverySettings struct {
	Count    int      `json:"count"`
	Throttle Throttle `json:"throttle"`
}

type PINSettings struct {
	MinLength int      `json:"min_length"`
	MaxLength int      `json:"max_length"`
	Throttle  Throttle `json:"throttle"`
}

type OIDCSettings struct {
	Issuer              string            `json:"issuer"`
	ClientID            string            `json:"client_id"`
	ClientSecretEnv     string            `json:"client_secret_env"`
	Scopes              []string          `json:"scopes"`
	ClockSkew           Duration          `json:"clock_skew"`
	RedirectURL         map[string]string `json:"redirect_url"`
	SameEmail           string            `json:"same_email"` // refuse, join
	TrustedEmailDomains []string          `json:"trusted_email_domains"`
	NewPerson           string            `json:"new_person"` // refuse, create
	Fill                map[string]string `json:"fill"`
}

type MFASettings struct {
	Mode      string             `json:"mode"` // off, optional, required
	Methods   []string           `json:"methods"`
	Confirm   string             `json:"confirm"` // auto, login
	Migration *MigrationSettings `json:"migration"`
}

type MigrationSettings struct {
	Since       string `json:"since"` // 2027-01-15
	GraceDays   int    `json:"grace_days"`
	GraceLogins int    `json:"grace_logins"`
}

type SessionSettings struct {
	AccessTTL       Duration       `json:"access_ttl"`
	MaxAge          Duration       `json:"max_age"`
	RetryWindow     Duration       `json:"retry_window"`
	MaxDevices      map[string]int `json:"max_devices"` // web, mobile
	DeviceClockSkew Duration       `json:"device_clock_skew"`
	AAL2MaxAge      Duration       `json:"aal2_max_age"`
}

type RateLimitSettings struct {
	LoginPerIP              Rate `json:"login_per_ip"`
	LoginFailuresPerIP      Rate `json:"login_failures_per_ip"`
	LoginPerIPAndIdentifier Rate `json:"login_per_ip_and_identifier"`
	RefreshPerIP            Rate `json:"refresh_per_ip"`
	CodesPerIP              Rate `json:"codes_per_ip"`
}

type DeliverySettings struct {
	Email        *EmailSettings `json:"email"`
	SMS          *APISettings   `json:"sms"`
	WhatsApp     *APISettings   `json:"whatsapp"`
	Queue        QueueSettings  `json:"queue"`
	TemplatesDir string         `json:"templates_dir"`
}

type EmailSettings struct {
	From           string   `json:"from"`
	Type           string   `json:"type"` // smtp
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	TLS            string   `json:"tls"` // starttls, tls
	UserEnv        string   `json:"user_env"`
	PasswordEnv    string   `json:"password_env"`
	ConnectTimeout Duration `json:"connect_timeout"`
	SendTimeout    Duration `json:"send_timeout"`
}

type APISettings struct {
	Type        string            `json:"type"` // api
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Body        map[string]any    `json:"body"`
	SendTimeout Duration          `json:"send_timeout"`
}

type QueueSettings struct {
	Workers      int        `json:"workers"`
	RetryAfter   []Duration `json:"retry_after"`
	Lease        Duration   `json:"lease"`
	MaxPerMinute int        `json:"max_per_minute"`
}

type NoticeSettings struct {
	Send        map[string]bool `json:"send"`
	RepeatAfter Duration        `json:"repeat_after"`
	PerDay      int             `json:"per_day"`
	TTL         Duration        `json:"ttl"`
	Help        string          `json:"help"`
}

type I18nSettings struct {
	Default string   `json:"default"`
	Locales []string `json:"locales"`
}

type ShowSettings struct {
	Response bool `json:"response"`
	Log      bool `json:"log"`
}

type LogSettings struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// Duration is written like "10m" in JSON.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("%q is not a duration such as 10m", b)
	}
	*d = Duration(v)
	return nil
}

func durations(in []Duration) []time.Duration {
	out := make([]time.Duration, len(in))
	for i, d := range in {
		out[i] = d.D()
	}
	return out
}

// Rate is written like "100/1m" in JSON.
type Rate struct {
	Max int
	Per time.Duration
}

func (r Rate) MarshalText() ([]byte, error) { return fmt.Appendf(nil, "%d/%s", r.Max, r.Per), nil }

func (r *Rate) UnmarshalText(b []byte) error {
	n, per, ok := strings.Cut(string(b), "/")
	m, e1 := strconv.Atoi(n)
	d, e2 := time.ParseDuration(per)
	if !ok || errors.Join(e1, e2) != nil || m < 1 || d < time.Second {
		return fmt.Errorf("%q is not a rate such as 100/1m", b)
	}
	*r = Rate{m, d}
	return nil
}

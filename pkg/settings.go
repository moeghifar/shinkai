package shinkai

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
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
	Cache          CacheSettings                `json:"cache"`
	RateLimit      RateLimitSettings            `json:"rate_limit"`
	Delivery       DeliverySettings             `json:"delivery"`
	Notices        NoticeSettings               `json:"notices"`
	I18n           I18nSettings                 `json:"i18n"`
	Messages       map[string]map[string]string `json:"messages"` // locale → code → text
	TrustedOrigins []string                     `json:"trusted_origins"`
	PublicOrigin   string                       `json:"public_origin,omitempty"` // how browsers see this service; "" = from the request
	TrustedProxies []string                     `json:"trusted_proxies"`
	Show           ShowSettings                 `json:"show"`
	Log            LogSettings                  `json:"log"`
}

// IdentitySettings says what a person is known by: the fields to log in with, and the shape of the data.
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

// LoginSettings holds the ways to log in and how long a started login lives.
type LoginSettings struct {
	Options       []LoginOption `json:"options"`
	TicketTTL     Duration      `json:"ticket_ttl"`
	MinAnswerTime Duration      `json:"min_answer_time"`
}

// LoginOption is one way to log in: its steps, in order.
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

// PasswordSettings are the rules for passwords and for wrong tries.
type PasswordSettings struct {
	MinLen      int          `json:"min_len"`
	MaxLen      int          `json:"max_len"`
	Blocklist   []string     `json:"blocklist"`
	Hash        HashSettings `json:"hash"`
	MaxParallel int          `json:"max_parallel"` // 0 = three quarters of the processors
	MaxWait     Duration     `json:"max_wait"`
	Throttle    Throttle     `json:"throttle"`
}

// HashSettings chooses how passwords and PINs are hashed.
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
	NewLogins     int        `json:"new_logins,omitempty"` // PIN and authenticator: rounds of delays over new logins
	Final         Final      `json:"final"`
	ResetAfter    Duration   `json:"reset_after"`
	LockAfter     int        `json:"lock_after"` // wrong tries in a row until the method is locked. 0 = never
}

// Final says what happens after the last delay of a Throttle.
type Final struct {
	Action string   `json:"action"` // wait, lock
	Wait   Duration `json:"wait,omitempty"`
}

// OTPSettings are the rules for codes by email or phone.
type OTPSettings struct {
	Channels     []string   `json:"channels,omitempty"` // phone only
	Digits       int        `json:"digits"`
	TTL          Duration   `json:"ttl"`
	TriesPerCode int        `json:"tries_per_code"`
	ResendAfter  []Duration `json:"resend_after"`
	PerDay       int        `json:"per_day"`
	Throttle     Throttle   `json:"throttle"`
}

// AuthenticatorSettings are the rules for codes of an authenticator app.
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

// PasskeySettings is not built yet.
type PasskeySettings struct {
	RPID    string   `json:"rp_id"`
	Origins []string `json:"origins"`
}

// DeviceLockSettings is not built yet.
type DeviceLockSettings struct {
	Algorithms []string `json:"algorithms"`
}

// RecoverySettings are the rules for recovery codes.
type RecoverySettings struct {
	Count    int      `json:"count"`
	Throttle Throttle `json:"throttle"`
}

// PINSettings are the rules for the PIN.
type PINSettings struct {
	MinLength int      `json:"min_length"`
	MaxLength int      `json:"max_length"`
	Throttle  Throttle `json:"throttle"`
}

// OIDCSettings is not built yet.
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

// MFASettings says whether a second step is needed, and which methods count.
type MFASettings struct {
	Mode      string             `json:"mode"` // off, optional, required
	Methods   []string           `json:"methods"`
	Confirm   string             `json:"confirm"` // auto, login
	Migration *MigrationSettings `json:"migration"`
}

// MigrationSettings gives older accounts time to add a second step.
type MigrationSettings struct {
	Since       string `json:"since"` // 2027-01-15
	GraceDays   int    `json:"grace_days"`
	GraceLogins int    `json:"grace_logins"`
}

// SessionSettings says how long a session lives and how many devices may hold one.
type SessionSettings struct {
	AccessTTL       Duration       `json:"access_ttl"`
	MaxAge          Duration       `json:"max_age"`
	IdleTimeout     Duration       `json:"idle_timeout"` // no refresh after this long without one
	RetryWindow     Duration       `json:"retry_window"`
	MaxDevices      map[string]int `json:"max_devices"` // web, mobile
	DeviceClockSkew Duration       `json:"device_clock_skew"`
	AAL2MaxAge      Duration       `json:"aal2_max_age"`
}

// CacheSettings: found sessions in the memory of this server. 0s = off.
type CacheSettings struct {
	SessionTTL Duration `json:"session_ttl"`
	SessionMax int      `json:"session_max"`
}

// RateLimitSettings are the limits per IP address.
type RateLimitSettings struct {
	LoginPerIP              Rate `json:"login_per_ip"`
	LoginFailuresPerIP      Rate `json:"login_failures_per_ip"`
	LoginPerIPAndIdentifier Rate `json:"login_per_ip_and_identifier"`
	RefreshPerIP            Rate `json:"refresh_per_ip"`
	CodesPerIP              Rate `json:"codes_per_ip"`
}

// DeliverySettings says how messages are sent.
type DeliverySettings struct {
	Email        *EmailSettings `json:"email"`
	SMS          *APISettings   `json:"sms"`
	WhatsApp     *APISettings   `json:"whatsapp"`
	Queue        QueueSettings  `json:"queue"`
	TemplatesDir string         `json:"templates_dir"`
}

// EmailSettings is the SMTP server for email.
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

// APISettings is an HTTP API that sends SMS or WhatsApp messages.
type APISettings struct {
	Type        string            `json:"type"` // api
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Body        map[string]any    `json:"body"`
	SendTimeout Duration          `json:"send_timeout"`
}

// QueueSettings says how the waiting messages are worked off.
type QueueSettings struct {
	Workers      int        `json:"workers"`
	RetryAfter   []Duration `json:"retry_after"`
	Lease        Duration   `json:"lease"`
	MaxPerMinute int        `json:"max_per_minute"`
}

// NoticeSettings chooses the notices a person gets by email.
type NoticeSettings struct {
	Send        map[string]bool `json:"send"`
	RepeatAfter Duration        `json:"repeat_after"`
	PerDay      int             `json:"per_day"`
	TTL         Duration        `json:"ttl"`
	Help        string          `json:"help"`
}

// I18nSettings chooses the languages of messages and errors.
type I18nSettings struct {
	Default string   `json:"default"`
	Locales []string `json:"locales"`
}

// ShowSettings says how much an error tells the client.
type ShowSettings struct {
	Response bool `json:"response"`
	Log      bool `json:"log"`
}

// LogSettings says how much the log tells.
type LogSettings struct {
	Level  string `json:"level"`
	Format string `json:"format"`
}

// Duration is written like "10m" in JSON.
type Duration time.Duration

// D returns d as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return jsonHint("not a duration such as 10m")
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
		return jsonHint("not a rate such as 100/1m")
	}
	*r = Rate{m, d}
	return nil
}

// DefaultSettings: email and password, no MFA method.
func DefaultSettings() *Settings {
	s := allDefaults()
	s.Methods = MethodSettings{Password: s.Methods.Password}
	s.MFA.Migration = nil
	s.Delivery.Email, s.Delivery.SMS, s.Delivery.WhatsApp = nil, nil, nil
	return s
}

func allDefaults() *Settings {
	const s, m, h = Duration(time.Second), Duration(time.Minute), Duration(time.Hour)
	wrongTries := func(n int, reset Duration, delays ...Duration) Throttle {
		return Throttle{TriesPerDelay: n, Delays: delays, Final: Final{"wait", 24 * h}, ResetAfter: reset, LockAfter: 100}
	}
	pin := wrongTries(1, 24*h, 1*s, 2*m, 5*m)
	pin.NewLogins = 2
	app := &AuthenticatorSettings{Kind: "totp", Algorithms: []string{"sha1", "sha256", "sha512"}, Default: "sha1",
		Digits: 6, Period: 30 * s, Throttle: wrongTries(3, 168*h, 10*s, 10*s)}
	app.SkewSteps.Back = 1
	app.Throttle.NewLogins = 2
	return &Settings{
		ServiceName: "Shinkai",
		Identity: IdentitySettings{
			Identifiers: []Identifier{{Field: "email", Type: "email"}},
			Schema:      json.RawMessage(`{"type":"object","additionalProperties":false,"required":["email"],"properties":{"email":{"type":"string"}}}`),
		},
		Login: LoginSettings{Options: []LoginOption{{Steps: []string{MethodPassword}}}, TicketTTL: 15 * m, MinAnswerTime: s / 2},
		Methods: MethodSettings{
			Password: &PasswordSettings{MinLen: 15, MaxLen: 256, Hash: HashSettings{Algorithm: "pbkdf2-sha256", Iterations: 600_000},
				MaxWait: 2 * s, Throttle: wrongTries(10, 720*h, 10*m, 10*m, 10*m, 10*m, 10*m)},
			EmailOTP: &OTPSettings{Digits: 6, TTL: 10 * m, TriesPerCode: 5, ResendAfter: []Duration{70 * s, 2 * m, 5 * m, 15 * m, 1 * h},
				PerDay: 30, Throttle: wrongTries(10, 168*h, 10*m, 1*h)},
			PhoneOTP: &OTPSettings{Channels: []string{"whatsapp", "sms"}, Digits: 6, TTL: 5 * m, TriesPerCode: 5,
				ResendAfter: []Duration{70 * s, 2 * m, 10 * m, 1 * h}, PerDay: 5, Throttle: wrongTries(10, 168*h, 10*m, 1*h)},
			Authenticator: app,
			RecoveryCodes: &RecoverySettings{Count: 10, Throttle: wrongTries(5, 168*h, 10*m, 1*h)},
			PIN:           &PINSettings{MinLength: 6, MaxLength: 6, Throttle: pin},
		},
		MFA: MFASettings{Mode: "optional", Confirm: "auto", Migration: &MigrationSettings{GraceDays: 14, GraceLogins: 5}},
		Session: SessionSettings{AccessTTL: 1 * h, MaxAge: 168 * h, IdleTimeout: 168 * h, RetryWindow: 60 * s, MaxDevices: map[string]int{"web": 1, "mobile": 1},
			DeviceClockSkew: 5 * m, AAL2MaxAge: 24 * h},
		Cache: CacheSettings{SessionMax: 100_000},
		RateLimit: RateLimitSettings{
			LoginPerIP: Rate{100, time.Minute}, LoginFailuresPerIP: Rate{50, 10 * time.Minute}, LoginPerIPAndIdentifier: Rate{3, time.Minute},
			RefreshPerIP: Rate{300, time.Minute}, CodesPerIP: Rate{10, time.Minute},
		},
		Delivery: DeliverySettings{
			Email:    &EmailSettings{Type: "smtp", Port: 587, TLS: "starttls", ConnectTimeout: 5 * s, SendTimeout: 15 * s},
			SMS:      &APISettings{Type: "api", SendTimeout: 15 * s},
			WhatsApp: &APISettings{Type: "api", SendTimeout: 15 * s},
			Queue:    QueueSettings{Workers: 4, RetryAfter: []Duration{5 * s, 15 * s}, Lease: 2 * m, MaxPerMinute: 300},
		},
		Notices: NoticeSettings{
			Send: map[string]bool{"mfa_added": true, "pin_added": true, "oidc_linked": true, "recovery_code_used": true,
				"step_blocked": true, "new_device": true},
			RepeatAfter: 1 * h, PerDay: 10, TTL: 72 * h,
		},
		I18n: I18nSettings{Default: "en", Locales: []string{"en", "id"}},
		Log:  LogSettings{Level: "info", Format: "json"},
	}
}

// ParseSettings reads the config file on top of the defaults. A list in the file replaces the default list;
// notices.send and session.max_devices keep the default of every key that the file doesn't name.
func ParseSettings(b []byte) (*Settings, error) {
	s, seen := allDefaults(), &Settings{}
	for _, v := range []*Settings{s, seen} {
		if err := strictJSON(b, v); err != nil {
			if e, ok := errors.AsType[*badJSON](err); ok && e.path != "" {
				return nil, fmt.Errorf("settings: %s: %s", e.path, e.reason)
			}
			return nil, fmt.Errorf("settings: %w", err)
		}
	}
	if strings.TrimSpace(string(b)) == "null" {
		return nil, errors.New("settings: must be an object")
	}
	m, d := &s.Methods, &s.Delivery
	dropUnseen(&m.EmailOTP, seen.Methods.EmailOTP)
	dropUnseen(&m.PhoneOTP, seen.Methods.PhoneOTP)
	dropUnseen(&m.Authenticator, seen.Methods.Authenticator)
	dropUnseen(&m.PIN, seen.Methods.PIN)
	dropUnseen(&s.MFA.Migration, seen.MFA.Migration)
	dropUnseen(&d.Email, seen.Delivery.Email)
	dropUnseen(&d.SMS, seen.Delivery.SMS)
	dropUnseen(&d.WhatsApp, seen.Delivery.WhatsApp)
	if s.MFA.Methods == nil && m.Authenticator != nil {
		s.MFA.Methods = []string{MethodAuthenticator}
	}
	if len(s.MFA.Methods) == 0 {
		dropUnseen(&m.RecoveryCodes, seen.Methods.RecoveryCodes)
	} else if m.RecoveryCodes == nil {
		m.RecoveryCodes = allDefaults().Methods.RecoveryCodes
	}
	if p := m.Password; p != nil && p.Hash.Algorithm == "scrypt" {
		p.Hash.Iterations = 0
		p.Hash.LN, p.Hash.P = cmp.Or(p.Hash.LN, 17), cmp.Or(p.Hash.P, 1)
	}
	return s, nil
}

func dropUnseen[T any](have **T, seen *T) {
	if seen == nil {
		*have = nil
	}
}

var (
	settingLocaleRE = regexp.MustCompile(`\A[a-z]{2,3}(-[A-Za-z0-9]{2,8})*\z`)
	settingOriginRE = regexp.MustCompile(`\A(https://[a-z0-9]([a-z0-9.-]*[a-z0-9])?|http://(localhost|127\.0\.0\.1|\[::1\]))(:[1-9][0-9]{0,4})?\z`)
	settingHeaderRE = regexp.MustCompile(`\A[A-Za-z0-9-]+\z`)
)

type settingsCheck struct{ errs []error }

func (c *settingsCheck) bad(path, format string, a ...any) {
	c.errs = append(c.errs, fmt.Errorf("settings: %s: %s", path, fmt.Sprintf(format, a...)))
}

func (c *settingsCheck) oneOf(path, v string, allowed ...string) {
	if !slices.Contains(allowed, v) {
		c.bad(path, "must be one of %s", strings.Join(allowed, ", "))
	}
}

func (c *settingsCheck) list(path string, l []string, allowed ...string) {
	if len(l) == 0 {
		c.bad(path, "at least one is needed")
	}
	for i, v := range l {
		at := fmt.Sprintf("%s[%d]", path, i)
		c.oneOf(at, v, allowed...)
		if slices.Contains(l[:i], v) {
			c.bad(at, "is there twice")
		}
	}
}

func (c *settingsCheck) line(path, v string) {
	if settingHasBreak(v) {
		c.bad(path, "must be one line without control characters")
	}
}

func settingHasBreak(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' })
}

type settingRange struct {
	path     string
	v        any
	min, max any
}

func (s *Settings) numbers() []settingRange {
	const sec, min, hour, day = Duration(time.Second), Duration(time.Minute), Duration(time.Hour), Duration(24 * time.Hour)
	t := []settingRange{
		{"login.ticket_ttl", s.Login.TicketTTL, min, hour},
		{"login.min_answer_time", s.Login.MinAnswerTime, sec / 10, 5 * sec},
		{"session.access_ttl", s.Session.AccessTTL, min, day},
		{"session.max_age", s.Session.MaxAge, hour, 30 * day},
		{"session.idle_timeout", s.Session.IdleTimeout, min, 30 * day},
		{"session.retry_window", s.Session.RetryWindow, 0 * sec, 5 * min},
		{"session.max_devices.web", s.Session.MaxDevices["web"], 1, 100},
		{"session.max_devices.mobile", s.Session.MaxDevices["mobile"], 1, 100},
		{"session.device_clock_skew", s.Session.DeviceClockSkew, 30 * sec, 15 * min},
		{"session.aal2_max_age", s.Session.AAL2MaxAge, min, 7 * day},
		{"cache.session_ttl", s.Cache.SessionTTL, 0 * sec, min},
		{"cache.session_max", s.Cache.SessionMax, 1, 10_000_000},
		{"delivery.queue.workers", s.Delivery.Queue.Workers, 1, 64},
		{"delivery.queue.lease", s.Delivery.Queue.Lease, 30 * sec, hour},
		{"delivery.queue.max_per_minute", s.Delivery.Queue.MaxPerMinute, 1, 100_000},
		{"notices.repeat_after", s.Notices.RepeatAfter, min, day},
		{"notices.per_day", s.Notices.PerDay, 1, 100},
		{"notices.ttl", s.Notices.TTL, 2 * day, 7 * day},
	}
	add := func(l ...settingRange) { t = append(t, l...) }
	each := func(path string, l []Duration, least, most int, lo, hi Duration) {
		add(settingRange{path + " (how many)", len(l), least, most})
		for i, d := range l {
			add(settingRange{fmt.Sprintf("%s[%d]", path, i), d, lo, hi})
		}
	}
	each("delivery.queue.retry_after", s.Delivery.Queue.RetryAfter, 0, 10, sec, 10*min)
	for _, r := range s.rates() {
		add(settingRange{r.path, r.Max, 1, 100_000}, settingRange{r.path, Duration(r.Per), sec, day})
	}
	for _, p := range s.throttles() {
		at := p.path + ".throttle."
		tries, news := 100, 0
		switch p.path {
		case "methods.pin":
			tries, news = 1, 10
		case "methods.mfa_authenticator":
			news = 10
		}
		add(settingRange{at + "tries_per_delay", p.TriesPerDelay, 1, tries}, settingRange{at + "new_logins", p.NewLogins, 0, news},
			settingRange{at + "reset_after", p.ResetAfter, min, 365 * day})
		each(at+"delays", p.Delays, 1, 20, sec, 30*day)
		if p.Final.Action == "wait" {
			add(settingRange{at + "final.wait", p.Final.Wait, min, 30 * day})
		}
	}
	m := s.Methods
	if p := m.Password; p != nil {
		add(settingRange{"methods.identifier_password.min_len", p.MinLen, 8, 64},
			settingRange{"methods.identifier_password.max_len", p.MaxLen, 64, 256},
			settingRange{"methods.identifier_password.max_parallel", p.MaxParallel, 0, 256},
			settingRange{"methods.identifier_password.max_wait", p.MaxWait, sec / 10, 10 * sec})
		at := "methods.identifier_password.hash."
		switch p.Hash.Algorithm {
		case "pbkdf2-sha256":
			add(settingRange{at + "iterations", p.Hash.Iterations, 600_000, 5_000_000})
		case "pbkdf2-sha384":
			add(settingRange{at + "iterations", p.Hash.Iterations, 220_000, 5_000_000})
		case "scrypt":
			add(settingRange{at + "ln", p.Hash.LN, 17, 18}, settingRange{at + "p", p.Hash.P, 1, 4})
		}
	}
	for _, o := range s.otps() {
		add(settingRange{o.path + ".digits", o.Digits, 6, 8}, settingRange{o.path + ".ttl", o.TTL, min, 15 * min},
			settingRange{o.path + ".tries_per_code", o.TriesPerCode, 1, 10}, settingRange{o.path + ".per_day", o.PerDay, 1, 100})
		each(o.path+".resend_after", o.ResendAfter, 1, 20, 30*sec, day)
	}
	if a := m.Authenticator; a != nil {
		add(settingRange{"methods.mfa_authenticator.digits", a.Digits, 6, 8}, settingRange{"methods.mfa_authenticator.period", a.Period, 30 * sec, 60 * sec},
			settingRange{"methods.mfa_authenticator.skew_steps.back", a.SkewSteps.Back, 0, 2},
			settingRange{"methods.mfa_authenticator.skew_steps.ahead", a.SkewSteps.Ahead, 0, 1})
	}
	if r := m.RecoveryCodes; r != nil {
		add(settingRange{"methods.recovery_codes.count", r.Count, 5, 20})
	}
	if p := m.PIN; p != nil {
		add(settingRange{"methods.pin.min_length", p.MinLength, 6, 12}, settingRange{"methods.pin.max_length", p.MaxLength, 6, 12})
	}
	if g := s.MFA.Migration; g != nil {
		add(settingRange{"mfa.migration.grace_days", g.GraceDays, 1, 90}, settingRange{"mfa.migration.grace_logins", g.GraceLogins, 1, 100})
	}
	if e := s.Delivery.Email; e != nil {
		add(settingRange{"delivery.email.port", e.Port, 1, 65535}, settingRange{"delivery.email.connect_timeout", e.ConnectTimeout, sec, 30 * sec},
			settingRange{"delivery.email.send_timeout", e.SendTimeout, sec, 60 * sec})
	}
	for _, a := range s.apis() {
		add(settingRange{a.path + ".send_timeout", a.SendTimeout, sec, 60 * sec})
	}
	return t
}

type (
	pathRate struct {
		path string
		Rate
	}
	pathThrottle struct {
		path string
		Throttle
	}
	pathOTP struct {
		path string
		*OTPSettings
	}
	pathAPI struct {
		path string
		*APISettings
	}
)

func (s *Settings) rates() []pathRate {
	r := s.RateLimit
	return []pathRate{{"rate_limit.login_per_ip", r.LoginPerIP}, {"rate_limit.login_failures_per_ip", r.LoginFailuresPerIP},
		{"rate_limit.login_per_ip_and_identifier", r.LoginPerIPAndIdentifier}, {"rate_limit.refresh_per_ip", r.RefreshPerIP},
		{"rate_limit.codes_per_ip", r.CodesPerIP}}
}

func (s *Settings) throttles() (l []pathThrottle) {
	m := s.Methods
	if m.Password != nil {
		l = append(l, pathThrottle{"methods.identifier_password", m.Password.Throttle})
	}
	for _, o := range s.otps() {
		l = append(l, pathThrottle{o.path, o.Throttle})
	}
	if m.Authenticator != nil {
		l = append(l, pathThrottle{"methods.mfa_authenticator", m.Authenticator.Throttle})
	}
	if m.RecoveryCodes != nil {
		l = append(l, pathThrottle{"methods.recovery_codes", m.RecoveryCodes.Throttle})
	}
	if m.PIN != nil {
		l = append(l, pathThrottle{"methods.pin", m.PIN.Throttle})
	}
	return l
}

func (s *Settings) otps() (l []pathOTP) {
	if o := s.Methods.EmailOTP; o != nil {
		l = append(l, pathOTP{"methods.email_otp", o})
	}
	if o := s.Methods.PhoneOTP; o != nil {
		l = append(l, pathOTP{"methods.phone_otp", o})
	}
	return l
}

func (s *Settings) apis() (l []pathAPI) {
	if a := s.Delivery.SMS; a != nil {
		l = append(l, pathAPI{"delivery.sms", a})
	}
	if a := s.Delivery.WhatsApp; a != nil {
		l = append(l, pathAPI{"delivery.whatsapp", a})
	}
	return l
}

func (s *Settings) check() (warnings []string, err error) {
	c := &settingsCheck{}
	warn := func(path, text string) { warnings = append(warnings, "settings: "+path+": "+text) }

	for _, n := range s.numbers() {
		out := false
		switch v := n.v.(type) {
		case int:
			out = v < n.min.(int) || v > n.max.(int)
		case Duration:
			out = v < n.min.(Duration) || v > n.max.(Duration)
			n.min, n.max = n.min.(Duration).D(), n.max.(Duration).D()
		}
		if out {
			c.bad(n.path, "must be from %v to %v", n.min, n.max)
		}
	}
	if strings.TrimSpace(s.ServiceName) == "" || len(s.ServiceName) > 100 {
		c.bad("service_name", "must have 1 to 100 bytes")
	}
	c.line("service_name", s.ServiceName)
	if _, err := newIdentity(s.Identity); err != nil {
		c.errs = append(c.errs, fmt.Errorf("settings: %w", err))
	}
	s.checkMethods(c)
	s.checkLogin(c, warn)
	s.checkDelivery(c, warn)

	for _, k := range slices.Sorted(maps.Keys(s.Session.MaxDevices)) {
		if k != "web" && k != "mobile" {
			c.bad("session.max_devices", "only web and mobile")
		}
	}
	if s.Session.AccessTTL > s.Session.MaxAge {
		c.bad("session.access_ttl", "can't be longer than session.max_age")
	}
	if s.Session.IdleTimeout < s.Session.AccessTTL {
		c.bad("session.idle_timeout", "can't be shorter than session.access_ttl")
	}
	for _, t := range s.throttles() {
		if t.LockAfter == 0 || t.LockAfter > 100 {
			warn(t.path+".throttle.lock_after", "is 0 or above 100: NIST asks for a lock after at most 100 wrong tries in a row")
		}
	}
	if ttl := s.Cache.SessionTTL; ttl > 0 {
		warn("cache.session_ttl", fmt.Sprintf("a session ended on another server, by a command or with SQL works up to %v longer here", ttl.D()))
	}
	if s.Session.AAL2MaxAge.D() > 24*time.Hour {
		warn("session.aal2_max_age", "longer than 24h: NIST asks for a new MFA proof at least once a day")
	}
	for _, o := range s.otps() {
		if o.TTL.D() > 10*time.Minute {
			warn(o.path+".ttl", "longer than 10m: NIST and ASVS allow a code by message for at most 10 minutes")
		}
	}
	if a := s.Methods.Authenticator; a != nil {
		if life := a.Period.D() * time.Duration(a.SkewSteps.Back+a.SkewSteps.Ahead+1); life > 2*time.Minute {
			warn("methods.mfa_authenticator.skew_steps", fmt.Sprintf("a code works for %v: NIST allows at most 2 minutes", life))
		}
	}
	if p := s.Methods.Password; p != nil && p.MinLen < 15 && s.MFA.Mode != "required" && slices.ContainsFunc(s.Login.Options, func(o LoginOption) bool {
		return len(o.Steps) == 1 && o.Steps[0] == MethodPassword && o.MFA != "required"
	}) {
		warn("methods.identifier_password.min_len", "below 15 where the password is the only step: NIST asks for 15 without MFA")
	}
	if s.Show.Response {
		warn("show.response", "answers say why a login failed, and so whether an address has an account: not for production")
	}

	if len(s.I18n.Locales) == 0 {
		c.bad("i18n.locales", "at least one is needed")
	}
	for i, l := range s.I18n.Locales {
		if !settingLocaleRE.MatchString(l) || slices.Contains(s.I18n.Locales[:i], l) {
			c.bad(fmt.Sprintf("i18n.locales[%d]", i), "must be a language such as en or pt-BR, each once")
		}
	}
	if !slices.Contains(s.I18n.Locales, s.I18n.Default) {
		c.bad("i18n.default", "must be in i18n.locales")
	}
	for _, l := range slices.Sorted(maps.Keys(s.Messages)) {
		if !slices.Contains(s.I18n.Locales, l) {
			c.bad("messages", "%q is not in i18n.locales", l)
		}
		for _, code := range slices.Sorted(maps.Keys(s.Messages[l])) {
			if _, ok := errorTable[code]; !ok {
				c.bad("messages", "%q is not an error code", code)
			} else if t := s.Messages[l][code]; t == "" || settingHasBreak(t) {
				c.bad("messages."+l+"."+code, "must be one line of text")
			}
		}
	}

	if s.PublicOrigin != "" && !settingOriginRE.MatchString(s.PublicOrigin) {
		c.bad("public_origin", "must be https://host or https://host:port in lower case, nothing more; http only for localhost")
	}
	for i, o := range s.TrustedOrigins {
		if !settingOriginRE.MatchString(o) {
			c.bad(fmt.Sprintf("trusted_origins[%d]", i), "must be https://host or https://host:port in lower case, nothing more; http only for localhost")
		}
	}
	for i, p := range s.TrustedProxies {
		n, err := netip.ParsePrefix(p)
		if a, e := netip.ParseAddr(p); e == nil && a.Zone() == "" {
			n, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
		if err != nil || n.Bits() < 7 || n.Addr().Is4In6() {
			c.bad(fmt.Sprintf("trusted_proxies[%d]", i), "must be an IP or a network such as 10.0.0.0/8")
		}
	}
	c.oneOf("log.level", s.Log.Level, "debug", "info", "warn", "error")
	c.oneOf("log.format", s.Log.Format, "json", "text")
	return warnings, errors.Join(c.errs...)
}

func (s *Settings) checkMethods(c *settingsCheck) {
	m := s.Methods
	if m.Passkey != nil {
		c.bad("methods.mfa_passkey", "not built yet")
	}
	if m.DeviceLock != nil {
		c.bad("methods.mfa_device_lock", "not built yet")
	}
	if len(m.OIDC) > 0 {
		c.bad("methods.oidc", "not built yet")
	}
	for _, t := range s.throttles() {
		at := t.path + ".throttle."
		c.oneOf(at+"final.action", t.Final.Action, "wait", "lock")
		if t.LockAfter < 0 {
			c.bad(at+"lock_after", "can't be negative")
		}
		if !slices.IsSorted(t.Delays) {
			c.bad(at+"delays", "must be equal or growing")
		}
		longest := slices.Max(append([]Duration{0}, t.Delays...))
		if t.Final.Action == "wait" {
			longest = max(longest, t.Final.Wait)
		}
		if t.ResetAfter < longest {
			c.bad(at+"reset_after", "can't be shorter than the longest wait")
		}
	}
	if p := m.Password; p != nil {
		c.oneOf("methods.identifier_password.hash.algorithm", p.Hash.Algorithm, "pbkdf2-sha256", "pbkdf2-sha384", "scrypt")
		if i := slices.Index(p.Blocklist, ""); i >= 0 {
			c.bad(fmt.Sprintf("methods.identifier_password.blocklist[%d]", i), "is empty")
		}
	}
	hasType := func(t string) bool {
		return slices.ContainsFunc(s.Identity.Identifiers, func(f Identifier) bool { return f.Type == t })
	}
	if m.EmailOTP != nil {
		if !hasType("email") {
			c.bad("methods.email_otp", "needs an email in identity.identifiers")
		}
		if len(m.EmailOTP.Channels) > 0 {
			c.bad("methods.email_otp.channels", "only for phone_otp")
		}
	}
	if m.PhoneOTP != nil {
		if !hasType("phone") {
			c.bad("methods.phone_otp", "needs a phone in identity.identifiers")
		}
		c.list("methods.phone_otp.channels", m.PhoneOTP.Channels, "sms", "whatsapp")
	}
	for _, o := range s.otps() {
		if !slices.IsSorted(o.ResendAfter) {
			c.bad(o.path+".resend_after", "must be equal or growing")
		}
	}
	if a := m.Authenticator; a != nil {
		c.oneOf("methods.mfa_authenticator.kind", a.Kind, "totp")
		c.list("methods.mfa_authenticator.algorithms", a.Algorithms, "sha1", "sha256", "sha512")
		if !slices.Contains(a.Algorithms, a.Default) {
			c.bad("methods.mfa_authenticator.default", "must be in algorithms")
		}
		if a.Period.D()%time.Second != 0 {
			c.bad("methods.mfa_authenticator.period", "must be whole seconds")
		}
	}
	if p := m.PIN; p != nil && p.MaxLength < p.MinLength {
		c.bad("methods.pin.max_length", "can't be less than min_length")
	}
}

func settingIsCode(m string) bool { return m == MethodEmailOTP || m == MethodPhoneOTP }

func (s *Settings) checkLogin(c *settingsCheck, warn func(path, text string)) {
	m, options := s.Methods, s.Login.Options
	ready := map[string]bool{MethodPassword: m.Password != nil, MethodEmailOTP: m.EmailOTP != nil, MethodPhoneOTP: m.PhoneOTP != nil,
		MethodPIN: m.PIN != nil, MethodAuthenticator: m.Authenticator != nil}
	notBuilt := func(m string) bool {
		return m == MethodPasskey || m == MethodDeviceLock || m == "oidc" || strings.HasPrefix(m, "oidc:")
	}

	c.oneOf("mfa.mode", s.MFA.Mode, "off", "optional", "required")
	c.oneOf("mfa.confirm", s.MFA.Confirm, "auto", "login")
	for i, f := range s.MFA.Methods {
		at := fmt.Sprintf("mfa.methods[%d]", i)
		switch {
		case notBuilt(f):
			c.bad(at, "%q is not built yet", f)
		case f != MethodAuthenticator:
			c.bad(at, "%q is not an MFA method", f)
		case !ready[f]:
			c.bad(at, "%q has no settings in methods", f)
		case slices.Contains(s.MFA.Methods[:i], f):
			c.bad(at, "is there twice")
		}
	}
	if len(s.MFA.Methods) > 0 && m.RecoveryCodes == nil {
		c.bad("methods.recovery_codes", "needed with an MFA method")
	}
	if g := s.MFA.Migration; g != nil {
		if _, err := time.Parse(time.DateOnly, g.Since); err != nil {
			c.bad("mfa.migration.since", "must be a date such as 2027-01-15")
		}
	}

	if len(options) == 0 {
		c.bad("login.options", "at least one is needed")
	}
	mode := func(o LoginOption) string {
		if o.MFA != "" {
			return o.MFA
		}
		return s.MFA.Mode
	}
	first := map[string]bool{}
	mustAdd, someRequired, someNot, onlyPhone := false, false, false, len(options) > 0
	for i, o := range options {
		at := fmt.Sprintf("login.options[%d]", i)
		c.oneOf(at+".mfa", o.MFA, "", "optional", "required")
		c.oneOf(at+".without_email", o.WithoutEmail, "", "refuse", "skip")
		if len(o.Steps) == 0 {
			c.bad(at+".steps", "at least one is needed")
			continue
		}
		if s.MFA.Mode == "off" && o.MFA != "" {
			c.bad(at+".mfa", "mfa.mode is off")
		}
		required := mode(o) == "required"
		if required && len(s.MFA.Methods) == 0 {
			c.bad(at+".mfa", "required, but mfa.methods is empty")
		}
		if o.WithoutEmail != "" && !slices.ContainsFunc(o.Steps[1:], settingIsCode) {
			c.bad(at+".without_email", "only with email_otp or phone_otp as a later step")
		}
		if first[o.Steps[0]] {
			c.bad(at+".steps[0]", "another option has the same first step")
		}
		first[o.Steps[0]] = true
		for j, m := range o.Steps {
			at := fmt.Sprintf("%s.steps[%d]", at, j)
			known := m == MethodPassword || m == MethodPIN || settingIsCode(m)
			switch {
			case notBuilt(m):
				c.bad(at, "%q is not built yet", m)
			case !known:
				c.bad(at, "%q can't be a step", m)
			case j == 0 && m == MethodPIN:
				c.bad(at, "pin can't be the first step")
			case j > 0 && m == MethodPassword:
				c.bad(at, "identifier_password can only be the first step")
			case slices.Contains(o.Steps[:j], m):
				c.bad(at, "is there twice")
			case !ready[m]:
				c.bad(at, "%q has no settings in methods", m)
			}
		}
		mustAdd = mustAdd || required || slices.Contains(o.Steps, MethodPIN)
		someRequired, someNot = someRequired || required, someNot || !required
		onlyPhone = onlyPhone && o.Steps[0] == MethodPhoneOTP
		if len(o.Steps) == 1 && settingIsCode(o.Steps[0]) && !required {
			warn(at, "a code by message is the only step, without MFA")
		}
	}
	if mustAdd && s.MFA.Confirm != "login" && m.EmailOTP == nil && m.PhoneOTP == nil {
		c.bad("mfa.confirm", "auto needs methods.email_otp or methods.phone_otp, because a PIN or MFA may have to be added")
	}
	if onlyPhone {
		warn("login.options", "codes by phone are the only way in")
	}
	if someRequired && someNot {
		warn("login.options", "MFA is required in one option but not in another: people can stay without it")
	}
	if s.MFA.Mode != "off" && len(s.MFA.Methods) > 0 {
		warn("mfa.methods", "no passkey or device lock: a fake login page can pass on the codes")
	}
}

func (s *Settings) checkDelivery(c *settingsCheck, warn func(path, text string)) {
	d := s.Delivery
	fits := func(o *OTPSettings, path, sender string, timeout Duration) {
		all := timeout * Duration(len(d.Queue.RetryAfter)+1)
		for _, p := range d.Queue.RetryAfter {
			all += p
		}
		if len(o.ResendAfter) > 0 && all > o.ResendAfter[0] {
			c.bad(path+".resend_after[0]", "%s is shorter than all sending tries of %s together, %s", o.ResendAfter[0].D(), sender, all.D())
		}
	}
	lease := func(path string, timeout Duration) {
		if d.Queue.Lease <= timeout {
			c.bad("delivery.queue.lease", "must be longer than %s.send_timeout", path)
		}
	}
	if e := d.Email; e != nil {
		if _, err := mail.ParseAddress(e.From); err != nil || settingHasBreak(e.From) {
			c.bad("delivery.email.from", "must be one address such as Tokoku <no-reply@example.com>")
		}
		c.oneOf("delivery.email.type", e.Type, "smtp")
		c.oneOf("delivery.email.tls", e.TLS, "starttls", "tls")
		if e.Host == "" || strings.ContainsAny(e.Host, "/@ ") || settingHasBreak(e.Host) {
			c.bad("delivery.email.host", "must be a host name")
		}
		if (e.UserEnv == "") != (e.PasswordEnv == "") {
			c.bad("delivery.email.user_env", "set both user_env and password_env, or none")
		}
		if e.ConnectTimeout > e.SendTimeout {
			c.bad("delivery.email.connect_timeout", "can't be longer than send_timeout, which includes it")
		}
		lease("delivery.email", e.SendTimeout)
		if s.Methods.EmailOTP != nil {
			fits(s.Methods.EmailOTP, "methods.email_otp", "delivery.email", e.SendTimeout)
		}
	} else if s.Methods.EmailOTP != nil {
		warn("delivery.email", "not set, but methods.email_otp needs it: pass your own sender")
	}
	for _, a := range s.apis() {
		c.oneOf(a.path+".type", a.Type, "api")
		if u, err := url.Parse(a.URL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			c.bad(a.path+".url", "must be an https address without user or fragment")
		}
		for _, k := range slices.Sorted(maps.Keys(a.Headers)) {
			if !settingHeaderRE.MatchString(k) || settingHasBreak(a.Headers[k]) {
				c.bad(a.path+".headers", "%q must be a header name with one line of text", k)
			}
		}
		lease(a.path, a.SendTimeout)
	}
	if o := s.Methods.PhoneOTP; o != nil {
		for _, name := range []string{"sms", "whatsapp"} {
			a := d.SMS
			if name == "whatsapp" {
				a = d.WhatsApp
			}
			if !slices.Contains(o.Channels, name) {
				continue
			}
			if a == nil {
				warn("delivery."+name, "not set, but methods.phone_otp.channels needs it: pass your own sender")
			} else {
				fits(o, "methods.phone_otp", "delivery."+name, a.SendTimeout)
			}
		}
	}

	n, names := s.Notices, allDefaults().Notices.Send
	for _, k := range slices.Sorted(maps.Keys(n.Send)) {
		if _, ok := names[k]; !ok {
			c.bad("notices.send", "%q is not a notice", k)
		}
	}
	for _, k := range []string{"mfa_added", "pin_added", "oidc_linked", "recovery_code_used"} {
		if !n.Send[k] {
			warn("notices.send."+k, "is off: your app must tell the person")
		}
	}
	if d.Email == nil && slices.Contains(slices.Collect(maps.Values(n.Send)), true) {
		warn("notices.send", "notices can happen, but delivery.email is not set")
	}
	if n.Help == "" {
		warn("notices.help", "is empty: a notice can't say where to get help")
	} else if !settingPlainHelp(n.Help) {
		c.bad("notices.help", "must be a plain https or mailto address without parameters")
	}
}

func settingPlainHelp(s string) bool {
	if a, ok := strings.CutPrefix(s, "mailto:"); ok {
		return !strings.Contains(a, "%") && !strings.Contains(a, "?") && identityRE["email"].MatchString(strings.ToLower(a))
	}
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.String() == s && !strings.ContainsAny(s, "?#%")
}

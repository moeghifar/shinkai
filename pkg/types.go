package shinkai

import (
	"log/slog"
	"time"

	"github.com/google/uuid"
)

// Methods, as they appear in the config and in requests.
const (
	MethodPassword      = "identifier_password"
	MethodEmailOTP      = "email_otp"
	MethodPhoneOTP      = "phone_otp"
	MethodPIN           = "pin"
	MethodAuthenticator = "mfa_authenticator"
	MethodRecoveryCode  = "recovery_code"
	MethodPasskey       = "mfa_passkey"     // not built yet: refused at start
	MethodDeviceLock    = "mfa_device_lock" // not built yet: refused at start
)

// Secret is text that must not reach a log. JSON answers hold the real value.
type Secret string

func (Secret) String() string       { return "[redacted]" }
func (Secret) GoString() string     { return "[redacted]" }
func (Secret) LogValue() slog.Value { return slog.StringValue("[redacted]") }

// The JSON log of slog would write the secrets inside these.
func (LoginInput) LogValue() slog.Value  { return slog.StringValue("[redacted]") }
func (LoginResult) LogValue() slog.Value { return slog.StringValue("[redacted]") }
func (SignedIn) LogValue() slog.Value    { return slog.StringValue("[redacted]") }
func (Missing) LogValue() slog.Value     { return slog.StringValue("[redacted]") }
func (SetupResult) LogValue() slog.Value { return slog.StringValue("[redacted]") }
func (Message) LogValue() slog.Value     { return slog.StringValue("[redacted]") }

// Device identifies the client. Key is a P-256 public key (65 bytes, base64url without =).
// Signature covers 5 lines: shinkai/v1/login, method, identifier as sent, type, signed_at.
type Device struct {
	Type      string `json:"type"` // web, mobile
	Key       string `json:"key"`
	SignedAt  string `json:"signed_at"`
	Signature string `json:"signature"`
}

// LoginInput is the first step.
type LoginInput struct {
	Method     string `json:"method"`
	Identifier string `json:"identifier,omitempty"`
	Password   Secret `json:"password,omitempty"`
	Locale     string `json:"locale,omitempty"`
	Channel    string `json:"channel,omitempty"` // phone_otp: sms, whatsapp
	Device     Device `json:"device"`

	IP string `json:"-"` // of the client; required
}

// TicketCall is every call after the first step. Body is the JSON exactly as the device signed it, so
// nothing is used that the signature doesn't cover. Signature is the header Device-Signature.
type TicketCall struct {
	IP        string
	Body      []byte
	Signature string
	Web       bool // the client is a browser: the Origin was checked. Direct callers set it to the device type they serve
}

// LoginResult holds exactly one of the two. Only SignedIn means signed in.
type LoginResult struct {
	SignedIn *SignedIn
	Missing  *Missing
}

// SignedIn is a complete login. A direct caller delivers the tokens itself; for web they belong in cookies.
type SignedIn struct {
	SessionID     uuid.UUID `json:"session_id"`
	AccountID     uuid.UUID `json:"account_id"`
	DeviceType    string    `json:"device_type"`
	Methods       []string  `json:"methods"`
	AAL           int       `json:"aal"`
	ExpiresAt     time.Time `json:"expires_at"`
	RefreshUntil  time.Time `json:"refresh_until"`
	RefreshNonce  string    `json:"refresh_nonce"`
	AccessToken   Secret    `json:"access_token,omitempty"`
	RefreshToken  Secret    `json:"refresh_token,omitempty"`
	RecoveryCodes []Secret  `json:"recovery_codes,omitempty"`
	MFASetup      *MFASetup `json:"mfa_setup,omitempty"`
}

// MFASetup tells an existing user that MFA becomes necessary.
type MFASetup struct {
	Until      time.Time `json:"until"`
	LoginsLeft int       `json:"logins_left"`
}

// Missing says what comes next.
type Missing struct {
	Ticket      Secret `json:"ticket"`
	ExpiresIn   int    `json:"expires_in"`
	Next        Next   `json:"next"`
	Sent        *bool  `json:"sent,omitempty"`
	ResendAfter int    `json:"resend_after,omitempty"`
}

type Next struct {
	Action  string   `json:"action"` // verify, setup
	Methods []string `json:"methods"`
}

type ChallengeResult struct {
	Sent        *bool `json:"sent,omitempty"`
	ResendAfter int   `json:"resend_after,omitempty"`
}

// SetupResult is nil for a PIN: there is nothing to show.
type SetupResult struct {
	Secret     Secret `json:"secret"`
	OTPAuthURL Secret `json:"otpauth_url"`
}

// Options is what a login page can show.
type Options struct {
	FirstSteps    []string `json:"first_steps"`
	Identifiers   []string `json:"identifiers"`
	PhoneChannels []string `json:"phone_channels,omitempty"`
}

// SessionInfo is who is signed in.
type SessionInfo struct {
	SessionID    uuid.UUID `json:"session_id"`
	AccountID    uuid.UUID `json:"account_id"`
	DeviceType   string    `json:"device_type"`
	Methods      []string  `json:"methods"`
	AAL          int       `json:"aal"`
	ExpiresAt    time.Time `json:"expires_at"`
	RefreshUntil time.Time `json:"refresh_until"`
}

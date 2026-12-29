package shinkai

import "time"

// totpParams is stored in shinkai_factors.params.
type totpParams struct {
	Algorithm string `json:"algorithm"`
	Digits    int    `json:"digits"`
	Period    int    `json:"period"` // seconds
}

// newTOTP makes a random secret, its base32 text and the otpauth URL for the QR code. label is never personal data.
func newTOTP(set *AuthenticatorSettings, service string) (secret []byte, p totpParams, text, url string) {
	return
}

// checkTOTP returns the matched time step. ok false: wrong, or the step is not after last.
func checkTOTP(secret []byte, p totpParams, back, ahead int, code string, now time.Time, last int64) (step int64, ok bool) {
	return
}

// newRecoveryCodes makes n codes of 128 random bits, readable (base32 groups).
func newRecoveryCodes(n int) []string { return nil }

// cleanRecoveryCode undoes spaces, dashes and lower case. "" = not a recovery code.
func cleanRecoveryCode(typed string) string { return "" }

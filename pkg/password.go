package shinkai

import (
	"context"
	"net/netip"
	"time"
)

// hasher does the expensive work for passwords and PINs, with a limited number of places.
type hasher struct{}

// who asks for a hashing place: one IP gets at most a quarter, and a quarter is kept for known devices.
type who struct {
	IP    netip.Addr
	Known bool
}

func newHasher(h HashSettings, maxParallel int, maxWait time.Duration) *hasher { return nil }

// make returns a new hash in the current form. The error is CodeBusy if no place got free in time.
func (h *hasher) make(ctx context.Context, w who, secret string) (string, error) {
	return "", errTodo
}

// verify checks any supported form. outdated: store it again in the current form.
func (h *hasher) verify(ctx context.Context, w who, secret, encoded string) (ok, outdated bool, err error) {
	return false, false, errTodo
}

// dummy is a hash in the current form that nothing matches: the same work for unknown accounts.
func (h *hasher) dummy() string { return "" }

// normalize is NFC. Every password passes it before make and verify.
func normalize(password string) string { return password }

// checkNewPassword returns *xerr.Error CodeAccountInvalid with pointer /password and the reason as Detail.
func checkNewPassword(set *PasswordSettings, service, password string, personal []string) error {
	return errTodo
}

// checkNewPIN returns CodePINValidation.
func checkNewPIN(set *PINSettings, pin string, personal []string) error { return errTodo }

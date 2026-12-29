package shinkai

import (
	"slices"
	"time"
)

// What a login still needs. This file has no database, so that a random test can try every combination.

const (
	actDone   = "done"
	actVerify = "verify"
	actSetup  = "setup"
	actRefuse = "refuse"
)

// has is what the account owns right now.
type has struct {
	Email, Phone, PIN bool     // email and phone: verified
	Factors           []string // methods, such as mfa_authenticator
	Grace             bool     // still in the time before MFA is needed
}

type rules struct {
	options []LoginOption
	mode    string   // mfa.mode
	methods []string // mfa.methods
	confirm string   // mfa.confirm
	set     func(method string) bool
}

func isMFA(m string) bool {
	return m == MethodAuthenticator || m == MethodPasskey || m == MethodDeviceLock || m == MethodRecoveryCode
}

func (r rules) option(first string) (LoginOption, bool) {
	i := slices.IndexFunc(r.options, func(o LoginOption) bool { return o.Steps[0] == first })
	if i < 0 {
		return LoginOption{}, false
	}
	return r.options[i], true
}

func (r rules) mfa(o LoginOption) string {
	if o.MFA != "" {
		return o.MFA
	}
	return r.mode
}

// need is computed at every step from the account as it is NOW. The client never says what comes next.
func (r rules) need(first string, done []string, a has) (action string, methods []string) {
	o, ok := r.option(first)
	if !ok {
		return actRefuse, nil
	}
	if len(done) == 0 {
		return actVerify, []string{first} // never look at the account before the first step is proven
	}
	did := func(m string) bool { return slices.Contains(done, m) }
	setPIN := false
	for _, s := range o.Steps {
		switch {
		case did(s):
		case s == MethodPIN && !a.PIN:
			setPIN = true
		case s == MethodEmailOTP && !a.Email || s == MethodPhoneOTP && !a.Phone:
			if o.WithoutEmail != "skip" {
				return actRefuse, nil
			}
		default:
			return actVerify, []string{s}
		}
	}
	mode, proved := r.mfa(o), slices.ContainsFunc(done, isMFA)
	if len(a.Factors) > 0 && mode != "off" && !proved {
		var usable []string
		for _, f := range a.Factors {
			if slices.Contains(r.methods, f) {
				usable = append(usable, f)
			}
		}
		if usable == nil {
			return actRefuse, nil // the method was removed from the config: only the app can help
		}
		if r.set(MethodRecoveryCode) {
			usable = append(usable, MethodRecoveryCode)
		}
		return actVerify, usable
	}
	setMFA := mode == "required" && len(a.Factors) == 0 && !a.Grace
	if (setPIN || setMFA) && r.confirm != "login" && !did(MethodEmailOTP) && !did(MethodPhoneOTP) && !did(MethodPasskey) {
		switch { // confirm before something is added
		case a.Email && r.set(MethodEmailOTP):
			return actVerify, []string{MethodEmailOTP}
		case !a.Email && a.Phone && r.set(MethodPhoneOTP):
			return actVerify, []string{MethodPhoneOTP}
		case a.Email || a.Phone:
			return actRefuse, nil // an address exists, but no code can be sent: never skip silently
		}
	}
	if setPIN {
		return actSetup, []string{MethodPIN}
	}
	if setMFA {
		return actSetup, r.methods
	}
	return actDone, nil
}

// aal by NIST: a password with a second factor is 2. Codes by email are not accepted for 2.
func aal(done []string) int {
	if slices.Contains(done, MethodPassword) && slices.ContainsFunc(done, isMFA) {
		return 2
	}
	return 1
}

// grace says whether an account from before migration.since may still log in without MFA, and until when.
func (m *MigrationSettings) grace(created, now time.Time, used int) (until time.Time, left int) {
	if m == nil {
		return
	}
	since, err := time.Parse(time.DateOnly, m.Since)
	if err != nil || !created.Before(since) {
		return
	}
	until = since.AddDate(0, 0, m.GraceDays)
	if !now.Before(until) || used >= m.GraceLogins {
		return time.Time{}, 0
	}
	return until, m.GraceLogins - used
}

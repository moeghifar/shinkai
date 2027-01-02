package shinkai

import (
	"github.com/moeghifar/libgo/pkg/xerr"
)

// Error codes. Programs decide with them; the texts can be changed in the config.
const (
	CodeValidation      = "LOGIN-VALIDATION"
	CodeInvalid         = "LOGIN-INVALID"
	CodeCodeInvalid     = "LOGIN-CODE-INVALID"
	CodeExpired         = "LOGIN-EXPIRED"
	CodeMethodOff       = "LOGIN-METHOD-OFF"
	CodeStepUnavailable = "LOGIN-STEP-UNAVAILABLE"
	CodeRateLimited     = "LOGIN-RATE-LIMITED"
	CodeBusy            = "LOGIN-BUSY"
	CodeFailed          = "LOGIN-FAILED"
	CodeOriginForbidden = "ORIGIN-FORBIDDEN"
	CodePINInvalid      = "PIN-INVALID"
	CodePINRateLimited  = "PIN-RATE-LIMITED"
	CodePINLocked       = "PIN-LOCKED"
	CodePINValidation   = "PIN-VALIDATION"
	CodeMFAInvalid      = "MFA-INVALID"
	CodeMFARateLimited  = "MFA-RATE-LIMITED"
	CodeMFALocked       = "MFA-LOCKED"
	CodeMFARequired     = "MFA-REQUIRED"
	CodeSessionInvalid  = "SESSION-INVALID"
	CodeSessionFailed   = "SESSION-FAILED"
	CodeSessionBadInput = "SESSION-VALIDATION"
	CodeSessionNonceOld = "SESSION-NONCE-OLD"
	CodeSessionLimited  = "SESSION-RATE-LIMITED"
	CodeAccountInvalid  = "ACCOUNT-VALIDATION"
	CodeAccountMissing  = "ACCOUNT-NOT-FOUND"
	CodeAccountFailed   = "ACCOUNT-FAILED"
)

var errorTable = map[string]xerr.Error{
	CodeValidation:      {Status: 400, Title: "Invalid input"},
	CodeInvalid:         {Status: 401, Title: "Login or password is incorrect"},
	CodeCodeInvalid:     {Status: 401, Title: "The code is wrong or no longer valid"},
	CodeExpired:         {Status: 401, Title: "This login has expired, please start again"},
	CodeMethodOff:       {Status: 403, Title: "This way to log in is not available"},
	CodeStepUnavailable: {Status: 403, Title: "A needed step is not possible for this account"},
	CodeRateLimited:     {Status: 429, Title: "Too many attempts, please wait"},
	CodeBusy:            {Status: 503, Title: "Server is busy, please try again"},
	CodeFailed:          {Status: 500, Title: "Login could not be completed"},
	CodeOriginForbidden: {Status: 403, Title: "Request from another website"},
	CodePINInvalid:      {Status: 401, Title: "The PIN is wrong"},
	CodePINRateLimited:  {Status: 429, Title: "Please wait before trying the PIN again"},
	CodePINLocked:       {Status: 401, Title: "Too many wrong PINs, please log in again"},
	CodePINValidation:   {Status: 400, Title: "This PIN can't be used"},
	CodeMFAInvalid:      {Status: 401, Title: "The second step was not correct"},
	CodeMFARateLimited:  {Status: 429, Title: "Too many attempts, please wait"},
	CodeMFALocked:       {Status: 401, Title: "Too many wrong codes, please log in again"},
	CodeMFARequired:     {Status: 403, Title: "Please confirm with a second step"},
	CodeSessionInvalid:  {Status: 401, Title: "Not signed in"},
	CodeSessionFailed:   {Status: 500, Title: "Session could not be checked"},
	CodeSessionBadInput: {Status: 400, Title: "Invalid input"},
	CodeSessionNonceOld: {Status: 409, Title: "Another page refreshed first, please try again"},
	CodeSessionLimited:  {Status: 429, Title: "Too many requests, please wait"},
	CodeAccountInvalid:  {Status: 400, Title: "Invalid input"},
	CodeAccountMissing:  {Status: 404, Title: "Account not found"},
	CodeAccountFailed:   {Status: 500, Title: "Account could not be changed"},
}

func fail(code string, cause error) *xerr.Error {
	e := errorTable[code]
	e.Code = code
	e.Err = cause
	return &e
}

func invalid(pointer string, cause error) *xerr.Error {
	e := fail(CodeValidation, cause)
	if pointer != "" {
		e.Source = &xerr.ErrorSource{Pointer: pointer}
	}
	return e
}

func wait(code string, seconds int) *xerr.Error {
	e := fail(code, nil)
	if seconds > 0 {
		e.Meta = map[string]any{"retry_after": seconds}
	}
	return e
}

// IsCode reports whether err carries the code.
func IsCode(err error, code string) bool { return xerr.IsCode(err, code) }

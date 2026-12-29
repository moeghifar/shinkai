package shinkai

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
)

// badJSON says where and why. Error leaves the path out: in a request, names are chosen by the client.
type badJSON struct{ path, reason string }

func (e *badJSON) Error() string { return e.reason }

// jsonHint is a reason of our own types. It is safe to show, because it never holds the value.
type jsonHint string

func (h jsonHint) Error() string { return string(h) }

// strictJSON decodes one JSON value: unknown, repeated and differently spelled fields and trailing data are errors.
// The error never holds a value from the input.
func strictJSON(b []byte, v any) error {
	// v2 already refuses repeated names, other spellings, trailing data and invalid UTF-8
	err := json.Unmarshal(b, v, json.RejectUnknownMembers(true))
	if err == nil {
		return nil
	}
	var (
		syn  *jsontext.SyntacticError
		sem  *json.SemanticError
		hint jsonHint
	)
	switch {
	case errors.As(err, &syn) && errors.Is(err, jsontext.ErrDuplicateName):
		return &badJSON{jsonPath(syn.JSONPointer), "field given twice"}
	case errors.As(err, &syn):
		return &badJSON{jsonPath(syn.JSONPointer), fmt.Sprintf("not valid JSON at byte %d", syn.ByteOffset)}
	case errors.As(err, &sem) && errors.Is(err, json.ErrUnknownName):
		return &badJSON{jsonPath(sem.JSONPointer), "unknown field"}
	case errors.As(err, &sem) && errors.As(err, &hint):
		return &badJSON{jsonPath(sem.JSONPointer), string(hint)}
	case errors.As(err, &sem):
		return &badJSON{jsonPath(sem.JSONPointer), "wrong kind of value"}
	}
	return &badJSON{"", "can't be read"}
}

// jsonPath turns /login/options/0/steps into login.options[0].steps.
func jsonPath(p jsontext.Pointer) string {
	var s strings.Builder
	for t := range p.Tokens() {
		switch {
		case t != "" && strings.Trim(t, "0123456789") == "":
			s.WriteString("[" + t + "]")
		case s.Len() > 0:
			s.WriteString("." + t)
		default:
			s.WriteString(t)
		}
	}
	return s.String()
}

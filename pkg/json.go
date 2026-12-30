package shinkai

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
)

type badJSON struct{ path, reason string }

func (e *badJSON) Error() string { return e.reason }

type jsonHint string

func (h jsonHint) Error() string { return string(h) }

func strictJSON(b []byte, v any) error {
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

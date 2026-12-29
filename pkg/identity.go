package shinkai

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/moeghifar/libgo/pkg/xerr"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/santhosh-tekuri/jsonschema/v6/kind"
)

// identity knows the values of a person: which exist, how they are cleaned, and which can log in.
type identity struct {
	logins []identityLogin
	fields map[string]bool
	doc    *jsonschema.Schema
}

type identityLogin struct {
	Identifier
	value *jsonschema.Schema
}

var (
	identityNameRE    = regexp.MustCompile(`\A[a-z][a-z0-9_]{0,31}\z`)
	identityCountryRE = regexp.MustCompile(`\A[1-9][0-9]{0,2}\z`)
	identityRE        = map[string]*regexp.Regexp{
		"email":    regexp.MustCompile(`\A[a-z0-9!#$%&'*+/=?^_{|}~-]+(\.[a-z0-9!#$%&'*+/=?^_{|}~-]+)*@[a-z0-9-]+(\.[a-z0-9-]+)+\z`),
		"username": regexp.MustCompile(`\A[a-z][a-z0-9._-]{2,31}\z`),
		"phone":    regexp.MustCompile(`\A\+[1-9][0-9]{7,14}\z`),
	}
	identityPhoneSigns = strings.NewReplacer(" ", "", "-", "", "(", "", ")", "", ".", "")
)

type identityNoLoader struct{}

func (identityNoLoader) Load(string) (any, error) {
	return nil, errors.New("$ref to a file or website is not allowed")
}

// identityRegexp refuses a pattern that isn't ^...$ as a whole ("^a|b$" is not):
// JSON Schema would also accept longer text that only contains a match.
func identityRegexp(p string) (jsonschema.Regexp, error) {
	t, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if t.Op != syntax.OpConcat || t.Sub[0].Op != syntax.OpBeginText || t.Sub[len(t.Sub)-1].Op != syntax.OpEndText {
		return nil, errors.New("pattern must be ^...$")
	}
	return regexp.Compile(p)
}

func newIdentity(set IdentitySettings) (*identity, error) {
	bad := func(format string, a ...any) (*identity, error) {
		return nil, fmt.Errorf("identity.schema: "+format, a...)
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(set.Schema))
	if err != nil {
		return bad("not valid JSON")
	}
	root, _ := v.(map[string]any)
	if s, ok := root["$schema"]; ok && s != "https://json-schema.org/draft/2020-12/schema" {
		return bad("only draft 2020-12")
	}
	props, _ := root["properties"].(map[string]any)
	if root["type"] != "object" || root["additionalProperties"] != false || len(props) == 0 {
		return bad(`needs "type": "object", properties and "additionalProperties": false`)
	}
	id := &identity{fields: map[string]bool{}}
	for k := range props {
		if !identityNameRE.MatchString(k) {
			return bad("field %q: use a-z, 0-9 and _, at most 32", k)
		}
		id.fields[k] = true
	}
	if l, ok := root["required"].([]any); ok { // another kind is refused by the compiler
		for _, x := range l {
			if n, _ := x.(string); !id.fields[n] {
				return bad("required field %q is not in properties", x)
			}
		}
	}
	const name = "mem:///identity"
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	c.UseLoader(identityNoLoader{})
	c.UseRegexpEngine(identityRegexp)
	if err := c.AddResource(name, root); err != nil {
		return bad("%w", err)
	}
	if id.doc, err = c.Compile(name); err != nil {
		return bad("%w", err)
	}

	if len(set.Identifiers) == 0 {
		return nil, errors.New("identity.identifiers: at least one is needed")
	}
	for i, f := range set.Identifiers {
		at := fmt.Sprintf("identity.identifiers[%d].", i)
		p, _ := props[f.Field].(map[string]any)
		if p == nil || p["type"] != "string" {
			return nil, fmt.Errorf(`%sfield: %q must be in identity.schema with "type": "string"`, at, f.Field)
		}
		if id.typeOf(f.Field) != "" {
			return nil, fmt.Errorf("%sfield: %q is there twice", at, f.Field)
		}
		if f.Type != "text" && identityRE[f.Type] == nil {
			return nil, fmt.Errorf("%stype: must be email, phone, username or text", at)
		}
		if f.Country != "" && (f.Type != "phone" || !identityCountryRE.MatchString(f.Country)) {
			return nil, fmt.Errorf("%scountry: only for a phone, digits without + such as 62", at)
		}
		s, err := c.Compile(name + "#/properties/" + f.Field)
		if err != nil {
			return bad("%w", err)
		}
		if _, ok := p["pattern"].(string); f.Type == "text" && (!ok || s.Validate("") == nil) {
			return nil, fmt.Errorf("%stype: text needs a pattern in the schema that refuses empty text", at)
		}
		id.logins = append(id.logins, identityLogin{f, s})
	}
	return id, nil
}

func (f *identityLogin) clean(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || len(v) > 254 || !utf8.ValidString(v) {
		return "", false
	}
	// before ToLower: it turns some other letters, such as the Kelvin sign, into ASCII
	if f.Type != "text" && strings.ContainsFunc(v, func(r rune) bool { return r >= utf8.RuneSelf }) {
		return "", false
	}
	switch f.Type {
	case "email", "username":
		v = strings.ToLower(v)
	case "phone":
		v = identityPhoneSigns.Replace(v)
		if strings.HasPrefix(v, "00") {
			v = "+" + v[2:]
		}
		if f.Country != "" && strings.HasPrefix(v, "0") {
			v = "+" + f.Country + v[1:]
		} else if f.Country != "" && strings.HasPrefix(v, f.Country) {
			v = "+" + v
		}
	}
	if f.Type == "email" && strings.IndexByte(v, '@') > 64 {
		return "", false
	}
	if re := identityRE[f.Type]; re != nil && !re.MatchString(v) || f.value.Validate(v) != nil {
		return "", false
	}
	return v, true
}

// resolve finds the login field a typed value fits, and its clean form.
func (id *identity) resolve(typed string) (field, clean string, ok bool) {
	for i := range id.logins {
		if c, ok := id.logins[i].clean(typed); ok {
			return id.logins[i].Field, c, true
		}
	}
	return "", "", false
}

func (id *identity) login(field string) *identityLogin {
	if i := slices.IndexFunc(id.logins, func(f identityLogin) bool { return f.Field == field }); i >= 0 {
		return &id.logins[i]
	}
	return nil
}

// typeOf is email, phone, username, text; "" = not a login field.
func (id *identity) typeOf(field string) string {
	if f := id.login(field); f != nil {
		return f.Type
	}
	return ""
}

// merge applies change (null removes) to stored and returns the whole new document, cleaned and checked.
// The error is *xerr.Error CodeAccountInvalid with a pointer, never a value.
func (id *identity) merge(stored, change map[string]any) (map[string]any, error) {
	next := maps.Clone(stored)
	if next == nil {
		next = map[string]any{}
	}
	for _, k := range slices.Sorted(maps.Keys(change)) {
		v := change[k]
		if !id.fields[k] {
			return nil, identityError("unknown field", k)
		}
		if v == nil {
			delete(next, k)
			continue
		}
		if f := id.login(k); f != nil {
			s, _ := v.(string)
			c, ok := f.clean(s)
			if !ok {
				return nil, identityError("not valid", k)
			}
			for _, form := range []string{s, c} { // login must find both forms under this field
				if n, _, _ := id.resolve(form); n != k {
					return nil, identityError("looks like another login field", k)
				}
			}
			next[k] = c
			continue
		}
		// What the app gives becomes plain JSON values: the check knows only those, and nothing is shared.
		// ponytail: numbers become float64, exact up to 2^53; use text for longer ones
		b, err := json.Marshal(v) // v2, because v1 repairs invalid UTF-8 silently
		if err != nil {
			return nil, identityError("not a JSON value", k)
		}
		var plain any
		if strictJSON(b, &plain) != nil {
			return nil, identityError("not a JSON value", k)
		}
		if plain == nil {
			delete(next, k)
			continue
		}
		next[k] = plain
	}
	check := maps.Clone(next) // fields that left the schema are kept, not checked
	maps.DeleteFunc(check, func(k string, _ any) bool { return !id.fields[k] })
	if err := id.doc.Validate(check); err != nil {
		var ve *jsonschema.ValidationError
		if !errors.As(err, &ve) {
			return nil, identityError("not valid")
		}
		for len(ve.Causes) > 0 {
			ve = ve.Causes[0]
		}
		if r, ok := ve.ErrorKind.(*kind.Required); ok && len(r.Missing) > 0 {
			return nil, identityError("missing", append(slices.Clone(ve.InstanceLocation), r.Missing[0])...)
		}
		return nil, identityError("not valid", ve.InstanceLocation...) // ve itself would show the value
	}
	return next, nil
}

func identityError(reason string, path ...string) *xerr.Error {
	e := fail(CodeAccountInvalid, errors.New(reason))
	p := ""
	for _, s := range path {
		p += "/" + strings.NewReplacer("~", "~0", "/", "~1").Replace(s)
	}
	e.Source = &xerr.ErrorSource{Pointer: p}
	return e
}

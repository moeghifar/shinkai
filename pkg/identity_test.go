package shinkai

import (
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moeghifar/libgo/pkg/xerr"
)

func testIdentity(t testing.TB) *identity {
	id, err := newIdentity(IdentitySettings{
		Identifiers: []Identifier{{"nik", "text", ""}, {"email", "email", ""}, {"phone", "phone", "62"}, {"username", "username", ""}},
		Schema: json.RawMessage(`{"type":"object","additionalProperties":false,"required":["email"],"properties":{
			"email":{"type":"string"},"phone":{"type":"string"},"username":{"type":"string"},"nik":{"type":"string","pattern":"^[1-9][0-9]{15}$"},
			"name":{"type":"string","maxLength":10},"age":{"type":"integer"},"tags":{"type":"array","items":{"type":"string"}},
			"address":{"type":"object","additionalProperties":false,"required":["city"],"properties":{"city":{"type":"string"},"postcode":{"type":"string","pattern":"^[0-9]{5}$"}}}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestResolve(t *testing.T) {
	id := testIdentity(t)
	for in, want := range map[string]string{
		" Budi@Example.COM ": "email budi@example.com", "0812-3456-7890": "phone +6281234567890", "6281234567890": "phone +6281234567890", "0062812-34567890": "phone +6281234567890", "006591234567": "phone +6591234567", "a.b@example.com": "email a.b@example.com",
		"+62 812 3456 7890": "phone +6281234567890", "+1 (202) 555-0100": "phone +12025550100", "3273015708900001": "nik 3273015708900001",
		"Budi.S": "username budi.s", "": "", "x": "", "a@b": "", "\u212Aevin@example.com": "", "b\u00fcdi@example.com": "", "a@example.com\nb": "",
		"a@example.com\x00": "", "budi\xff": "", strings.Repeat("a", 64) + "@" + strings.Repeat("b", 190) + ".com": "",
	} {
		f, v, ok := id.resolve(in)
		if got := strings.TrimSpace(f + " " + v); got != want || ok != (want != "") {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if id.typeOf("nik") != "text" || id.typeOf("phone") != "phone" || id.typeOf("name") != "" {
		t.Error("typeOf")
	}
}

func TestBadIdentity(t *testing.T) {
	a := []Identifier{{"a", "text", ""}}
	props := func(p string) string {
		return `{"type":"object","additionalProperties":false,"properties":{` + p + `}}`
	}
	const good = `"a":{"type":"string","pattern":"^[0-9]{4}$"}`
	if _, err := newIdentity(IdentitySettings{a, json.RawMessage(props(good))}); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "x.json") // a schema that would work if it were read
	if err := os.WriteFile(file, []byte(`{"type":"string"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		ids          []Identifier
		schema, want string
	}{
		"not anchored":      {a, props(`"a":{"type":"string","pattern":"[0-9]{4}"}`), "identity.schema"},
		"half anchored":     {a, props(`"a":{"type":"string","pattern":"^a|b$"}`), "identity.schema"},
		"open end":          {a, props(`"a":{"type":"string","pattern":"^[0-9]{4}"}`), "identity.schema"},
		"multi line":        {a, props(`"a":{"type":"string","pattern":"(?m)^a$"}`), "identity.schema"},
		"deep not anchored": {a, props(good + `,"b":{"type":"object","properties":{"c":{"type":"string","pattern":"x"}}}`), "identity.schema"},
		"broken pattern":    {a, props(`"a":{"type":"string","pattern":"^($"}`), "identity.schema"},
		"empty text":        {a, props(`"a":{"type":"string","pattern":"^[0-9]*$"}`), "identity.identifiers[0].type"},
		"no pattern":        {a, props(`"a":{"type":"string"}`), "identity.identifiers[0].type"},
		"website ref":       {a, props(good + `,"b":{"$ref":"https://example.com/x.json"}`), "identity.schema"},
		"file ref":          {a, props(good + `,"b":{"$ref":"file://` + file + `"}`), "identity.schema"},
		"wrong type word":   {a, props(good + `,"b":{"type":"strin"}`), "identity.schema"},
		"open schema":       {a, `{"type":"object","properties":{` + good + `}}`, "identity.schema"},
		"required unknown":  {a, `{"type":"object","additionalProperties":false,"required":["z"],"properties":{` + good + `}}`, "identity.schema"},
		"required no list":  {a, `{"type":"object","additionalProperties":false,"required":"a","properties":{` + good + `}}`, "identity.schema"},
		"bad name":          {a, props(good + `,"A b":{"type":"string"}`), "identity.schema"},
		"old draft":         {a, `{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","additionalProperties":false,"properties":{` + good + `}}`, "identity.schema"},
		"no schema":         {a, ``, "identity.schema"},
		"list":              {a, `[]`, "identity.schema"},
		"no identifier":     {nil, props(good), "identity.identifiers"},
		"number":            {a, props(`"a":{"type":"integer"}`), "identity.identifiers[0].field"},
		"absent":            {a, props(`"b":{"type":"string"}`), "identity.identifiers[0].field"},
		"twice":             {[]Identifier{a[0], a[0]}, props(good), "identity.identifiers[1].field"},
		"unknown type":      {[]Identifier{{"a", "fax", ""}}, props(good), "identity.identifiers[0].type"},
		"country":           {[]Identifier{{"a", "phone", "+62"}}, props(good), "identity.identifiers[0].country"},
		"country of text":   {[]Identifier{{"a", "text", "62"}}, props(good), "identity.identifiers[0].country"},
	} {
		if _, err := newIdentity(IdentitySettings{c.ids, json.RawMessage(c.schema)}); err == nil || !strings.HasPrefix(err.Error(), c.want+":") {
			t.Errorf("%s: got %v, want %s", name, err, c.want)
		}
	}
}

func TestMerge(t *testing.T) {
	id := testIdentity(t)
	for _, c := range []struct {
		change map[string]any
		want   string
	}{
		{nil, "ok"},
		{map[string]any{"nik": "3273015708900001"}, "ok"},
		{map[string]any{"nik": "SECRET"}, "/nik"},
		{map[string]any{"nik": 3273015708900001}, "/nik"},
		{map[string]any{"unknown": "SECRET"}, "/unknown"},
		{map[string]any{"a/b~c": 1}, "/a~1b~0c"},
		{map[string]any{"fax": "SECRET"}, "/fax"},
		{map[string]any{"name": "SECRET SECRET"}, "/name"},
		{map[string]any{"name": "bad\xffSECRET"}, "/name"},
		{map[string]any{"name": func() {}}, "/name"},
		{map[string]any{"name": (*string)(nil)}, "ok"},
		{map[string]any{"age": 7}, "ok"},
		{map[string]any{"age": json.Number("7")}, "ok"},
		{map[string]any{"age": 7.5}, "/age"},
		{map[string]any{"tags": []string{"a", "b"}}, "ok"},
		{map[string]any{"tags": []any{"a", 5}}, "/tags/1"},
		{map[string]any{"address": map[string]string{"city": "Bandung", "postcode": "40111"}}, "ok"},
		{map[string]any{"address": map[string]any{"postcode": "40111"}}, "/address/city"},
		{map[string]any{"address": map[string]any{"city": "B", "postcode": "SECRET"}}, "/address/postcode"},
		{map[string]any{"address": map[string]any{"city": "B", "x": 1}}, "/address"},
		{map[string]any{"phone": nil}, "ok"},
		{map[string]any{"email": nil}, "/email"}, // required
		{map[string]any{"phone": "SECRET"}, "/phone"},
		{map[string]any{"username": "0812-3456-7890"}, "/username"}, // login would read it as a phone
	} {
		stored := map[string]any{"email": "a@example.com", "phone": "+6281234567890", "fax": "old field"}
		next, err := id.merge(stored, c.change)
		got := "ok"
		if err != nil {
			var e *xerr.Error
			if !errors.As(err, &e) || e.Code != CodeAccountInvalid || e.Source == nil {
				t.Fatalf("%v: %v", c.change, err)
			}
			got = e.Source.Pointer
			if strings.Contains(err.Error(), "SECRET") {
				t.Errorf("%s: the error shows the value: %v", c.want, err)
			}
		} else if next["fax"] != "old field" {
			t.Error("lost a field that left the schema")
		}
		if got != c.want {
			t.Errorf("%v: got %s, want %s", c.change, got, c.want)
		}
		if len(stored) != 3 {
			t.Error("stored was changed")
		}
	}
	if n, err := id.merge(nil, map[string]any{"email": " Budi@Example.com", "phone": "0812 3456 7890"}); err != nil || n["email"] != "budi@example.com" || n["phone"] != "+6281234567890" {
		t.Error(n, err)
	}
	if _, err := id.merge(nil, map[string]any{"name": "Budi"}); err == nil {
		t.Error("created without the required email")
	}
}

// Whatever merge saves, login must find under the same field.
func TestMergeResolveRandom(t *testing.T) {
	id := testIdentity(t)
	parts := []string{"0", "8", "62", "+", "1", "3273015708900001", "@", "a", "b.c", " ", "-", ".", "É", "\u212A", "\n", "budi", "example.com", "19900817"}
	saved := map[string]int{}
	for range 100_000 {
		s := ""
		for range 1 + rand.IntN(7) {
			s += parts[rand.IntN(len(parts))]
		}
		for _, f := range id.logins {
			change := map[string]any{"email": "a@example.com"}
			change[f.Field] = s
			n, err := id.merge(nil, change)
			if err != nil {
				continue
			}
			saved[f.Field]++
			for _, form := range []string{s, n[f.Field].(string)} {
				if g, v, _ := id.resolve(form); g != f.Field || v != n[f.Field] {
					t.Fatalf("%q saved as %s, login reads %s", s, f.Field, g)
				}
			}
		}
	}
	if len(saved) != 4 {
		t.Error("not every field was tried:", saved)
	}
}

// Two login fields can accept the same text. A value that login would read as the other field is refused.
func TestMergeOtherField(t *testing.T) {
	id, err := newIdentity(IdentitySettings{
		Identifiers: []Identifier{{"username", "username", ""}, {"member", "text", ""}},
		Schema:      json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"username":{"type":"string"},"member":{"type":"string","pattern":"^[a-z0-9]{4,8}$"}}}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := id.merge(nil, map[string]any{"member": "1234"}); err != nil {
		t.Error(err)
	}
	if _, err := id.merge(nil, map[string]any{"member": "budi"}); err == nil {
		t.Error("a member number that is read as a username was saved")
	}
}

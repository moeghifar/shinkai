package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// contract checks every answer of the run against .docs/openapi.yaml, and notes which parts of it were seen.
type contract struct {
	paths   map[string]any
	schemas map[string]*jsonschema.Schema
	doc     map[string]any

	mu         sync.Mutex
	requests   int            // bodies that matched the request schema
	answers    int            // answers that were checked
	seen       map[string]int // "POST /login 202"
	codes      map[string]int
	violations map[string]int // text → how often
}

func loadContract(file string) (*contract, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	v, err := parseYAML(string(b))
	if err != nil {
		return nil, err
	}
	if b, err = json.Marshal(v); err != nil {
		return nil, err
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	comp := jsonschema.NewCompiler()
	comp.AssertFormat()
	if err := comp.AddResource("file:///openapi.json", doc); err != nil {
		return nil, err
	}
	root := doc.(map[string]any)
	k := &contract{doc: root, paths: root["paths"].(map[string]any), schemas: map[string]*jsonschema.Schema{},
		seen: map[string]int{}, codes: map[string]int{}, violations: map[string]int{}}
	for name := range root["components"].(map[string]any)["schemas"].(map[string]any) {
		ref := "#/components/schemas/" + name
		if k.schemas[ref], err = comp.Compile("file:///openapi.json" + ref); err != nil {
			return nil, err
		}
	}
	return k, nil
}

func dig(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func (k *contract) bad(where, format string, a ...any) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.violations[where+": "+fmt.Sprintf(format, a...)]++
}

func (k *contract) valid(ref string, body []byte) error {
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		return err
	}
	s := k.schemas[ref]
	if s == nil {
		return fmt.Errorf("no schema %q", ref)
	}
	return s.Validate(v)
}

// request: a body that is meant to be valid also matches the contract.
func (k *contract) request(path string, body []byte) {
	ref, _ := dig(k.paths, path, "post", "requestBody", "content", "application/json", "schema", "$ref").(string)
	if err := k.valid(ref, body); err != nil {
		k.bad("request POST "+path, "%s", redactValues(err.Error()))
	}
	k.mu.Lock()
	k.requests++
	k.mu.Unlock()
}

var quoted = regexp.MustCompile(`'[^']{16,}'`)

func redactValues(s string) string {
	return strings.Join(strings.Fields(quoted.ReplaceAllString(s, "'…'")), " ")
}

func (k *contract) answer(method, path string, web bool, status int, h http.Header, body []byte) {
	at := fmt.Sprintf("%s %s %d", method, path, status)
	k.mu.Lock()
	k.answers++
	k.seen[at]++
	k.mu.Unlock()
	res, _ := dig(k.paths, path, strings.ToLower(method), "responses", strconv.Itoa(status)).(map[string]any)
	if res == nil {
		k.bad(at, "this status is not in the contract")
		return
	}
	for name, want := range map[string]string{"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
		"Cross-Origin-Resource-Policy": "same-origin", "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"} {
		if got := h.Values(name); len(got) != 1 || got[0] != want {
			k.bad(at, "header %s is %q", name, got)
		}
	}
	content, _ := res["content"].(map[string]any)
	if content == nil {
		if len(body) > 0 {
			k.bad(at, "has a body, the contract has none")
		}
		if gone := slices.Equal(h.Values("Set-Cookie"), clearedCookies); strings.HasPrefix(path, "/logout") && web != gone || !gone && len(h.Values("Set-Cookie")) > 0 {
			k.bad(at, "a logout removes both cookies for web, and nothing else sets one: %q", h.Values("Set-Cookie"))
		}
		return
	}
	kind := h.Get("Content-Type")
	ref, _ := dig(content, kind, "schema", "$ref").(string)
	if ref == "" {
		k.bad(at, "content type is %q", kind)
		return
	}
	if err := k.valid(ref, body); err != nil {
		k.bad(at, "%s", redactValues(err.Error()))
		return
	}
	cookies := h.Values("Set-Cookie")
	if status == 200 && path != "/login/options" && path != "/session" {
		var in struct {
			Type   string `json:"device_type"`
			Access string `json:"access_token"`
			Fresh  string `json:"refresh_token"`
		}
		_ = json.Unmarshal(body, &in)
		switch {
		case web != (in.Type == "web"):
			k.bad(at, "device_type %q for the other kind of client", in.Type)
		case web && (in.Access != "" || in.Fresh != "" || !goodCookies(cookies)):
			k.bad(at, "web: tokens in the body, or wrong cookies")
		case !web && (in.Access == "" || in.Fresh == "" || len(cookies) > 0):
			k.bad(at, "mobile: tokens are missing in the body, or there is a cookie")
		}
	} else if len(cookies) > 0 {
		k.bad(at, "sets a cookie")
	}
	if status < 400 {
		return
	}
	var e errorDoc
	_ = json.Unmarshal(body, &e)
	if e.Errors[0].Status != strconv.Itoa(status) {
		k.bad(at, "status in the body is %s", e.Errors[0].Status)
	}
	want := []string(nil)
	if n := e.Errors[0].Meta.RetryAfter; n > 0 {
		want = []string{strconv.Itoa(n)}
	}
	if got := h.Values("Retry-After"); !slices.Equal(got, want) {
		k.bad(at, "Retry-After is %q, meta.retry_after gives %q", got, want)
	}
	k.mu.Lock()
	k.codes[e.Errors[0].Code]++
	k.mu.Unlock()
}

var cookieRE = regexp.MustCompile(`^(__Host-shinkai|__Host-shinkai-refresh)=[A-Za-z0-9_-]{43}; Max-Age=[1-9][0-9]*; Path=/; HttpOnly; Secure; SameSite=(Lax|Strict)$`)

var clearedCookies = []string{"__Host-shinkai=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Lax",
	"__Host-shinkai-refresh=; Max-Age=0; Path=/; HttpOnly; Secure; SameSite=Strict"}

func goodCookies(l []string) bool {
	if len(l) != 2 {
		return false
	}
	a, b := cookieRE.FindStringSubmatch(l[0]), cookieRE.FindStringSubmatch(l[1])
	return a != nil && b != nil && a[1] == "__Host-shinkai" && a[2] == "Lax" && b[1] == "__Host-shinkai-refresh" && b[2] == "Strict"
}

// unused lists the answers and error codes of the contract that the run never saw.
func (k *contract) unused() (answers, codes []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	for path, p := range k.paths {
		for method, op := range p.(map[string]any) {
			responses, _ := dig(op, "responses").(map[string]any)
			for status := range responses {
				if at := strings.ToUpper(method) + " " + path + " " + status; k.seen[at] == 0 {
					answers = append(answers, at)
				}
			}
		}
	}
	for _, c := range dig(k.doc, "components", "schemas", "ErrorCode", "enum").([]any) {
		if k.codes[c.(string)] == 0 {
			codes = append(codes, c.(string))
		}
	}
	slices.Sort(answers)
	slices.Sort(codes)
	return answers, codes
}

func (k *contract) problems() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []string
	for _, v := range slices.Sorted(maps.Keys(k.violations)) {
		out = append(out, fmt.Sprintf("%s (%d times)", v, k.violations[v]))
	}
	return out
}

// parseYAML reads the part of YAML that openapi.yaml uses: blocks, | texts, quoted and plain values on one line.
// ponytail: not a YAML parser. go.mod has none, and anything it doesn't know is an error or fails the schemas.
func parseYAML(text string) (any, error) {
	p := &yamlLines{}
	for _, l := range strings.Split(text, "\n") {
		s := strings.TrimLeft(l, " ")
		p.lines = append(p.lines, yamlLine{len(l) - len(s), strings.TrimRight(s, " ")})
	}
	p.blank()
	v := p.block(0)
	p.blank()
	if p.err == nil && p.i < len(p.lines) {
		p.err = fmt.Errorf("yaml: line %d doesn't fit", p.i+1)
	}
	return v, p.err
}

type yamlLine struct {
	indent int
	s      string
}

type yamlLines struct {
	lines []yamlLine
	i     int
	err   error
}

func (p *yamlLines) blank() {
	for p.i < len(p.lines) && p.lines[p.i].s == "" {
		p.i++
	}
}

func (p *yamlLines) at(indent int) (string, bool) {
	p.blank()
	if p.err != nil || p.i >= len(p.lines) || p.lines[p.i].indent != indent {
		return "", false
	}
	return p.lines[p.i].s, true
}

var yamlKey = regexp.MustCompile(`^("[^"]*"|'[^']*'|[^\s'"\[{-][^:]*|\$ref):(?: +(.*))?$`)

func (p *yamlLines) block(indent int) any {
	if s, _ := p.at(indent); strings.HasPrefix(s, "- ") {
		list := []any{}
		for {
			s, ok := p.at(indent)
			if !ok || !strings.HasPrefix(s, "- ") {
				return list
			}
			if s = s[2:]; yamlKey.MatchString(s) {
				p.lines[p.i] = yamlLine{indent + 2, s}
				list = append(list, p.block(indent+2))
				continue
			}
			p.i++
			list = append(list, p.scalar(s))
		}
	}
	m := map[string]any{}
	for {
		s, ok := p.at(indent)
		if !ok || strings.HasPrefix(s, "- ") {
			return m
		}
		k := yamlKey.FindStringSubmatch(s)
		if k == nil {
			p.err = fmt.Errorf("yaml: line %d can't be read", p.i+1)
			return nil
		}
		key := fmt.Sprint(p.scalar(k[1]))
		if strings.Trim(k[1], "0123456789") == "" {
			key = k[1]
		}
		p.i++
		switch k[2] {
		case "":
			p.blank()
			if p.i >= len(p.lines) {
				return m
			}
			if n := p.lines[p.i]; n.indent > indent || n.indent == indent && strings.HasPrefix(n.s, "- ") {
				m[key] = p.block(n.indent)
			} else {
				m[key] = nil
			}
		case "|":
			var text []string
			for ; p.i < len(p.lines) && (p.lines[p.i].s == "" || p.lines[p.i].indent > indent); p.i++ {
				text = append(text, p.lines[p.i].s)
			}
			m[key] = strings.TrimRight(strings.Join(text, "\n"), "\n") + "\n"
		default:
			m[key] = p.scalar(k[2])
		}
	}
}

func (p *yamlLines) scalar(s string) any {
	switch {
	case s == "[]":
		return []any{}
	case s == "{}":
		return map[string]any{}
	case s == "true" || s == "false":
		return s == "true"
	case s[0] == '"':
		v, err := strconv.Unquote(s)
		if err != nil {
			p.err = err
		}
		return v
	case s[0] == '\'':
		if len(s) < 2 || s[len(s)-1] != '\'' {
			p.err = fmt.Errorf("yaml: line %d has an open quote", p.i+1)
			return nil
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	case strings.ContainsRune("[{&*!>|%@`", rune(s[0])):
		p.err = fmt.Errorf("yaml: line %d uses something this reader doesn't know", p.i+1)
		return nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return s
}

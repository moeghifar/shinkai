package shinkai

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const apiAnswerMax = 64 << 10 // bytes of an answer that are read at all

// apiSender works with any provider that takes a message as a JSON POST.
type apiSender struct {
	url     string
	headers http.Header
	body    map[string]any
	timeout time.Duration
	client  *http.Client
}

var (
	envName     = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)
	headerName  = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	placeholder = regexp.MustCompile(`\{\{[^{}]*\}\}`)
)

func newAPISender(set APISettings, getenv func(string) string) (*apiSender, error) {
	if set.Type != "api" {
		return nil, errors.New("type must be api")
	}
	u, err := url.Parse(set.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("url must be a plain https address") // without the url: it could hold a key
	}
	if set.SendTimeout <= 0 {
		return nil, errors.New("send_timeout must be positive")
	}
	a := &apiSender{url: set.URL, headers: http.Header{}, body: set.Body, timeout: set.SendTimeout.D()}
	for name, v := range set.Headers {
		if !headerName.MatchString(name) {
			return nil, fmt.Errorf("the header name %q is not possible", name)
		}
		if strings.Contains(envName.ReplaceAllString(v, ""), "${") {
			return nil, fmt.Errorf("the header %s has a variable that can't be read, write ${NAME}", name)
		}
		var missing error
		v = envName.ReplaceAllStringFunc(v, func(s string) string {
			env := s[2 : len(s)-1]
			x := getenv(env)
			if x == "" {
				missing = fmt.Errorf("the environment variable %s is empty", env)
			}
			return x
		})
		if missing != nil {
			return nil, missing
		}
		if strings.ContainsFunc(v, func(r rune) bool { return r < ' ' || r > '~' }) {
			return nil, fmt.Errorf("the header %s has a line break or another sign that is not possible", name)
		}
		a.headers.Set(name, v)
	}

	// every placeholder must be known, and a message without receiver or code is useless
	seen := map[string]bool{}
	fillStrings(set.Body, func(s string) string {
		for _, p := range placeholder.FindAllString(s, -1) {
			seen[p] = true
		}
		return s
	})
	if !seen["{{to}}"] || !seen["{{code}}"] && !seen["{{text}}"] {
		return nil, errors.New("body needs {{to}}, and {{code}} or {{text}}")
	}
	for p := range seen {
		switch p {
		case "{{to}}", "{{subject}}", "{{text}}", "{{html}}", "{{code}}", "{{id}}", "{{locale}}":
		default:
			return nil, fmt.Errorf("body has the unknown placeholder %s", p)
		}
	}

	a.client = &http.Client{
		// a redirect would carry the code and the key somewhere else
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{ForceAttemptHTTP2: true, MaxResponseHeaderBytes: apiAnswerMax,
			IdleConnTimeout: 90 * time.Second},
	}
	return a, nil
}

// fillStrings copies decoded JSON and changes only the string values, so a value can never change the JSON around it.
func fillStrings(v any, f func(string) string) any {
	switch x := v.(type) {
	case string:
		return f(x)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = fillStrings(x[i], f)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k := range x {
			out[k] = fillStrings(x[k], f)
		}
		return out
	}
	return v
}

func (a *apiSender) Send(ctx context.Context, m Message) error {
	invalid := Permanent{&sendError{at: "api", kind: "invalid"}}
	if m.To == "" || strings.ContainsAny(m.To+m.ID, "\r\n") {
		return invalid
	}
	r := strings.NewReplacer("{{to}}", m.To, "{{subject}}", m.Subject, "{{text}}", m.Text, "{{html}}", m.HTML,
		"{{code}}", string(m.Code), "{{id}}", m.ID, "{{locale}}", m.Locale)
	body, err := json.Marshal(fillStrings(a.body, r.Replace))
	if err != nil {
		return invalid
	}
	ctx, cancel := context.WithTimeout(ctx, a.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.url, bytes.NewReader(body))
	if err != nil {
		return invalid
	}
	req.Header = a.headers.Clone()
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Idempotency-Key", m.ID)
	res, err := a.client.Do(req)
	if err != nil {
		return netError("api", err)
	}
	defer res.Body.Close()
	if res.StatusCode/100 == 2 {
		io.CopyN(io.Discard, res.Body, apiAnswerMax) // only so that the connection can be used again
		return nil
	}
	e := &sendError{at: "api", kind: "refused", status: res.StatusCode}
	if res.StatusCode == http.StatusRequestTimeout || res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500 {
		return e
	}
	return Permanent{e}
}

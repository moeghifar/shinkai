package shinkai

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	html "html/template"
	"io/fs"
	"os"
	"slices"
	"strings"
	text "text/template"
	"time"
)

//go:embed templates
var builtinTemplates embed.FS

var (
	codePurposes = []string{"login", "confirm", "verify"}
	noticeNames  = []string{"mfa_added", "pin_added", "oidc_linked", "recovery_code_used", "step_blocked", "new_device"}
)

// codeData is what a template of a code can show.
type codeData struct {
	Service, Locale, Code string
	Minutes               int
}

// noticeData is what a template of a notice can show. It has no code, so a template that wants one is refused.
type noticeData struct {
	Service, Locale string
	Detail          string // a fixed word: mfa_authenticator, web, oidc:google; may be empty
	Time            string // of the first event
	Events          int
	Help            string
}

// Provider is google for oidc:google, else empty.
func (d noticeData) Provider() string {
	p, ok := strings.CutPrefix(d.Detail, "oidc:")
	if !ok {
		return ""
	}
	return p
}

type messageTemplate struct {
	subject, text, sms *text.Template // sms only for codes
	html               *html.Template
}

type templates struct{ m map[string]messageTemplate } // "login/en"

// loadTemplates reads every template and fills it once, so a mistake stops the start and not a login.
func loadTemplates(set *Settings) (*templates, error) {
	if !slices.Contains(set.I18n.Locales, set.I18n.Default) {
		return nil, errors.New("shinkai: i18n.default is not in i18n.locales")
	}
	var own fs.FS
	if dir := set.Delivery.TemplatesDir; dir != "" {
		if st, err := os.Stat(dir); err != nil || !st.IsDir() {
			return nil, errors.New("shinkai: delivery.templates_dir is not a folder")
		}
		own = os.DirFS(dir)
	}
	read := func(name string) (string, error) {
		b, err := []byte(nil), fs.ErrNotExist
		if own != nil {
			b, err = fs.ReadFile(own, name)
		}
		if errors.Is(err, fs.ErrNotExist) {
			b, err = builtinTemplates.ReadFile("templates/" + name)
		}
		if err != nil {
			return "", fmt.Errorf("shinkai: template %s: %w", name, err)
		}
		return string(b), nil
	}
	layout, err := read("layout.html")
	if err != nil {
		return nil, err
	}

	load := func(base string, code bool) (t messageTemplate, err error) {
		parse := func(ext string) *text.Template {
			s, e := read(base + ext)
			if e != nil {
				err = errors.Join(err, e)
				return nil
			}
			x, e := text.New(base + ext).Parse(strings.TrimSpace(s))
			err = errors.Join(err, e)
			return x
		}
		t.subject, t.text = parse(".subject.txt"), parse(".txt")
		if code {
			t.sms = parse(".sms.txt")
		}
		s, e := read(base + ".html")
		if e != nil {
			return t, errors.Join(err, e)
		}
		h, e := html.New("layout.html").Parse(layout)
		if e == nil {
			t.html, e = h.New(base + ".html").Parse(s)
		}
		return t, errors.Join(err, e)
	}

	t := &templates{m: map[string]messageTemplate{}}
	for _, l := range set.I18n.Locales {
		for _, p := range codePurposes {
			base := p + "/" + l
			if t.m[base], err = load(base, true); err != nil {
				return nil, err
			}
			const sample = "918273"
			for _, ch := range []string{"email", "sms"} {
				msg, err := t.code(p, l, ch, codeData{Service: set.ServiceName, Locale: l, Code: sample, Minutes: 10})
				if err != nil {
					return nil, fmt.Errorf("shinkai: %w", err)
				}
				if !strings.Contains(msg.Text, sample) || ch == "email" && !strings.Contains(msg.HTML, sample) {
					return nil, fmt.Errorf("shinkai: template %s: the message for %s has no code", base, ch)
				}
			}
		}
		for _, n := range noticeNames {
			base := n + "/" + l
			if t.m[base], err = load(base, false); err != nil {
				return nil, err
			}
			for _, detail := range []string{"", MethodAuthenticator, MethodPasskey, MethodDeviceLock, MethodRecoveryCode, MethodPIN, "web", "mobile", "oidc:example"} {
				for i, help := range []string{"", "https://example.com/help"} { // both branches of Events and Help
					if _, err := t.notice(n, l, noticeData{Service: set.ServiceName, Locale: l, Detail: detail,
						Time: noticeTime(time.Unix(0, 0)), Events: 1 + i, Help: help}); err != nil {
						return nil, fmt.Errorf("shinkai: %w", err)
					}
				}
			}
		}
	}
	return t, nil
}

func (t *templates) code(purpose, locale, channel string, d codeData) (Message, error) {
	return t.render(purpose, locale, channel != "email", d)
}

func (t *templates) notice(name, locale string, d noticeData) (Message, error) {
	return t.render(name, locale, false, d)
}

func (t *templates) render(name, locale string, short bool, data any) (Message, error) {
	base, msg := name+"/"+locale, Message{Locale: locale, Purpose: name}
	x, ok := t.m[base]
	if !ok {
		return msg, fmt.Errorf("template %s is missing", base)
	}
	var s, b, h bytes.Buffer
	if short {
		err := x.sms.Execute(&b, data)
		msg.Text = b.String()
		return msg, err
	}
	if err := errors.Join(x.subject.Execute(&s, data), x.text.Execute(&b, data), x.html.Execute(&h, data)); err != nil {
		return msg, err
	}
	msg.Subject, msg.Text, msg.HTML = s.String(), b.String(), h.String()
	if strings.TrimSpace(msg.Subject) == "" || strings.ContainsAny(msg.Subject, "\r\n") {
		return msg, fmt.Errorf("template %s.subject.txt must give exactly one line", base)
	}
	return msg, nil
}

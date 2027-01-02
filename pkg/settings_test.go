package shinkai

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestStrictJSON(t *testing.T) {
	type in struct {
		A string             `json:"a"`
		N int                `json:"n"`
		S struct{ B string } `json:"s"`
		L []struct {
			B string `json:"b"`
		} `json:"l"`
		M map[string]int  `json:"m"`
		R json.RawMessage `json:"r"`
		D Duration        `json:"d"`
	}
	for body, want := range map[string]string{
		`{"a":"x","n":1,"l":[{"b":"y"}],"m":{"k":1},"r":{"z":[1]},"d":"5m"}`: "",
		` {} `:                        "",
		`{"A":"x"}`:                   "A: unknown field",
		`{"x":1}`:                     "x: unknown field",
		`{"l":[{},{"B":"y"}]}`:        "l[1].B: unknown field",
		`{"a":"x","a":"x"}`:           "a: field given twice",
		`{"a":"x","\u0061":"x"}`:      "a: field given twice",
		`{"m":{"k":1,"k":2}}`:         "m.k: field given twice",
		`{"r":{"k":[{"z":1,"z":2}]}}`: "r.k[0].z: field given twice",
		`{} {}`:                       ": not valid JSON at byte 3",
		`{}x`:                         ": not valid JSON at byte 2",
		``:                            ": not valid JSON at byte 0",
		`{"a":"x",}`:                  ": not valid JSON at byte 8",
		"{\"a\":\"\xff\"}":            "a: not valid JSON at byte 6",
		`{"a":"\ud800"}`:              "a: not valid JSON at byte 6",
		"\ufeff{}":                    ": not valid JSON at byte 0",
		`{"n":"hunter2"}`:             "n: wrong kind of value",
		`{"n":1.5}`:                   "n: wrong kind of value",
		`{"d":"hunter2"}`:             "d: not a duration such as 10m",
		`{"d":5}`:                     "d: wrong kind of value",
		`[]`:                          ": wrong kind of value",
	} {
		err, got := strictJSON([]byte(body), &in{}), ""
		if err != nil {
			e := err.(*badJSON)
			got = e.path + ": " + e.reason
			if strings.Contains(err.Error(), "hunter2") {
				t.Errorf("%s: shows the value", body)
			}
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", body, got, want)
		}
	}
	var v in
	if err := strictJSON([]byte(`{"r": {"$ref": "#/x", "n": 12345678901234567890}}`), &v); err != nil || string(v.R) != `{"$ref": "#/x", "n": 12345678901234567890}` {
		t.Errorf("raw part changed: %s %v", v.R, err)
	}
}

// docExample is the complete example of the docs, without the methods that aren't built.
func docExample(t testing.TB) map[string]any {
	md, err := os.ReadFile("../.docs/architecture/configuration.md")
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(md), "## Complete example")
	_, rest, _ = strings.Cut(rest, "```json\n")
	text, _, _ := strings.Cut(rest, "```")
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil {
		t.Fatal(err)
	}
	methods := m["methods"].(map[string]any)
	delete(methods, "oidc")
	delete(methods, "mfa_passkey")
	delete(methods, "mfa_device_lock")
	m["mfa"].(map[string]any)["methods"] = []any{"mfa_authenticator"}
	login := m["login"].(map[string]any)
	login["options"] = login["options"].([]any)[:2]
	return m
}

func jsonBytes(t testing.TB, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t testing.TB, text string) *Settings {
	t.Helper()
	s, err := ParseSettings([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDefaults(t *testing.T) {
	s := parse(t, `{}`)
	if !reflect.DeepEqual(s, DefaultSettings()) {
		t.Error("{} is not DefaultSettings")
	}
	if _, err := s.check(); err != nil {
		t.Error(err)
	}
	if m := s.Methods; m.Password == nil || !reflect.DeepEqual(m, MethodSettings{Password: m.Password}) || len(s.MFA.Methods) > 0 {
		t.Error("more than the password is on")
	}

	// The example shows the default of every method and block it names; only empty blocks are left here.
	full := parse(t, string(jsonBytes(t, docExample(t))))
	if _, err := full.check(); err != nil {
		t.Error("example of the docs:", err)
	}
	s = parse(t, `{"identity":{"identifiers":[{"field":"email","type":"email"},{"field":"phone","type":"phone"}],
		"schema":{"type":"object","additionalProperties":false,"properties":{"email":{"type":"string"},"phone":{"type":"string"}}}},
		"methods":{"identifier_password":{},"email_otp":{},"phone_otp":{},"mfa_authenticator":{},"pin":{}},"delivery":{"email":{},"sms":{},"whatsapp":{}},
		"mfa":{"migration":{"since":"2027-01-15"}}}`)
	full.Methods.Password.Blocklist = nil
	for name, p := range map[string][2]any{
		"methods": {s.Methods, full.Methods}, "mfa": {s.MFA, full.MFA}, "session": {s.Session, full.Session}, "cache": {s.Cache, full.Cache}, "rate_limit": {s.RateLimit, full.RateLimit},
		"queue": {s.Delivery.Queue, full.Delivery.Queue}, "send": {s.Notices.Send, full.Notices.Send}, "i18n": {s.I18n, full.I18n}, "log": {s.Log, full.Log},
		"email": {*s.Delivery.Email, EmailSettings{Type: "smtp", Port: 587, TLS: "starttls", ConnectTimeout: full.Delivery.Email.ConnectTimeout, SendTimeout: full.Delivery.Email.SendTimeout}},
	} {
		if !reflect.DeepEqual(p[0], p[1]) {
			t.Errorf("%s:\n got %s\nwant %s", name, jsonBytes(t, p[0]), jsonBytes(t, p[1]))
		}
	}
}

func TestMergeWithDefaults(t *testing.T) {
	s := parse(t, `{"login":{"options":[{"steps":["email_otp"]}]},"methods":{"email_otp":{"digits":8,"resend_after":["3m"],"throttle":{"final":{"action":"lock"}}},
		"mfa_authenticator":{"algorithms":["sha256"],"default":"sha256"},"identifier_password":{"hash":{"algorithm":"scrypt","ln":18}}},
		"session":{"max_devices":{"web":5}},"notices":{"send":{"new_device":false}},"i18n":{"locales":["en"]}}`)
	o := s.Methods.EmailOTP
	if o.Digits != 8 || o.PerDay != 30 || len(o.ResendAfter) != 1 || o.Throttle.Final.Action != "lock" || len(o.Throttle.Delays) != 2 {
		t.Errorf("email_otp: %s", jsonBytes(t, o))
	}
	if opt := s.Login.Options; len(opt) != 1 || len(opt[0].Steps) != 1 || opt[0].Steps[0] != "email_otp" {
		t.Errorf("options: %v", opt)
	}
	if a := s.Methods.Authenticator.Algorithms; len(a) != 1 || a[0] != "sha256" || len(s.I18n.Locales) != 1 {
		t.Error("a list was merged:", a, s.I18n.Locales)
	}
	if h := s.Methods.Password.Hash; h != (HashSettings{Algorithm: "scrypt", LN: 18, P: 1}) {
		t.Error("hash:", h)
	}
	if s.Session.MaxDevices["web"] != 5 || s.Session.MaxDevices["mobile"] != 1 || s.Notices.Send["new_device"] || !s.Notices.Send["pin_added"] {
		t.Error("maps:", s.Session.MaxDevices, s.Notices.Send)
	}
	if s.Methods.RecoveryCodes == nil || len(s.MFA.Methods) != 1 {
		t.Error("an authenticator comes with mfa.methods and recovery codes")
	}
	if _, err := s.check(); err != nil {
		t.Error(err)
	}
	if DefaultSettings().Session.MaxDevices["web"] != 1 {
		t.Error("the defaults are shared")
	}
	if s := parse(t, `{"methods":{"identifier_password":null,"mfa_authenticator":{}},"mfa":{"methods":[]}}`); s.Methods.Password != nil || len(s.MFA.Methods) != 0 {
		t.Error("null and [] must switch off")
	}
}

// change sets one value of the example; a part of the path that is a number goes into a list.
func change(t *testing.T, m map[string]any, path, value string) {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(value), &v); err != nil {
		t.Fatal(path, err)
	}
	keys := strings.Split(path, ".")
	var at any = m
	for i, k := range keys {
		last := i == len(keys)-1
		switch x := at.(type) {
		case map[string]any:
			if last {
				x[k] = v
			}
			at = x[k]
		case []any:
			if last {
				x[k[0]-'0'] = v
			}
			at = x[k[0]-'0']
		default:
			t.Fatal("no such path:", path)
		}
	}
}

func TestRefused(t *testing.T) {
	const noCodes = `"methods":{"identifier_password":{},"pin":{},"mfa_authenticator":{}},"mfa":{"methods":["mfa_authenticator"]}`
	const phoneID = `"identity":{"identifiers":[{"field":"phone","type":"phone"}],"schema":{"type":"object","additionalProperties":false,"properties":{"phone":{"type":"string"}}}}`
	for _, c := range []struct{ path, value, want string }{ // path "" = a whole file
		{"", `null`, "must be an object"},
		{"", `[]`, "wrong kind"},
		{"x", `1`, "settings: x: unknown field"},
		{"methods.pin.Min_length", `6`, "settings: methods.pin.Min_length: unknown field"},
		{"methods.pin.min_length", `"6"`, "settings: methods.pin.min_length: wrong kind"},
		{"session.access_ttl", `"1 hour"`, "settings: session.access_ttl: not a duration"},
		{"rate_limit.codes_per_ip", `"0/1m"`, "settings: rate_limit.codes_per_ip: not a rate"},
		{"service_name", `""`, "service_name"},
		{"service_name", `"Toko\nBcc: x"`, "service_name"},

		// numbers
		{"cache.session_ttl", `"61s"`, "cache.session_ttl: must be from 0s to 1m0s"},
		{"cache.session_ttl", `"-1s"`, "cache.session_ttl"},
		{"cache.session_max", `0`, "cache.session_max: must be from 1 to 10000000"},
		{"cache.session_max", `10000001`, "cache.session_max"},
		{"cache.session_min", `1`, "settings: cache.session_min: unknown field"},
		{"login.ticket_ttl", `"61m"`, "login.ticket_ttl"},
		{"login.min_answer_time", `"0s"`, "login.min_answer_time"},
		{"methods.identifier_password.min_len", `7`, "methods.identifier_password.min_len"},
		{"methods.identifier_password.max_len", `257`, "methods.identifier_password.max_len"},
		{"methods.identifier_password.max_parallel", `-1`, "methods.identifier_password.max_parallel"},
		{"methods.identifier_password.max_wait", `"1h"`, "methods.identifier_password.max_wait"},
		{"methods.identifier_password.hash.iterations", `599999`, "methods.identifier_password.hash.iterations"},
		{"methods.identifier_password.hash.iterations", `5000001`, "methods.identifier_password.hash.iterations"},
		{"methods.identifier_password.hash", `{"algorithm":"pbkdf2-sha384","iterations":219999}`, "methods.identifier_password.hash.iterations"},
		{"methods.identifier_password.hash", `{"algorithm":"scrypt","ln":16}`, "methods.identifier_password.hash.ln"},
		{"methods.identifier_password.hash", `{"algorithm":"scrypt","ln":19}`, "methods.identifier_password.hash.ln"},
		{"methods.identifier_password.hash", `{"algorithm":"scrypt","p":5}`, "methods.identifier_password.hash.p"},
		{"methods.identifier_password.hash.algorithm", `"md5"`, "methods.identifier_password.hash.algorithm"},
		{"methods.identifier_password.blocklist", `["a",""]`, "methods.identifier_password.blocklist[1]"},
		{"methods.email_otp.digits", `5`, "methods.email_otp.digits"},
		{"methods.email_otp.ttl", `"16m"`, "methods.email_otp.ttl"},
		{"methods.email_otp.tries_per_code", `0`, "methods.email_otp.tries_per_code"},
		{"methods.phone_otp.per_day", `101`, "methods.phone_otp.per_day"},
		{"methods.phone_otp.resend_after", `[]`, "methods.phone_otp.resend_after"},
		{"methods.phone_otp.resend_after", `["2m","70s"]`, "methods.phone_otp.resend_after"},
		{"methods.mfa_authenticator.period", `"5m"`, "methods.mfa_authenticator.period"},
		{"methods.mfa_authenticator.period", `"30500ms"`, "methods.mfa_authenticator.period"},
		{"methods.mfa_authenticator.digits", `4`, "methods.mfa_authenticator.digits"},
		{"methods.mfa_authenticator.skew_steps.back", `3`, "methods.mfa_authenticator.skew_steps.back"},
		{"methods.mfa_authenticator.skew_steps.ahead", `2`, "methods.mfa_authenticator.skew_steps.ahead"},
		{"methods.mfa_authenticator.kind", `"hotp"`, "methods.mfa_authenticator.kind"},
		{"methods.mfa_authenticator.algorithms", `["md5","sha1"]`, "methods.mfa_authenticator.algorithms[0]"},
		{"methods.mfa_authenticator.default", `"md5"`, "methods.mfa_authenticator.default"},
		{"methods.recovery_codes.count", `1`, "methods.recovery_codes.count"},
		{"methods.pin.min_length", `4`, "methods.pin.min_length"},
		{"methods.pin.max_length", `13`, "methods.pin.max_length"},
		{"methods.pin", `{"min_length":8}`, "methods.pin.max_length"},
		{"mfa.migration.grace_days", `91`, "mfa.migration.grace_days"},
		{"mfa.migration.grace_logins", `0`, "mfa.migration.grace_logins"},
		{"mfa.migration.since", `"15.01.2027"`, "mfa.migration.since"},
		{"session.access_ttl", `"25h"`, "session.access_ttl"},
		{"session.max_age", `"721h"`, "session.max_age"},
		{"session.max_age", `"1h"`, ""},
		{"session", `{"access_ttl":"2h","max_age":"1h"}`, "session.access_ttl"},
		{"session.retry_window", `"-1s"`, "session.retry_window"},
		{"session.idle_timeout", `"59m"`, "session.idle_timeout: can't be shorter than session.access_ttl"},
		{"session.idle_timeout", `"721h"`, "session.idle_timeout"},
		{"session.idle_timeout", `"1h"`, ""},
		{"session.max_devices.web", `101`, "session.max_devices.web"},
		{"session.max_devices.tv", `1`, "session.max_devices"},
		{"session.device_clock_skew", `"1h"`, "session.device_clock_skew"},
		{"session.aal2_max_age", `"0s"`, "session.aal2_max_age"},
		{"rate_limit.login_per_ip", `"100001/1m"`, "rate_limit.login_per_ip"},
		{"rate_limit.refresh_per_ip", `"1/25h"`, "rate_limit.refresh_per_ip"},
		{"delivery.queue.workers", `0`, "delivery.queue.workers"},
		{"delivery.queue.max_per_minute", `0`, "delivery.queue.max_per_minute"},
		{"delivery.queue.retry_after", `["0s"]`, "delivery.queue.retry_after[0]"},
		{"notices.repeat_after", `"59s"`, "notices.repeat_after"},
		{"notices.repeat_after", `"24h"`, ""},
		{"notices.per_day", `101`, "notices.per_day"},
		{"notices.ttl", `"47h"`, "notices.ttl"},
		{"notices.ttl", `"169h"`, "notices.ttl"},

		// throttle
		{"methods.pin.throttle.tries_per_delay", `2`, "methods.pin.throttle.tries_per_delay"},
		{"methods.email_otp.throttle.new_logins", `1`, "methods.email_otp.throttle.new_logins"},
		{"methods.email_otp.throttle.delays", `[]`, "methods.email_otp.throttle.delays"},
		{"methods.email_otp.throttle.delays", `["1h","10m"]`, "methods.email_otp.throttle.delays"},
		{"methods.email_otp.throttle.final.action", `"stop"`, "methods.email_otp.throttle.final.action"},
		{"methods.email_otp.throttle.final.wait", `"0s"`, "methods.email_otp.throttle.final.wait"},
		{"methods.email_otp.throttle.reset_after", `"23h"`, "methods.email_otp.throttle.reset_after"},

		// identity
		{"identity.identifiers", `[]`, "identity.identifiers"},
		{"identity.identifiers.1.field", `"x"`, "identity.identifiers[1].field"},
		{"identity.schema.additionalProperties", `true`, "identity.schema"},

		// login options
		{"login.options", `[]`, "login.options"},
		{"login.options.0.steps", `[]`, "login.options[0].steps"},
		{"login.options.1.steps", `["identifier_password"]`, "login.options[1].steps[0]"},
		{"login.options.0.steps", `["pin"]`, "login.options[0].steps[0]"},
		{"login.options.0.steps", `["phone_otp","identifier_password"]`, "login.options[0].steps[1]"},
		{"login.options.0.steps", `["identifier_password","pin","pin"]`, "login.options[0].steps[2]"},
		{"login.options.0.steps", `["mfa_authenticator"]`, "login.options[0].steps[0]"},
		{"login.options.0.steps", `["recovery_code"]`, "login.options[0].steps[0]"},
		{"login.options.0.mfa", `"off"`, "login.options[0].mfa"},
		{"login.options.0.without_email", `"skip"`, "login.options[0].without_email"},
		{"login.options.0.without_email", `"later"`, "login.options[0].without_email"},
		{"methods.pin", `null`, "login.options[0].steps[1]"},
		{"methods.identifier_password", `null`, "login.options[0].steps[0]"},
		{"mfa.mode", `"off"`, "login.options[0].mfa"},
		{"mfa.mode", `"on"`, "mfa.mode"},
		{"mfa.confirm", `"never"`, "mfa.confirm"},
		{"mfa.methods", `[]`, "login.options[0].mfa"},
		{"mfa.methods", `["mfa_authenticator","mfa_authenticator"]`, "mfa.methods[1]"},
		{"mfa.methods", `["pin"]`, "mfa.methods[0]"},
		{"methods.mfa_authenticator", `null`, "mfa.methods[0]"},
		{"", `{"mfa":{"mode":"required"}}`, "login.options[0].mfa"},
		{"", `{"login":{"options":[{"steps":["identifier_password","pin"]}]},` + noCodes + `}`, "mfa.confirm"},
		{"", `{"login":{"options":[{"steps":["identifier_password"],"mfa":"required"}]},` + noCodes + `}`, "mfa.confirm"},
		{"", `{` + noCodes + `}`, ""},

		// not built
		{"methods.mfa_passkey", `{}`, "methods.mfa_passkey: not built yet"},
		{"methods.mfa_device_lock", `{}`, "methods.mfa_device_lock: not built yet"},
		{"methods.oidc", `{"google":{}}`, "methods.oidc: not built yet"},
		{"mfa.methods", `["mfa_passkey"]`, `mfa.methods[0]: "mfa_passkey" is not built yet`},
		{"login.options.0.steps", `["mfa_device_lock"]`, `login.options[0].steps[0]: "mfa_device_lock" is not built yet`},
		{"login.options.0.steps", `["oidc:google"]`, `login.options[0].steps[0]: "oidc:google" is not built yet`},

		// sending
		{"", `{"methods":{"phone_otp":{}}}`, "methods.phone_otp: needs a phone"},
		{"", `{"methods":{"email_otp":{}},` + phoneID + `}`, "methods.email_otp: needs an email"},
		{"methods.phone_otp.channels", `[]`, "methods.phone_otp.channels"},
		{"methods.phone_otp.channels", `["fax"]`, "methods.phone_otp.channels[0]"},
		{"methods.phone_otp.channels", `["sms","sms"]`, "methods.phone_otp.channels[1]"},
		{"methods.email_otp.channels", `["sms"]`, "methods.email_otp.channels"},
		{"methods.email_otp.resend_after", `["64s"]`, "methods.email_otp.resend_after[0]"},
		{"methods.email_otp.resend_after", `["65s"]`, ""},
		{"delivery.sms.send_timeout", `"17s"`, "methods.phone_otp.resend_after[0]"},
		{"delivery.queue", `{"lease":"30s","retry_after":[]}`, ""},
		{"delivery", `{"queue":{"lease":"30s","retry_after":[]},"email":{"from":"a@example.com","host":"h","send_timeout":"30s"}}`, "delivery.queue.lease"},
		{"delivery.email.tls", `"none"`, "delivery.email.tls"},
		{"delivery.email.type", `"sendmail"`, "delivery.email.type"},
		{"delivery.email.port", `0`, "delivery.email.port"},
		{"delivery.email.host", `""`, "delivery.email.host"},
		{"delivery.email.user_env", `""`, "delivery.email.user_env"},
		{"delivery.email.connect_timeout", `"16s"`, "delivery.email.connect_timeout"},
		{"delivery.email.from", `"Tokoku"`, "delivery.email.from"},
		{"delivery.email.from", `"Tokoku <no-reply@example.com>\r\nBcc: x@example.com"`, "delivery.email.from"},
		{"delivery.sms.type", `"smpp"`, "delivery.sms.type"},
		{"delivery.sms.url", `"http://api.example.com/"`, "delivery.sms.url"},
		{"delivery.whatsapp.url", `"https://"`, "delivery.whatsapp.url"},
		{"delivery.whatsapp.url", `"https://user@example.com/"`, "delivery.whatsapp.url"},
		{"delivery.sms.headers", `{"X-A":"b\nc"}`, "delivery.sms.headers"},
		{"notices.send.party", `true`, "notices.send"},
		{"notices.help", `"http://example.com"`, "notices.help"},
		{"notices.help", `"https://example.com/?a=b"`, "notices.help"},
		{"notices.help", `"https://example.com/\n"`, "notices.help"},
		{"notices.help", `"mailto:help@example.com?bcc=x@example.com"`, "notices.help"},
		{"notices.help", `"javascript:alert(1)"`, "notices.help"},
		{"notices.help", `"mailto:help@example.com"`, ""},

		// the rest
		{"i18n.default", `"fr"`, "i18n.default"},
		{"i18n.locales", `["en","id","../x"]`, "i18n.locales[2]"},
		{"messages", `{"fr":{}}`, "messages"},
		{"messages", `{"id":{"NOPE":"x"}}`, "messages"},
		{"messages", `{"id":{"LOGIN-INVALID":""}}`, "messages.id.LOGIN-INVALID"},
		{"trusted_origins", `["https://app.example.com","https://localhost:3000","http://localhost:5173"]`, ""},
		{"public_origin", `"https://id.example.com"`, ""},
		{"public_origin", `"http://id.example.com"`, "public_origin"},
		{"public_origin", `"https://id.example.com/"`, "public_origin"},
		{"trusted_origins", `["http://app.example.com"]`, "trusted_origins[0]"},
		{"trusted_origins", `["https://a.example.com","https://b.example.com/"]`, "trusted_origins[1]"},
		{"trusted_origins", `["*"]`, "trusted_origins[0]"},
		{"trusted_origins", `["null"]`, "trusted_origins[0]"},
		{"trusted_origins", `["http://localhost.evil.example"]`, "trusted_origins[0]"},
		{"trusted_proxies", `["10.0.0.0/8","::1","2001:db8::/32"]`, ""},
		{"trusted_proxies", `["10.0.0.1","proxy"]`, "trusted_proxies[1]"},
		{"trusted_proxies", `["::ffff:10.0.0.0/104"]`, "trusted_proxies[0]"},
		{"trusted_proxies", `["0.0.0.0/1","128.0.0.0/1"]`, "trusted_proxies[0]"},
		{"trusted_proxies", `["0.0.0.0/0"]`, "trusted_proxies[0]"},
		{"log.level", `"loud"`, "log.level"},
		{"log.format", `"xml"`, "log.format"},
	} {
		file := []byte(c.value)
		if c.path != "" {
			m := docExample(t)
			change(t, m, c.path, c.value)
			file = jsonBytes(t, m)
		}
		s, err := ParseSettings(file)
		if err == nil {
			_, err = s.check()
		}
		if c.want == "" {
			if err != nil {
				t.Errorf("%s = %s: refused: %v", c.path, c.value, err)
			}
		} else if err == nil {
			t.Errorf("%s = %s: accepted", c.path, c.value)
		} else if want := strings.TrimPrefix(c.want, "settings: "); !strings.Contains(err.Error(), "settings: "+want) {
			t.Errorf("%s = %s: doesn't name %q: %v", c.path, c.value, want, err)
		}
	}
	// every number of the table has a sensible range, and the defaults are inside
	for _, n := range parse(t, string(jsonBytes(t, docExample(t)))).numbers() {
		if d, ok := n.min.(Duration); ok && d > n.max.(Duration) {
			t.Error(n.path)
		}
	}
}

func TestWarnings(t *testing.T) {
	all := func(s *Settings) string {
		w, err := s.check()
		if err != nil {
			t.Error(err)
		}
		return strings.Join(w, "\n")
	}
	ex := func(path, value string) *Settings {
		m := docExample(t)
		if path != "" {
			change(t, m, path, value)
		}
		return parse(t, string(jsonBytes(t, m)))
	}
	if w := all(ex("", "")); strings.Count(w, "\n") != 0 || !strings.Contains(w, "mfa.methods: no passkey") {
		t.Errorf("example: %s", w)
	}
	for _, c := range []struct{ path, value, want string }{
		{"login.options", `[{"steps":["phone_otp"]}]`, "login.options: codes by phone"},
		{"login.options", `[{"steps":["phone_otp"]}]`, "login.options[0]: a code by message"},
		{"login.options", `[{"steps":["identifier_password"],"mfa":"required"},{"steps":["phone_otp","pin"]}]`, "login.options: MFA is required in one"},
		{"notices.send.pin_added", `false`, "notices.send.pin_added"},
		{"notices.help", `""`, "notices.help"},
		{"session.aal2_max_age", `"25h"`, "session.aal2_max_age: longer than 24h"},
		{"methods.email_otp.ttl", `"11m"`, "methods.email_otp.ttl: longer than 10m"},
		{"methods.mfa_authenticator", `{"kind":"totp","algorithms":["sha1"],"default":"sha1","digits":6,"period":"60s","skew_steps":{"back":2,"ahead":0},
			"throttle":{"tries_per_delay":5,"delays":["10m"],"final":{"action":"wait","wait":"24h"},"reset_after":"168h"}}`, "methods.mfa_authenticator.skew_steps: a code works for 3m0s"},
		{"show.response", `true`, "show.response: answers say why"},
		{"methods.pin.throttle.lock_after", `0`, "methods.pin.throttle.lock_after: is 0 or above 100"},
		{"methods.identifier_password.throttle.lock_after", `101`, "methods.identifier_password.throttle.lock_after: is 0 or above 100"},
		{"cache.session_ttl", `"5s"`, "cache.session_ttl: a session ended on another server, by a command or with SQL works up to 5s longer here"},
		{"delivery.email", `null`, "notices.send: notices can happen"},
		{"delivery.email", `null`, "delivery.email: not set"},
		{"delivery.sms", `null`, "delivery.sms: not set"},
		{"delivery.whatsapp", `null`, "delivery.whatsapp: not set"},
	} {
		if w := all(ex(c.path, c.value)); !strings.Contains(w, "settings: "+c.want) {
			t.Errorf("%s = %s: no warning %q in %s", c.path, c.value, c.want, w)
		}
	}
	if w := all(ex("methods.email_otp.throttle.lock_after", `100`)); strings.Contains(w, "lock_after") {
		t.Error("warns about a lock after 100 tries")
	}
	if w := all(ex("login.options", `[{"steps":["email_otp"],"mfa":"required"}]`)); strings.Contains(w, "only step") {
		t.Error("warns although MFA is required")
	}
}

func FuzzStrictJSON(f *testing.F) {
	for _, s := range []string{`{"method":"pin","device":{"type":"web"}}`, `{"method":"a","method":"b"}`, `{"Method":"a"}`, `{}{}`, "{\"method\":\"\xff\"}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var in LoginInput
		if strictJSON(b, &in) != nil {
			return
		}
		// what is accepted holds only known names, exactly spelled, and reads the same in a lenient decoder
		var names map[string]json.RawMessage
		if err := json.Unmarshal(b, &names); err != nil {
			t.Fatalf("%q: %v", b, err)
		}
		for k := range names {
			if !strings.Contains(" method identifier password locale channel device ", " "+k+" ") {
				t.Fatalf("%q: accepted %q", b, k)
			}
		}
		var again LoginInput
		if err := json.Unmarshal(b, &again); err != nil || again != in {
			t.Fatalf("%q: read in two ways", b)
		}
	})
}

func FuzzParseSettings(f *testing.F) {
	f.Add([]byte(`{}`))
	f.Add(jsonBytes(f, docExample(f)))
	f.Add([]byte(`{"methods":{"email_otp":{},"pin":{},"oidc":{"x":null}},"session":null,"delivery":{"queue":null},"login":{"options":[{"steps":[]}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseSettings(b)
		if err != nil {
			return
		}
		if _, err := s.check(); err != nil { // and no panic
			return
		}
		if len(s.Login.Options) == 0 || s.Login.TicketTTL.D() > time.Hour || s.Methods.OIDC != nil && len(s.Methods.OIDC) > 0 {
			t.Fatalf("accepted %s", b)
		}
		if h := s.Methods.Password; h != nil && strings.HasPrefix(h.Hash.Algorithm, "pbkdf2") && h.Hash.Iterations < 220_000 {
			t.Fatalf("weak hash accepted %s", b)
		}
	})
}

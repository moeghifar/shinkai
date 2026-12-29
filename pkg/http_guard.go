package shinkai

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"runtime/debug"
	"slices"
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/moeghifar/libgo/pkg/xerr"
	"golang.org/x/text/language"
)

const (
	maxBody     = 8 << 10
	maxStepBody = 16 << 10 // a new device lock has large keys

	cookieAccess  = "__Host-shinkai"
	cookieRefresh = "__Host-shinkai-refresh"
)

// httpGuard holds the outer rules of every call: website, client IP, body, language, crashes.
type httpGuard struct {
	s       *Shinkai
	proxies []netip.Prefix
	origins []string
	locales []string // the default first
	match   language.Matcher
}

// guard reads the settings once per handler. An entry that can't be read is never trusted.
func (s *Shinkai) guard() *httpGuard {
	g := &httpGuard{s: s}
	for _, p := range s.set.TrustedProxies {
		if a, err := netip.ParseAddr(p); err == nil {
			a = plainAddr(a)
			g.proxies = append(g.proxies, netip.PrefixFrom(a, a.BitLen()))
		} else if n, err := netip.ParsePrefix(p); err == nil {
			g.proxies = append(g.proxies, n.Masked())
		}
	}
	for _, o := range s.set.TrustedOrigins {
		if v, ok := parseOrigin(o); ok {
			g.origins = append(g.origins, v)
		}
	}
	g.locales, g.match = localeMatcher(s.set.I18n)
	return g
}

// handle wraps one call: safe headers, no crash, and the error answer. It works without xttp's error handler.
// answerHeaders are on every answer of Shinkai, also when your app sets no security headers of its own.
// The answers are JSON only: nothing may run, load, be framed, be kept or be read by another website.
var answerHeaders = map[string]string{
	fiber.HeaderCacheControl:          "no-store",
	fiber.HeaderXContentTypeOptions:   "nosniff",
	fiber.HeaderContentSecurityPolicy: "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
	fiber.HeaderReferrerPolicy:        "no-referrer",
	"Cross-Origin-Resource-Policy":    "same-origin",
}

func protect(c fiber.Ctx) {
	for k, v := range answerHeaders {
		c.Set(k, v)
	}
}

func (g *httpGuard) handle(action, failed string, call func(fiber.Ctx) error) fiber.Handler {
	return func(c fiber.Ctx) error {
		protect(c)
		if err := g.safely(c, action, failed, func() error { return call(c) }); err != nil {
			return g.writeError(c, err, failed)
		}
		return nil
	}
}

// safely turns a panic into the failed code. Only the type is logged: the value may hold a secret.
func (g *httpGuard) safely(c fiber.Ctx, action, failed string, call func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			cause := fmt.Errorf("panic: %T", r)
			g.s.log.ErrorContext(c.Context(), "shinkai: handler panicked", "type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
			g.s.emit(c.Context(), Event{Action: action, Result: failed, Reason: "panic", Err: cause})
			err = fail(failed, cause)
		}
	}()
	return call()
}

// refuse reports and returns an error that the handler itself decides.
func (g *httpGuard) refuse(c fiber.Ctx, action string, e *xerr.Error, reason string) error {
	g.s.emit(c.Context(), Event{Action: action, Result: e.Code, Reason: reason, IP: g.clientIP(c), Err: e.Err})
	return e
}

// headerLines copies every line of a header, also empty ones. Fiber's own Get shows only the first.
func headerLines(c fiber.Ctx, name string) (out []string) {
	for k, v := range c.Request().Header.All() {
		if strings.EqualFold(string(k), name) {
			out = append(out, string(v))
		}
	}
	return out
}

// lastValue is the end of a list header: what the nearest proxy wrote.
func lastValue(lines []string) string {
	all := strings.Join(lines, ",")
	return strings.TrimSpace(all[strings.LastIndexByte(all, ',')+1:])
}

func plainAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

func (g *httpGuard) trusted(a netip.Addr) bool {
	return slices.ContainsFunc(g.proxies, func(p netip.Prefix) bool { return p.Contains(a) })
}

func (g *httpGuard) peer(c fiber.Ctx) netip.Addr {
	a, _ := netip.AddrFromSlice(c.RequestCtx().RemoteIP())
	return plainAddr(a)
}

// clientIP reads X-Forwarded-For from the right, only as far as trusted proxies wrote it.
// Something unreadable ends the search at the last trusted proxy.
func (g *httpGuard) clientIP(c fiber.Ctx) string {
	ip := g.peer(c)
	hops := strings.Split(strings.Join(headerLines(c, fiber.HeaderXForwardedFor), ","), ",")
	for i := len(hops) - 1; i >= 0 && g.trusted(ip); i-- {
		hop := strings.TrimSpace(hops[i])
		a, err := netip.ParseAddr(hop)
		if err != nil {
			ap, err := netip.ParseAddrPort(hop) // some proxies add the port
			if err != nil {
				break
			}
			a = ap.Addr()
		}
		ip = plainAddr(a)
	}
	return ip.String()
}

// parseOrigin accepts only scheme://host[:port] and gives it in one spelling, without the default port.
func parseOrigin(s string) (string, bool) {
	if strings.ContainsFunc(s, func(r rune) bool { return r <= ' ' || r > '~' }) {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" || !strings.EqualFold(u.Scheme+"://"+u.Host, s) {
		return "", false
	}
	host := strings.ToLower(u.Host)
	switch u.Scheme {
	case "http":
		host = strings.TrimSuffix(host, ":80")
	case "https":
		host = strings.TrimSuffix(host, ":443")
	default:
		return "", false
	}
	return u.Scheme + "://" + host, true
}

// ownOrigin is how the browser sees this server. The forwarded headers count only from a trusted proxy.
func (g *httpGuard) ownOrigin(c fiber.Ctx) (string, bool) {
	scheme, host := "http", string(c.Request().Header.Host())
	if c.RequestCtx().IsTLS() {
		scheme = "https"
	}
	if g.trusted(g.peer(c)) {
		if l := headerLines(c, fiber.HeaderXForwardedProto); l != nil {
			scheme = lastValue(l)
		}
		if l := headerLines(c, fiber.HeaderXForwardedHost); l != nil {
			host = lastValue(l)
		}
	}
	return parseOrigin(scheme + "://" + host)
}

// origin decides what the caller can be. web: Origin is there and allowed. Neither web nor ok: refused.
// Without Origin only an app is possible, and an app never sends Sec-Fetch-Site.
func (g *httpGuard) origin(c fiber.Ctx) (web, ok bool) {
	lines := headerLines(c, fiber.HeaderOrigin)
	if len(lines) == 0 {
		return false, len(headerLines(c, "Sec-Fetch-Site")) == 0
	}
	if len(lines) > 1 {
		return false, false
	}
	from, ok := parseOrigin(lines[0])
	if !ok {
		return false, false
	}
	own, ok := g.ownOrigin(c)
	ok = ok && from == own || slices.Contains(g.origins, from)
	return ok, ok
}

// body returns a copy: Fiber uses the buffer again after the handler.
func (g *httpGuard) body(c fiber.Ctx, limit int) ([]byte, error) {
	kind, param, more := strings.Cut(strings.ToLower(strings.Join(headerLines(c, fiber.HeaderContentType), ",")), ";")
	param = strings.TrimSpace(param)
	if strings.TrimSpace(kind) != fiber.MIMEApplicationJSON || more && param != "charset=utf-8" && param != `charset="utf-8"` {
		return nil, errors.New("content type is not application/json")
	}
	if len(headerLines(c, fiber.HeaderContentEncoding)) > 0 {
		return nil, errors.New("content encoding is not allowed")
	}
	errLarge := errors.New("body is too large")
	if c.Request().Header.ContentLength() > limit {
		return nil, errLarge
	}
	var b []byte
	if r := c.Request().BodyStream(); r != nil { // the app uses StreamRequestBody
		var err error
		if b, err = io.ReadAll(io.LimitReader(r, int64(limit)+1)); err != nil {
			return nil, errors.New("body can't be read")
		}
	} else {
		b = c.Request().Body()
	}
	if len(b) > limit {
		return nil, errLarge
	}
	return bytes.Clone(b), nil
}

// readLogin checks and reads the first step.
func (g *httpGuard) readLogin(c fiber.Ctx) (in LoginInput, web bool, err error) {
	const action = "login"
	web, ok := g.origin(c)
	if !ok {
		return in, false, g.refuse(c, action, fail(CodeOriginForbidden, nil), "origin")
	}
	b, err := g.body(c, maxBody)
	if err == nil {
		err = strictJSON(b, &in)
	}
	if err != nil {
		return in, false, g.refuse(c, action, invalid("", err), "bad_request")
	}
	if in.Device.Type != "web" && in.Device.Type != "mobile" {
		return in, false, g.refuse(c, action, invalid("/device/type", nil), "bad_request")
	}
	if web != (in.Device.Type == "web") {
		return in, false, g.refuse(c, action, fail(CodeOriginForbidden, nil), "origin")
	}
	in.IP = g.clientIP(c)
	return in, web, nil
}

// readTicket reads a call with a ticket. The JSON is decoded later, from the bytes that the device signed.
func (g *httpGuard) readTicket(c fiber.Ctx, action string, limit int) (TicketCall, error) {
	web, ok := g.origin(c)
	if !ok {
		return TicketCall{}, g.refuse(c, action, fail(CodeOriginForbidden, nil), "origin")
	}
	sig := headerLines(c, "Device-Signature")
	if len(sig) > 1 {
		return TicketCall{}, g.refuse(c, action, invalid("", errors.New("repeated Device-Signature")), "bad_request")
	}
	b, err := g.body(c, limit)
	if err != nil {
		return TicketCall{}, g.refuse(c, action, invalid("", err), "bad_request")
	}
	return TicketCall{IP: g.clientIP(c), Body: b, Signature: strings.Join(sig, ""), Web: web}, nil
}

// readToken takes the access token from the cookie or from Authorization: Bearer, never from both.
// "" without an error: there is none.
func (g *httpGuard) readToken(c fiber.Ctx) (token string, fromCookie bool, err error) {
	found := 0
	for k, v := range c.Request().Header.Cookies() {
		if string(k) == cookieAccess {
			token, fromCookie = string(v), true
			found++
		}
	}
	auth := headerLines(c, fiber.HeaderAuthorization)
	if len(auth) > 1 {
		found = 2
	} else if len(auth) == 1 {
		// Another scheme, such as Basic in front of a test site, isn't ours.
		if scheme, t, _ := strings.Cut(strings.TrimSpace(auth[0]), " "); strings.EqualFold(scheme, "Bearer") {
			token, fromCookie = strings.TrimSpace(t), false
			found++
		}
	}
	if found > 1 {
		return "", false, g.refuse(c, "session", fail(CodeSessionInvalid, nil), "more_than_one_token")
	}
	return token, fromCookie, nil
}

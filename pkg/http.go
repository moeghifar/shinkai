package shinkai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/moeghifar/libgo/pkg/xerr"
	"github.com/moeghifar/libgo/pkg/xttp"
)

// Mount adds every route, for example to api.Group("/v1"). What your app must set in xttp.Config:
//   - Behind a proxy: trusted_proxies in the Shinkai settings, for the client IP and the own https address, and also
//     Fiber.TrustProxy with TrustProxyConfig and ProxyHeader. xttp has its own limit of 100 requests a second per
//     c.IP(); without them all people share it.
//   - Fiber.BodyLimit, if changed, at least 16 KiB.
//   - CORS with AllowCredentials, if trusted_origins isn't empty. Shinkai checks the origin but sends no CORS headers.
//
// These answers come from xttp and not from Shinkai, so they have codes such as HTTP-429: its limit, too large bodies
// above BodyLimit, unknown paths, and 415 with StrictContentType.
func (s *Shinkai) Mount(api *xttp.API) {
	// Only for the document. The handlers read the headers and the signed bytes themselves.
	type Origin struct {
		Origin string `header:"Origin" doc:"Needed for web: the own host or one of trusted_origins. Refused for mobile."`
	}
	type Signed struct {
		Origin    string `header:"Origin" doc:"Needed for web: the own host or one of trusted_origins. Refused for mobile."`
		Signature string `header:"Device-Signature" doc:"Always needed. ECDSA P-256 with SHA-256 over 2 lines: the name of the call, such as shinkai/v1/login/step, and the SHA-256 of the body exactly as sent, as base64url."`
	}
	type ChallengeRequest struct {
		Ticket  string `json:"ticket"`
		Method  string `json:"method" doc:"email_otp or phone_otp"`
		Channel string `json:"channel,omitempty" doc:"phone_otp only: sms or whatsapp"`
	}
	type NextStep struct {
		Ticket string `json:"ticket"`
		Method string `json:"method" doc:"One of next.methods"`
		PIN    string `json:"pin,omitempty" doc:"pin only"`
		Code   string `json:"code,omitempty" doc:"Every other method"`
	}
	type SetupRequest struct {
		Ticket string `json:"ticket"`
		Method string `json:"method" doc:"pin or mfa_authenticator"`
	}
	responses := func(ok map[int]any, errs ...int) map[int]any {
		for _, code := range errs {
			ok[code] = xttp.ErrorDocument{}
		}
		return ok
	}
	signedIn := xttp.Response{Description: "Signed in. For web the tokens are only in cookies", Body: SignedIn{}}
	missing := xttp.Response{Description: "Something is missing: follow next", Body: Missing{}}
	login, session := []string{"login"}, []string{"session"}

	api.Add(
		xttp.Route{Method: fiber.MethodGet, Path: "/login/options", OperationID: "loginOptions", Tags: login,
			Summary:   "What the login page can show",
			Responses: responses(map[int]any{200: optionsBody{}}, 500), Handler: s.OptionsHandler()},
		xttp.Route{Method: fiber.MethodPost, Path: "/login", OperationID: "loginStart", Tags: login,
			Summary: "First step", Headers: Origin{}, Body: LoginInput{},
			Responses: responses(map[int]any{200: signedIn, 202: missing}, 400, 401, 403, 429, 500, 503), Handler: s.LoginHandler()},
		xttp.Route{Method: fiber.MethodPost, Path: "/login/challenge", OperationID: "loginChallenge", Tags: login,
			Summary: "Send a code, or get the text to sign", Headers: Signed{}, Body: ChallengeRequest{},
			Responses: responses(map[int]any{202: ChallengeResult{}}, 400, 401, 403, 429, 500, 503), Handler: s.ChallengeHandler()},
		xttp.Route{Method: fiber.MethodPost, Path: "/login/step", OperationID: "loginStep", Tags: login,
			Summary: "One more step", Headers: Signed{}, Body: NextStep{},
			Responses: responses(map[int]any{200: signedIn, 202: missing}, 400, 401, 403, 409, 429, 500, 503), Handler: s.StepHandler()},
		xttp.Route{Method: fiber.MethodPost, Path: "/login/setup", OperationID: "loginSetup", Tags: login,
			Summary:     "Start adding a PIN or MFA method that is needed but missing",
			Description: "Only when next.action is setup. Finish with /login/step.", Headers: Signed{}, Body: SetupRequest{},
			Responses: responses(map[int]any{202: SetupResult{},
				204: xttp.Response{Description: "pin: nothing is needed. Send the new PIN to /login/step"}}, 400, 401, 403, 429, 500, 503),
			Handler: s.SetupHandler()},
		xttp.Route{Method: fiber.MethodGet, Path: "/session", OperationID: "getSession", Tags: session,
			Summary: "Who is signed in", Description: "With the cookie __Host-shinkai or Authorization: Bearer, not both.",
			Responses: responses(map[int]any{200: SessionInfo{}}, 401, 500), Handler: s.SessionHandler()},
	)
}

func (s *Shinkai) OptionsHandler() fiber.Handler {
	return s.guard().handle("login", CodeFailed, func(c fiber.Ctx) error {
		return writeOptions(c, s.Login.Options())
	})
}

func (s *Shinkai) LoginHandler() fiber.Handler {
	g := s.guard()
	return g.handle("login", CodeFailed, func(c fiber.Ctx) error {
		in, web, err := g.readLogin(c)
		if err != nil {
			return err
		}
		res, err := s.Login.Start(c.Context(), in)
		if err != nil {
			return err
		}
		return writeLogin(c, res, web)
	})
}

func (s *Shinkai) ChallengeHandler() fiber.Handler {
	g := s.guard()
	return g.handle("challenge", CodeFailed, func(c fiber.Ctx) error {
		call, err := g.readTicket(c, "challenge", maxBody)
		if err != nil {
			return err
		}
		res, err := s.Login.Challenge(c.Context(), call)
		if err != nil {
			return err
		}
		if res == nil {
			return errNoResult
		}
		return writeJSON(c, fiber.StatusAccepted, res)
	})
}

func (s *Shinkai) StepHandler() fiber.Handler {
	g := s.guard()
	return g.handle("step", CodeFailed, func(c fiber.Ctx) error {
		call, err := g.readTicket(c, "step", maxStepBody)
		if err != nil {
			return err
		}
		res, err := s.Login.Step(c.Context(), call)
		if err != nil {
			return err
		}
		return writeLogin(c, res, call.Web)
	})
}

func (s *Shinkai) SetupHandler() fiber.Handler {
	g := s.guard()
	return g.handle("setup", CodeFailed, func(c fiber.Ctx) error {
		call, err := g.readTicket(c, "setup", maxBody)
		if err != nil {
			return err
		}
		res, err := s.Login.Setup(c.Context(), call)
		if err != nil {
			return err
		}
		return writeSetup(c, res)
	})
}

func (s *Shinkai) SessionHandler() fiber.Handler { return s.sessionHandler(s.Session.Check) }

type sessionCheck func(ctx context.Context, token string) (*SessionInfo, error)

func (s *Shinkai) sessionHandler(check sessionCheck) fiber.Handler {
	g := s.guard()
	return g.handle("session", CodeSessionFailed, func(c fiber.Ctx) error {
		info, err := g.session(c, check, false)
		if err != nil {
			return err
		}
		return writeJSON(c, fiber.StatusOK, info)
	})
}

type SessionOption func(*sessionOptions)
type sessionOptions struct{ aal int }

// WithAAL(2) asks for a second step that is not older than session.aal2_max_age.
func WithAAL(level int) SessionOption { return func(o *sessionOptions) { o.aal = level } }

type sessionKey struct{}

// RequireSession protects your pages. With the cookie, everything except reading also needs an allowed Origin.
func (s *Shinkai) RequireSession(opts ...SessionOption) fiber.Handler {
	return s.requireSession(s.Session.Check, opts...)
}

func (s *Shinkai) requireSession(check sessionCheck, opts ...SessionOption) fiber.Handler {
	var o sessionOptions
	for _, opt := range opts {
		opt(&o)
	}
	g := s.guard()
	return func(c fiber.Ctx) error {
		var info *SessionInfo
		err := g.safely(c, "session", CodeSessionFailed, func() (err error) {
			if info, err = g.session(c, check, true); err == nil && info.AAL < o.aal {
				g.s.emit(c.Context(), Event{Action: "session", Result: CodeMFARequired, Reason: "aal", AccountID: info.AccountID, IP: g.clientIP(c)})
				err = fail(CodeMFARequired, nil)
			}
			return err
		})
		if err != nil {
			c.Set(fiber.HeaderCacheControl, "no-store")
			c.Set(fiber.HeaderXContentTypeOptions, "nosniff")
			return g.writeError(c, err, CodeSessionFailed)
		}
		c.Locals(sessionKey{}, info)
		return c.Next() // outside safely: a crash in your page is yours
	}
}

// SessionFrom returns who is signed in, behind RequireSession.
func SessionFrom(c fiber.Ctx) (*SessionInfo, bool) {
	info, ok := c.Locals(sessionKey{}).(*SessionInfo)
	return info, ok && info != nil
}

// session finds the token and asks who it is. info is never nil without an error.
func (g *httpGuard) session(c fiber.Ctx, check sessionCheck, protect bool) (*SessionInfo, error) {
	token, fromCookie, err := g.readToken(c)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, fail(CodeSessionInvalid, nil) // no event: every visitor who isn't signed in
	}
	if protect && fromCookie {
		reading := c.Method() == fiber.MethodGet || c.Method() == fiber.MethodHead || c.Method() == fiber.MethodOptions
		if !reading || c.Get(fiber.HeaderUpgrade) != "" { // a WebSocket starts as a GET, also from other websites
			if web, _ := g.origin(c); !web {
				return nil, g.refuse(c, "session", fail(CodeOriginForbidden, nil), "origin")
			}
		}
	}
	info, err := check(c.Context(), token)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, errNoResult
	}
	out := *info
	out.ExpiresAt, out.RefreshUntil = out.ExpiresAt.UTC(), out.RefreshUntil.UTC()
	return &out, nil
}

var errNoResult = errors.New("shinkai: no usable result")

func writeJSON(c fiber.Ctx, status int, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.Set(fiber.HeaderContentType, fiber.MIMEApplicationJSON)
	return c.Status(status).Send(b)
}

// optionsBody always has all three lists, as openapi.yaml says.
type optionsBody struct {
	FirstSteps    []string `json:"first_steps"`
	Identifiers   []string `json:"identifiers"`
	PhoneChannels []string `json:"phone_channels"`
}

func writeOptions(c fiber.Ctx, o Options) error {
	b := optionsBody(o)
	for _, l := range []*[]string{&b.FirstSteps, &b.Identifiers, &b.PhoneChannels} {
		if *l == nil {
			*l = []string{}
		}
	}
	return writeJSON(c, fiber.StatusOK, b)
}

func writeSetup(c fiber.Ctx, res *SetupResult) error {
	if res == nil {
		return c.Status(fiber.StatusNoContent).Send(nil)
	}
	return writeJSON(c, fiber.StatusAccepted, res)
}

// writeLogin puts the tokens where they belong: web only in cookies, mobile only in the body.
// web is what the request was allowed to be; another device type is never answered.
func writeLogin(c fiber.Ctx, res *LoginResult, web bool) error {
	if res == nil || (res.SignedIn == nil) == (res.Missing == nil) {
		return errNoResult
	}
	if res.Missing != nil {
		return writeJSON(c, fiber.StatusAccepted, res.Missing)
	}
	in := *res.SignedIn
	if in.DeviceType != "web" && in.DeviceType != "mobile" || web != (in.DeviceType == "web") ||
		in.AccessToken == "" || in.RefreshToken == "" {
		return errNoResult
	}
	in.ExpiresAt, in.RefreshUntil = in.ExpiresAt.UTC(), in.RefreshUntil.UTC()
	if in.MFASetup != nil {
		m := *in.MFASetup
		m.Until = m.Until.UTC()
		in.MFASetup = &m
	}
	access, refresh := string(in.AccessToken), string(in.RefreshToken)
	if web {
		in.AccessToken, in.RefreshToken = "", ""
	}
	if err := writeJSON(c, fiber.StatusOK, in); err != nil {
		return err
	}
	if web {
		setCookie(c, cookieAccess, access, in.ExpiresAt, "Lax")
		setCookie(c, cookieRefresh, refresh, in.RefreshUntil, "Strict")
	}
	return nil
}

func setCookie(c fiber.Ctx, name, value string, end time.Time, sameSite string) {
	age := max(1, int(math.Ceil(time.Until(end).Seconds())))
	c.Response().Header.Add(fiber.HeaderSetCookie,
		fmt.Sprintf("%s=%s; Max-Age=%d; Path=/; HttpOnly; Secure; SameSite=%s", name, value, age, sameSite))
}

// writeError answers with one JSON:API error. Only our own codes go out, with status and title from our tables;
// everything else becomes failed, so internal text can't get out.
func (g *httpGuard) writeError(c fiber.Ctx, err error, failed string) error {
	if err == errNoResult { // our mistake, and nobody else has reported it
		g.s.log.ErrorContext(c.Context(), errNoResult.Error())
	}
	var e *xerr.Error
	if !errors.As(err, &e) || e == nil || errorTable[e.Code].Status == 0 {
		e = fail(failed, nil)
	}
	status := errorTable[e.Code].Status
	if n, ok := e.Meta["retry_after"].(int); ok && n > 0 {
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(n))
	}
	b, err := json.Marshal(xttp.ErrorDocument{Errors: []xttp.ErrorObject{{
		ID:     requestid.FromContext(c),
		Status: strconv.Itoa(status),
		Code:   e.Code,
		Title:  g.title(c, e.Code),
		Source: e.Source,
		Meta:   e.Meta,
	}}})
	if err != nil {
		return g.writeError(c, nil, failed) // meta that isn't JSON
	}
	c.Set(fiber.HeaderContentType, xttp.MIMEJSONAPI)
	return c.Status(status).Send(b)
}

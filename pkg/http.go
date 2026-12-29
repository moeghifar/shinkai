package shinkai

import (
	"github.com/gofiber/fiber/v3"
	"github.com/moeghifar/libgo/pkg/xttp"
)

// Mount adds every route, for example to api.Group("/v1").
func (s *Shinkai) Mount(api *xttp.API) {}

func (s *Shinkai) OptionsHandler() fiber.Handler   { return nil }
func (s *Shinkai) LoginHandler() fiber.Handler     { return nil }
func (s *Shinkai) ChallengeHandler() fiber.Handler { return nil }
func (s *Shinkai) StepHandler() fiber.Handler      { return nil }
func (s *Shinkai) SetupHandler() fiber.Handler     { return nil }
func (s *Shinkai) SessionHandler() fiber.Handler   { return nil }

type SessionOption func(*sessionOptions)
type sessionOptions struct{ aal int }

// WithAAL(2) asks for a second step that is not older than session.aal2_max_age.
func WithAAL(level int) SessionOption { return func(o *sessionOptions) { o.aal = level } }

// RequireSession protects your pages.
func (s *Shinkai) RequireSession(opts ...SessionOption) fiber.Handler { return nil }

// SessionFrom returns who is signed in, behind RequireSession.
func SessionFrom(c fiber.Ctx) (*SessionInfo, bool) { return nil, false }

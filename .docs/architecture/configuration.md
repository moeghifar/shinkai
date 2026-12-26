# Configuration

The config is passed once, to `shinkai.New`. An empty field takes the default. A value outside its range makes `New` return an error, so mistakes show up when the program starts, not at the first login.

## Smallest working config

```go
sk, err := shinkai.New(shinkai.Config{
	Store: shinkai.PGX(pool),
	Keys:  shinkai.Keys{Active: 1, Set: map[uint32]shinkai.Key{1: key}},
})
```

## Required

| Field | Env (standalone) | Rule |
|---|---|---|
| `Store` | `DB_DSN` | `shinkai.PGX(pool)` or `shinkaibun.New(db)` |
| `Keys.Active` | `SHINKAI_KEY_ACTIVE` | 1 or higher, must exist in `Set` |
| `Keys.Set` | `SHINKAI_KEYS`, as `1:<base64>,2:<base64>` | 32 random bytes each; no duplicates |

`New` also refuses keys that are clearly not random, such as 32 equal bytes.

## Optional

The "Env" column applies only to the standalone service. As a package, Shinkai never reads environment variables.

| Field | Default | Allowed | Env (standalone) | Override |
|---|---|---|---|---|
| `Show.Response` | off | on, off | `SHINKAI_SHOW_RESPONSE` | `WithShow` |
| `Show.Log` | off | on, off | `SHINKAI_SHOW_LOG` | `WithShow` |
| `RateLimit.Rules` | 1000 per minute per IP | `ByIP`, `ByEmail`; empty list = off | `SHINKAI_RATE_IP`, as `1000/1m` | `WithRules` |
| `RateLimit.Attempts.Max` | 10 failed logins | 1 or more | `SHINKAI_ATTEMPTS`, as `10/10m/5/24h`, or `off` | `WithAttempts` |
| `RateLimit.Attempts.Ban` | 10 minutes | 1 second to 30 days | same | `WithAttempts` |
| `RateLimit.Attempts.MaxBans` | 5 short bans | 1 or more; -1 = never a long ban | same | `WithAttempts` |
| `RateLimit.Attempts.LongBan` | **1 day** | 1 second to 30 days, or `shinkai.Permanent` | same, `permanent` for the last part | `WithAttempts` |
| `RateLimit.Attempts.Off` | false | true, false | `off` | `WithAttempts` |
| `RateLimit.Limiter` | in memory, 100,000 counters | any `Limiter` | | |
| `Session.TTL` | 7 days | up to 30 days | `SHINKAI_SESSION_TTL` | `WithTTL` |
| `Session.Transport` | `Cookie` | `Cookie`, `Bearer` | `SHINKAI_SESSION_TRANSPORT` | |
| `Password.MinLen` | 15 characters | 8 to `MaxLen` | `SHINKAI_PASSWORD_MIN` | |
| `Password.MaxLen` | 256 bytes | 64 to 4096 | `SHINKAI_PASSWORD_MAX` | |
| `Password.Blocklist` | none extra | exact passwords | | |
| `Password.Hash` | PBKDF2-SHA256, 600,000 iterations | see [Hashing options](security.md#hashing-options) | `SHINKAI_PASSWORD_HASH`, as `pbkdf2-sha256:600000` | |
| `Password.MaxParallel` | usable CPUs | 1 or more | `SHINKAI_PASSWORD_PARALLEL` | |
| `Password.MaxWait` | 2 seconds | above 0 | `SHINKAI_PASSWORD_WAIT` | |
| `Cache.TTL` | 1 second | up to 1 minute; negative = off | `SHINKAI_CACHE_TTL` | `WithFresh` on session checks |
| `Cache.MaxEntries` | 10,000 per kind of read | 1 or more | `SHINKAI_CACHE_MAX` | |
| `Messages` | English | text per error code | | `WithMessage` |
| `TrustedProxies` | none | IP ranges | `SHINKAI_TRUSTED_PROXIES` | |
| `ServiceName` | empty | refused as a password | `SHINKAI_SERVICE_NAME` | |
| `Logger` | `slog.Default()` | | `LOG_LEVEL`, `LOG_FORMAT` | |
| `OnEvent` | none | | | |

What the groups are for:

| Group | Purpose | More |
|---|---|---|
| `Show` | reveal the exact reason of a failure, to clients or in the log | [What is hidden](security.md#what-is-hidden) |
| `RateLimit` | the request limit per IP, and bans after failed logins | [Request limit](security.md#request-limit), [Bans](../modules/login/README.md#failed-logins-and-bans) |
| `Session` | how long a session lasts and how the token travels | [Session transport](http.md#session-transport) |
| `Password` | rules for new passwords, and how they are stored | [Passwords](security.md#passwords) |
| `Cache` | how long reads are kept in memory | [Cache](database.md#cache) |
| `Messages` | your own texts, for example in Indonesian | [Errors](http.md#errors) |
| `TrustedProxies` | whose `X-Forwarded-For` header is believed | [Client IP](security.md#client-ip) |
| `Logger`, `OnEvent` | logs and your own audit trail | [Logs and events](security.md#logs-and-events) |

**Empty is not the same as nothing:** `Rules: nil` gives the default request limit. `Rules: []shinkai.Rule{}`, an empty list, turns it off.

## Overrides

Some settings can be changed again closer to where they are used. **The closest one wins:**

```mermaid
flowchart LR
    A[default] --> B["Config<br/>whole project"] --> C["Mount or handler<br/>one route"] --> D["one call<br/>wins"]
```

- An override replaces the whole setting. `WithRules` replaces the list and doesn't add to it. Only `WithMessage` adds, one text at a time.
- Overrides come only from your code, never from the request.

## Complete example

```go
import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"github.com/gofiber/fiber/v3"

	shinkai "github.com/moeghifar/shinkai/pkg"
)

func FullConfig(store shinkai.Store, oldKey, newKey shinkai.Key) (*shinkai.Shinkai, error) {
	return shinkai.New(shinkai.Config{
		// mandatory
		Store: store,
		Keys:  shinkai.Keys{Active: 2, Set: map[uint32]shinkai.Key{1: oldKey, 2: newKey}},

		// optional: these are the defaults unless noted
		Password: shinkai.PasswordConfig{
			MinLen:    15,                               // characters, NIST 800-63B-4
			MaxLen:    256,                              // bytes
			Blocklist: []string{"perusahaan kami 2026"}, // default: none extra
			Hash:      shinkai.Hash{Algorithm: shinkai.PBKDF2SHA256, Iterations: 600_000},
		},
		RateLimit: shinkai.RateLimit{
			Rules:    []shinkai.Rule{{By: shinkai.ByIP, Max: 1000, Per: time.Minute}},
			Attempts: shinkai.Attempts{Max: 10, Ban: 10 * time.Minute, MaxBans: 5, LongBan: 24 * time.Hour},
		},
		Session: shinkai.SessionConfig{TTL: 7 * 24 * time.Hour, Transport: shinkai.Cookie},
		Cache:   shinkai.CacheConfig{TTL: time.Second, MaxEntries: 10_000},
		Show:    shinkai.Show{Response: false, Log: true}, // default: both false
		Messages: map[shinkai.Code]string{ // default: English
			shinkai.CodeInvalidCredentials: "Email atau kata sandi salah",
		},
		ServiceName:    "tokoku",                                            // default: empty
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}, // default: none
		OnEvent: func(ctx context.Context, e shinkai.Event) { // default: none
			slog.InfoContext(ctx, "audit", "action", e.Action, "reason", e.Reason, "account", e.AccountID)
		},
	})
}

func Overrides(app *fiber.App, sk *shinkai.Shinkai) {
	// one route: an internal tool that may show the exact reason
	app.Post("/internal/login", sk.LoginHandler(
		shinkai.WithShow(shinkai.Show{Response: true, Log: true}),
		shinkai.WithRules(shinkai.Rule{By: shinkai.ByIP, Max: 30, Per: time.Minute}),
		shinkai.WithTTL(8*time.Hour),
		shinkai.WithMessage(shinkai.CodeRateLimited, "Coba lagi nanti"),
	))
}
```

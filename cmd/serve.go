package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/cors"
	"github.com/gofiber/fiber/v3/middleware/helmet"
	"github.com/gofiber/fiber/v3/middleware/requestid"
	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/libgo/pkg/xttp"
	"github.com/moeghifar/shinkai/config"
)

func serveCommand(conf config.Config) climd.Command {
	return climd.Command{
		Name:  "serve",
		Short: "Start the service",
		Long:  "Answers the login calls under /v1, sends the messages and cleans up. Run `db up` first.",
		Run: func(ctx context.Context, args []string, flags map[string]string) error {
			ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
			defer stop()

			sk, set, pool, err := start(ctx, conf, os.Stdout)
			if err != nil {
				return err
			}
			api := newAPI(conf, set.TrustedOrigins, watch(ctx, pool.Ping, 2*time.Second))
			sk.Mount(api.Group("/v1"))

			if h := conf.App.Host; conf.App.TLSCert == "" && h != "127.0.0.1" && h != "::1" && h != "localhost" {
				slog.WarnContext(ctx, "no TLS here: logins are only safe behind a proxy that does TLS, on a private network")
			}
			slog.InfoContext(ctx, "listening", "host", conf.App.Host, "port", conf.App.Port, "tls", conf.App.TLSCert != "")
			err = runBoth(ctx, sk.Run, func(ctx context.Context) error {
				return api.Run(ctx, net.JoinHostPort(conf.App.Host, strconv.Itoa(conf.App.Port)))
			})
			if err != nil {
				return err // the process ends; closing the pool could wait for a stuck query
			}
			pool.Close()
			slog.Info("stopped")
			return nil
		},
	}
}

// newAPI is the HTTP server without the login routes. trusted_proxies is not set here: only the package reads
// X-Forwarded-For, so nothing else may believe it.
func newAPI(conf config.Config, trustedOrigins []string, ready func() bool) *xttp.API {
	off := false
	hsts := -1 // behind a proxy, HSTS is the job of the proxy
	if conf.App.TLSCert != "" {
		hsts = 31536000 // a year, for this host only
	}
	c := xttp.Config{
		Info: xttp.Info{Title: "Shinkai", Version: conf.AppVersion},
		Fiber: fiber.Config{
			BodyLimit:      17 << 10, // the package answers from 8 and 16 KiB itself; this is only the last wall
			ReadBufferSize: 8 << 10,  // all headers: cookies of other apps on the same host come along
		},
		RateLimit:    -1, // Shinkai has its own limits, per client IP behind trusted proxies
		HelmetPreset: xttp.HelmetStrict,
		Helmet:       helmet.Config{HSTSMaxAge: hsts, HSTSExcludeSubdomains: true},
		Health:       xttp.Health{Ready: func(fiber.Ctx) bool { return ready() }},
		AccessLog:    &off, // it holds the IP and the path as typed; logRequest doesn't
		OnResponse:   logRequest,
		Listen: fiber.ListenConfig{
			CertFile:              conf.App.TLSCert,
			CertKeyFile:           conf.App.TLSKey,
			DisableStartupMessage: true,
		},
	}
	if len(trustedOrigins) > 0 { // without CORS, a browser doesn't let these websites call the API at all
		c.CORS = &cors.Config{
			AllowOrigins:     trustedOrigins,
			AllowMethods:     []string{fiber.MethodGet, fiber.MethodPost},
			AllowHeaders:     []string{fiber.HeaderContentType, "Device-Signature"},
			AllowCredentials: true,
		}
	}
	return xttp.New(c)
}

// logRequest is the access log without personal data: the route as declared, no IP, no path as typed.
func logRequest(c fiber.Ctx, status int, _ error) {
	slog.InfoContext(c.Context(), "http request",
		"request_id", requestid.FromContext(c), "method", c.Method(), "route", c.Route().Path, "status", status)
}

// watch pings the database in the background. So /readyz, which has no request limit, costs no query.
// The caller has just reached the database, so it starts as ready.
func watch(ctx context.Context, ping func(context.Context) error, every time.Duration) (ready func() bool) {
	var ok atomic.Bool
	ok.Store(true)
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, cancel := context.WithTimeout(ctx, time.Second)
				up := ping(pctx) == nil
				cancel()
				if ok.Swap(up) != up && ctx.Err() == nil {
					slog.WarnContext(ctx, "database", "reachable", up)
				}
			}
		}
	}()
	return ok.Load
}

// workerStop lets a message that is being sent finish: the default send_timeout and the time to note the result.
const workerStop = 25 * time.Second

// runBoth ends both when one ends. Without the worker no code would be sent, so its end is an error.
func runBoth(ctx context.Context, worker, listen func(context.Context) error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		err := worker(ctx)
		switch {
		case ctx.Err() != nil && (err == nil || errors.Is(err, context.Canceled)):
			err = nil
		case err == nil:
			err = errors.New("worker: ended by itself")
		default:
			err = fmt.Errorf("worker: %w", err)
		}
		done <- err
		cancel()
	}()
	err := listen(ctx)
	cancel()
	select {
	case werr := <-done:
		return errors.Join(err, werr)
	case <-time.After(workerStop):
		return errors.Join(err, errors.New("worker: did not stop in time"))
	}
}

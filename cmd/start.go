package cmd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/moeghifar/shinkai/config"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

func start(ctx context.Context, conf config.Config, w io.Writer) (*shinkai.Shinkai, *shinkai.Settings, *pgxpool.Pool, error) {
	set, err := conf.Settings()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := initLog(w, conf, set.Log); err != nil {
		return nil, nil, nil, err
	}
	master, previous, err := conf.MasterKeys()
	if err != nil {
		return nil, nil, nil, err
	}
	senders, err := shinkai.SendersFrom(set.Delivery, os.Getenv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("delivery: %w", err)
	}
	pc, err := poolConfig(conf)
	if err != nil {
		return nil, nil, nil, err
	}
	limitQueries(pc)
	pool, err := openPool(ctx, pc)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := checkTables(ctx, pool); err != nil {
		pool.Close()
		return nil, nil, nil, err
	}
	sk, err := shinkai.New(ctx, shinkai.Config{
		Store:             shinkai.PGX(pool),
		MasterKey:         master,
		PreviousMasterKey: previous,
		Settings:          set,
		Senders:           senders,
	})
	if err != nil {
		pool.Close()
		return nil, nil, nil, err
	}
	return sk, set, pool, nil
}

func checkTables(ctx context.Context, pool *pgxpool.Pool) error {
	installed, known, err := shinkai.SchemaVersions(ctx, pool)
	if err != nil {
		return err
	}
	if installed == 0 {
		return errors.New("the database has no tables: run `shinkai db up` first")
	}
	if installed < known {
		return fmt.Errorf("the tables have version %d, this program needs version %d: run `shinkai db up` first", installed, known)
	}
	return tablesNewer(installed, known)
}

func initLog(w io.Writer, conf config.Config, file shinkai.LogSettings) error {
	var level slog.Level
	if err := level.UnmarshalText([]byte(cmp.Or(conf.Log.Level, file.Level, "info"))); err != nil {
		return errors.New("LOG_LEVEL must be debug, info, warn or error")
	}
	opt := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	switch cmp.Or(conf.Log.Format, file.Format, "json") {
	case "json":
		h = slog.NewJSONHandler(w, opt)
	case "text":
		h = slog.NewTextHandler(w, opt)
	default:
		return errors.New("LOG_FORMAT must be json or text")
	}
	slog.SetDefault(slog.New(h).With("env", conf.App.Env, "version", conf.AppVersion))
	return nil
}

func openPool(ctx context.Context, c *pgxpool.Config) (*pgxpool.Pool, error) {
	pool, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		return nil, fmt.Errorf("connect database: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect database: %w", err)
	}
	return pool, nil
}

func poolConfig(conf config.Config) (*pgxpool.Config, error) {
	if conf.Database.DSN == "" {
		return nil, errors.New("DB_DSN is not set")
	}
	c, err := pgxpool.ParseConfig(string(conf.Database.DSN))
	if err != nil {
		return nil, errors.New("DB_DSN is not a valid PostgreSQL connection string")
	}
	if host := unprotectedHost(&c.ConnConfig.Config); host != "" {
		if !conf.Database.Insecure {
			return nil, fmt.Errorf("DB_DSN: the database on %q needs sslmode=verify-full", host)
		}
		slog.Warn("INSECURE DATABASE CONNECTION: SHINKAI_DB_INSECURE is on. Anyone on the network between can read and change everything. Only for a private Docker network on one machine",
			"host", host)
	}

	c.MaxConns = int32(conf.Database.MaxPoolSize)
	if c.ConnConfig.ConnectTimeout == 0 || c.ConnConfig.ConnectTimeout > 5*time.Second {
		c.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	return c, nil
}

func limitQueries(c *pgxpool.Config) {
	for _, k := range []string{"statement_timeout", "idle_in_transaction_session_timeout"} {
		if c.ConnConfig.RuntimeParams[k] == "" {
			c.ConnConfig.RuntimeParams[k] = "30s"
		}
	}
}

func unprotectedHost(c *pgconn.Config) string {
	tries := append([]*pgconn.FallbackConfig{{Host: c.Host, Port: c.Port, TLSConfig: c.TLSConfig}}, c.Fallbacks...)
	for _, t := range tries {
		verified := t.TLSConfig != nil && !t.TLSConfig.InsecureSkipVerify && t.TLSConfig.ServerName == t.Host
		if !verified && !isLocal(t.Host, t.Port) {
			return t.Host
		}
	}
	return ""
}

func isLocal(host string, port uint16) bool {
	if network, _ := pgconn.NetworkAddress(host, port); network == "unix" || host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

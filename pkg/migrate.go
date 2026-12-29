package shinkai

import (
	"context"
	_ "embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed shinkai_bootstrap.sql
var bootstrapSQL string

const schemaVersion = 1 // the version that bootstrapSQL installs

// Keys of the advisory locks: "shinkai" in ASCII and a number.
const (
	lockMigrate int64 = 0x7368696e6b616901
	lockKeys    int64 = 0x7368696e6b616902
)

// Migrate installs or updates the tables. Safe to call again, also by several servers at once.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return pgxTx(ctx, pool, func(tx pgx.Tx) error {
		var server int
		if err := tx.QueryRow(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&server); err != nil {
			return err
		}
		if err := checkServer(server); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockMigrate); err != nil {
			return err
		}
		var installed bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('shinkai_migrations') IS NOT NULL`).Scan(&installed); err != nil {
			return err
		}
		if !installed {
			_, err := tx.Exec(ctx, bootstrapSQL)
			return err
		}
		var version int
		if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM shinkai_migrations`).Scan(&version); err != nil {
			return err
		}
		switch {
		case version > schemaVersion:
			return fmt.Errorf("shinkai: the database has schema version %d, this program knows only %d: update the program", version, schemaVersion)
		case version < schemaVersion: // numbered files start with version 2
			return errors.New("shinkai: shinkai_migrations exists but names no installed version")
		}
		return nil
	})
}

func checkServer(num int) error {
	if num < 180000 {
		return fmt.Errorf("shinkai: PostgreSQL 18 or newer is needed, this server has version %d", num/10000)
	}
	return nil
}

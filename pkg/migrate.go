package shinkai

import (
	"context"
	"embed"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed shinkai_bootstrap.sql
var bootstrapSQL string

//go:embed updates/*.sql
var updateFiles embed.FS

const (
	lockMigrate int64 = 0x7368696e6b616901
	lockKeys    int64 = 0x7368696e6b616902
)

// Migrate installs the tables, or updates older ones to the version of this program, all in one transaction:
// after an error nothing has changed. Safe to call again, also by several servers at once.
// It refuses tables that are newer than this program.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	steps, err := loadUpdates()
	if err != nil {
		return err
	}
	return migrate(ctx, pool, steps)
}

// SchemaVersions returns the version of the installed tables, 0 without tables, and the version this program needs.
// It changes nothing.
func SchemaVersions(ctx context.Context, pool *pgxpool.Pool) (installed, known int, err error) {
	steps, err := loadUpdates()
	if err != nil {
		return 0, 0, err
	}
	err = pgxTx(ctx, pool, func(tx pgx.Tx) error {
		installed, err = installedVersion(ctx, tx)
		return err
	})
	return installed, 1 + len(steps), err
}

func loadUpdates() ([]string, error) {
	files, err := updateFiles.ReadDir("updates")
	if err != nil {
		return nil, err
	}
	steps := make([]string, len(files))
	for i := range files {
		b, err := updateFiles.ReadFile(fmt.Sprintf("updates/%04d.sql", i+2))
		if err != nil {
			return nil, fmt.Errorf("shinkai: the update files must be numbered from 0002 without a gap: %w", err)
		}
		steps[i] = string(b)
	}
	return steps, nil
}

func migrate(ctx context.Context, pool *pgxpool.Pool, steps []string) error {
	known := 1 + len(steps)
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
		version, err := installedVersion(ctx, tx)
		if err != nil {
			return err
		}
		if version == 0 {
			if _, err := tx.Exec(ctx, bootstrapSQL); err != nil {
				return err
			}
			if version, err = installedVersion(ctx, tx); err != nil {
				return err
			}
		}
		if version > known {
			return fmt.Errorf("shinkai: the database has schema version %d, this program knows only %d: update the program", version, known)
		}
		if version == known {
			return nil
		}
		if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '5s'`); err != nil {
			return err
		}
		for v := version + 1; v <= known; v++ {
			if _, err := tx.Exec(ctx, steps[v-2]); err != nil {
				return fmt.Errorf("shinkai: update of the tables to version %d, nothing was changed: %w", v, err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO shinkai_migrations (version) VALUES ($1)`, v); err != nil {
				return err
			}
		}
		return nil
	})
}

func installedVersion(ctx context.Context, tx pgx.Tx) (int, error) {
	var installed bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_class WHERE relname = 'shinkai_migrations' AND pg_table_is_visible(oid))`).Scan(&installed); err != nil || !installed {
		return 0, err
	}
	var version int
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM shinkai_migrations`).Scan(&version); err != nil {
		return 0, err
	}
	if version < 1 {
		return 0, errors.New("shinkai: shinkai_migrations exists but names no installed version")
	}
	return version, nil
}

func checkServer(num int) error {
	if num < 180000 {
		return fmt.Errorf("shinkai: PostgreSQL 18 or newer is needed, this server has version %d", num/10000)
	}
	return nil
}

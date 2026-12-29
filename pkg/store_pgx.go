package shinkai

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// PGX is the default Store.
func PGX(pool *pgxpool.Pool) Store { return nil }

// Migrate installs or updates the tables. Safe to call again, also by several servers at once.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error { return errTodo }

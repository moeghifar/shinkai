package cmd

import (
	"context"
	"fmt"
	"os"

	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/shinkai/config"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

func migrationCommand(conf config.Config) climd.Command {
	sub := func(name, short string, apply bool) climd.SubCommand {
		return climd.SubCommand{
			Name:  name,
			Short: short,
			Run: func(ctx context.Context, args []string, flags map[string]string) error {
				return tables(ctx, conf, apply)
			},
		}
	}
	return climd.Command{
		Name:  "db",
		Short: "Database operations",
		SubCommands: []climd.SubCommand{
			sub("up", "Install or update the tables. Needs a database user that may create tables", true),
			sub("status", "Show the version of the tables and what `db up` would do. Changes nothing", false),
		},
	}
}

func tables(ctx context.Context, conf config.Config, apply bool) error {
	if err := initLog(os.Stderr, conf, shinkai.LogSettings{}); err != nil {
		return err
	}
	pc, err := poolConfig(conf)
	if err != nil {
		return err
	}
	pool, err := openPool(ctx, pc)
	if err != nil {
		return err
	}
	defer pool.Close()
	installed, known, err := shinkai.SchemaVersions(ctx, pool)
	if err != nil {
		return err
	}
	if err := tablesNewer(installed, known); err != nil {
		return err
	}
	will := "would"
	if apply {
		will = "will"
	}
	switch {
	case installed == 0:
		fmt.Printf("tables: none, this program needs version %d: `db up` %s install them\n", known, will)
	case installed < known:
		fmt.Printf("tables: version %d, this program needs version %d: `db up` %s apply the updates %d to %d\n", installed, known, will, installed+1, known)
	default:
		fmt.Printf("tables: version %d, this program needs version %d: nothing to do\n", installed, known)
	}
	if !apply {
		return nil
	}
	if err := shinkai.Migrate(ctx, pool); err != nil {
		return err
	}
	if installed < known {
		fmt.Printf("tables: now version %d\n", known)
	}
	return nil
}

func tablesNewer(installed, known int) error {
	if installed > known {
		return fmt.Errorf("the tables have version %d, this program knows only %d: update the program", installed, known)
	}
	return nil
}

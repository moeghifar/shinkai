package cmd

import (
	"context"
	"os"

	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/shinkai/config"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

func migrationCommand(conf config.Config) climd.Command {
	return climd.Command{
		Name:  "db",
		Short: "Database operations",
		SubCommands: []climd.SubCommand{
			{
				Name:  "up",
				Short: "Install or update the tables. Needs a database user that may create tables",
				Run: func(ctx context.Context, args []string, flags map[string]string) error {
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
					return shinkai.Migrate(ctx, pool)
				},
			},
		},
	}
}

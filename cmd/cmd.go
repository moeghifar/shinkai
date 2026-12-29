package cmd

import (
	"context"
	"errors"
	"strings"

	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/shinkai/config"
)

func Init(conf config.Config) { climd.Execute(app(conf)) }

func app(conf config.Config) climd.AppConfig {
	a := climd.AppConfig{
		Name:        "shinkai",
		Version:     conf.AppVersion,
		Description: "slim login service",
		Commands: []climd.Command{
			serveCommand(conf),
			migrationCommand(conf),
			accountCommand(conf),
			keyCommand(),
			healthCommand(conf),
		},
	}
	for i := range a.Commands {
		c := &a.Commands[i]
		if len(c.SubCommands) > 0 { // climd calls Run if the subcommand is missing
			c.Run = func(context.Context, []string, map[string]string) error {
				return errors.New("a subcommand is missing: " + subNames(c.SubCommands))
			}
			for j := range c.SubCommands {
				c.SubCommands[j].Run = noArgs(c.SubCommands[j].Run)
			}
			continue
		}
		c.Run = noArgs(c.Run)
	}
	return a
}

type runFunc = func(ctx context.Context, args []string, flags map[string]string) error

// noArgs refuses what climd doesn't know, such as --password. It doesn't repeat it: it may be a secret.
func noArgs(run runFunc) runFunc {
	return func(ctx context.Context, args []string, flags map[string]string) error {
		if len(args) > 0 {
			return errors.New("unknown argument, see --help. A password is never an argument")
		}
		return run(ctx, args, flags)
	}
}

func subNames(subs []climd.SubCommand) string {
	names := make([]string, len(subs))
	for i, s := range subs {
		names[i] = s.Name
	}
	return strings.Join(names, ", ")
}

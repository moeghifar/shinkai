package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/shinkai/config"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

const passwordEnv = "SHINKAI_PASSWORD"

// accountCommand is a small helper to try Shinkai. Whoever can run it, with the master key, may change every account.
func accountCommand(conf config.Config) climd.Command {
	id := climd.Flag{Name: "id", Usage: "account id", Required: true}
	return climd.Command{
		Name:  "account",
		Short: "Create, verify and unlock accounts",
		SubCommands: []climd.SubCommand{
			{
				Name:  "create",
				Short: "Add a person. The password comes from " + passwordEnv + " or one line on stdin, never from a flag",
				Flags: []climd.Flag{
					{Name: "data", Usage: `values as JSON, such as '{"email":"budi@example.com"}'`, Required: true},
					{Name: "verified", Usage: "fields that are proven, such as email,phone. Others can't log in yet"},
					{Name: "no-password", Usage: "for people who only log in with a code"},
				},
				Run: func(ctx context.Context, args []string, flags map[string]string) error {
					var data map[string]any
					if err := json.Unmarshal([]byte(flags["data"]), &data); err != nil || data == nil {
						return errors.New("--data must be a JSON object")
					}
					var opts []shinkai.AccountOption
					if v := flags["verified"]; v != "" {
						opts = append(opts, shinkai.WithVerified(strings.Split(v, ",")...))
					}
					if _, none := flags["no-password"]; !none {
						p, err := readPassword(os.Getenv(passwordEnv), os.Stdin)
						if err != nil {
							return err
						}
						opts = append(opts, shinkai.WithPassword(p))
					}
					return withAccounts(ctx, conf, func(a *shinkai.Accounts) error {
						id, err := a.Create(ctx, data, opts...)
						if err == nil {
							fmt.Println(id)
						}
						return err
					})
				},
			},
			{
				Name:  "verify",
				Short: "Mark an email or phone as proven, so it works for login",
				Flags: []climd.Flag{id, {Name: "field", Usage: "email, phone, ...", Required: true}},
				Run: func(ctx context.Context, args []string, flags map[string]string) error {
					return withAccount(ctx, conf, flags["id"], func(a *shinkai.Accounts, id uuid.UUID) error {
						return a.Verify(ctx, id, flags["field"])
					})
				},
			},
			{
				Name:  "unlock",
				Short: "End the blocks after wrong tries",
				Flags: []climd.Flag{id},
				Run: func(ctx context.Context, args []string, flags map[string]string) error {
					return withAccount(ctx, conf, flags["id"], func(a *shinkai.Accounts, id uuid.UUID) error {
						return a.Unlock(ctx, id)
					})
				},
			},
		},
	}
}

func withAccounts(ctx context.Context, conf config.Config, do func(*shinkai.Accounts) error) error {
	sk, _, pool, err := start(ctx, conf, os.Stderr) // stdout is for the account id
	if err != nil {
		return err
	}
	defer pool.Close()
	return do(sk.Account)
}

func withAccount(ctx context.Context, conf config.Config, id string, do func(*shinkai.Accounts, uuid.UUID) error) error {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return errors.New("--id must be a UUID")
	}
	return withAccounts(ctx, conf, func(a *shinkai.Accounts) error { return do(a, parsed) })
}

// readPassword takes the environment first, else exactly one line of in. It never cuts a password silently.
func readPassword(env string, in io.Reader) (string, error) {
	if env != "" {
		return env, nil
	}
	if f, ok := in.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			fmt.Fprint(os.Stderr, "Password (visible while you type): ")
		}
	}
	const max = 4096
	r := bufio.NewReaderSize(io.LimitReader(in, max+1), max+1)
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", errors.New("the password can't be read from stdin")
	}
	if len(line) > max || r.Buffered() > 0 {
		return "", errors.New("the password must be one line")
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if line == "" {
		return "", errors.New("no password. Set " + passwordEnv + ", send it on stdin, or use --no-password")
	}
	return line, nil
}

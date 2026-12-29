package cmd

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/moeghifar/libgo/pkg/climd"
	"github.com/moeghifar/shinkai/config"
)

func keyCommand() climd.Command {
	return climd.Command{
		Name:  "key",
		Short: "Print a new random master key. Keep it safe: without it, all logins are lost",
		Run: func(ctx context.Context, args []string, flags map[string]string) error {
			fmt.Println(newKey())
			return nil
		},
	}
}

func newKey() string {
	b := make([]byte, 32)
	rand.Read(b) // never fails, see crypto/rand
	return base64.StdEncoding.EncodeToString(b)
}

func healthCommand(conf config.Config) climd.Command {
	return climd.Command{
		Name:  "health",
		Short: "Ask the running service on this machine if it is alive, for a container",
		Run: func(ctx context.Context, args []string, flags map[string]string) error {
			scheme := "http"
			if conf.App.TLSCert != "" {
				scheme = "https"
			}
			return checkHealth(ctx, fmt.Sprintf("%s://127.0.0.1:%d/livez", scheme, conf.App.Port))
		},
	}
}

func checkHealth(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	// The certificate is for the public name, not for 127.0.0.1. Nothing secret is sent. No proxy from the environment.
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("not reachable")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("not healthy: status %d", res.StatusCode)
	}
	return nil
}

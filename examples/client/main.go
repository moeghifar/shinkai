// A command-line client that logs in like a mobile app: it makes a device key, signs every call and follows
// `next` until the server answers 200. Then it gets new tokens with a refresh, as an app does before the access
// token ends, and signs out.
//
// Start a server first, see README.md, then:
//
//	go run ./examples/client -identifier budi@example.com
//	go run ./examples/client -identifier budi@example.com -method email_otp
//
// It asks for the password, PIN and codes. What you type is visible: this is an example, not a tool for real accounts.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/moeghifar/shinkai/examples/client/device"
	shinkai "github.com/moeghifar/shinkai/pkg"
)

func main() {
	base := flag.String("url", "http://localhost:8080", "address of the server")
	method := flag.String("method", shinkai.MethodPassword, "first step: identifier_password, email_otp, phone_otp")
	identifier := flag.String("identifier", "", "email, phone or username")
	channel := flag.String("channel", "sms", "for phone_otp: sms, whatsapp")
	flag.Parse()

	if err := checkURL(*base); err != nil {
		log.Fatal(err)
	}
	dev, err := device.New()
	if err != nil {
		log.Fatal(err)
	}
	in := bufio.NewReader(os.Stdin)
	c := &client{
		base: strings.TrimRight(*base, "/"),
		http: &http.Client{
			Timeout:       30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		dev:     dev,
		channel: *channel,
		out:     os.Stdout,
		ask: func(label string) (string, error) {
			fmt.Print(label + ": ")
			line, err := in.ReadString('\n')
			return strings.TrimRight(line, "\r\n"), err
		},
	}
	signedIn, err := c.login(*method, *identifier)
	if err != nil {
		log.Fatal(err)
	}
	info, err := c.session(signedIn.AccessToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Signed in as account %s with %s, AAL%d, until %s\n",
		info.AccountID, strings.Join(info.Methods, " + "), info.AAL, info.ExpiresAt.Local().Format(time.DateTime))

	fresh, err := c.refresh(signedIn.RefreshToken)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("New tokens without a new login, until %s. A refresh works until %s\n",
		fresh.ExpiresAt.Local().Format(time.DateTime), fresh.RefreshUntil.Local().Format(time.DateTime))
	if err := c.logout(fresh.RefreshToken); err != nil {
		log.Fatal(err)
	}
	if _, err := c.session(fresh.AccessToken); err == nil {
		log.Fatal("the session still works after the logout")
	}
	fmt.Println("Signed out")
}

func checkURL(base string) error {
	u, err := url.Parse(base)
	if err != nil {
		return errors.New("-url is not a valid address")
	}
	ip, _ := netip.ParseAddr(u.Hostname())
	if u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || ip.IsLoopback()) {
		return nil
	}
	return errors.New("-url must be https, except on this machine")
}

type client struct {
	base    string
	http    *http.Client
	dev     *device.Device
	channel string
	out     io.Writer
	ask     func(label string) (string, error)
}

func (c *client) login(method, identifier string) (*shinkai.SignedIn, error) {
	first := map[string]any{
		"method":     method,
		"identifier": identifier,
		"device":     c.dev.FirstStep("mobile", time.Now()),
	}
	switch method {
	case shinkai.MethodPassword:
		password, err := c.ask("Password")
		if err != nil {
			return nil, err
		}
		first["password"] = password
	case shinkai.MethodPhoneOTP:
		first["channel"] = c.channel
	}
	body, err := json.Marshal(first)
	if err != nil {
		return nil, err
	}
	res, err := c.send("/v1/login", body, c.dev.SignCall("shinkai/v1/login", body))
	for {
		if err != nil {
			return nil, err
		}
		switch res.status {
		case http.StatusOK:
			var s shinkai.SignedIn
			if err := json.Unmarshal(res.body, &s); err != nil {
				return nil, err
			}
			if len(s.RecoveryCodes) > 0 {
				fmt.Fprintln(c.out, "Your recovery codes. You see them only now:")
				for _, code := range s.RecoveryCodes {
					fmt.Fprintln(c.out, " ", string(code))
				}
			}
			return &s, nil
		case http.StatusAccepted:
			var m shinkai.Missing
			if err := json.Unmarshal(res.body, &m); err != nil {
				return nil, err
			}
			res, err = c.next(m)
		default:
			return nil, res.problem()
		}
	}
}

func (c *client) next(m shinkai.Missing) (*answer, error) {
	method, err := c.choose(m.Next.Methods)
	if err != nil {
		return nil, err
	}
	if m.Next.Action == "setup" {
		res, err := c.withTicket("setup", m.Ticket, map[string]string{"method": method})
		if err != nil {
			return nil, err
		}
		switch res.status {
		case http.StatusNoContent:
			fmt.Fprintln(c.out, "Choose a new PIN.")
		case http.StatusAccepted:
			var s shinkai.SetupResult
			if err := json.Unmarshal(res.body, &s); err != nil {
				return nil, err
			}
			fmt.Fprintf(c.out, "Add this to your authenticator app:\n  %s\n  or type the secret %s\n", string(s.OTPAuthURL), string(s.Secret))
		default:
			return nil, res.problem()
		}
	}

	byMessage := method == shinkai.MethodEmailOTP || method == shinkai.MethodPhoneOTP
	if byMessage {
		if m.Sent == nil {
			if err := c.sendCode(m.Ticket, method); err != nil {
				return nil, err
			}
		} else {
			c.tellCode(m.Sent, m.ResendAfter)
		}
	}

	field, label := "code", "Code for "+method
	if method == shinkai.MethodPIN {
		field, label = "pin", "PIN"
	}
	for {
		value, err := c.ask(label)
		if err != nil {
			return nil, err
		}
		if value == "" {
			if byMessage {
				if err := c.sendCode(m.Ticket, method); err != nil {
					return nil, err
				}
			}
			continue
		}
		res, err := c.withTicket("step", m.Ticket, map[string]string{"method": method, field: value})
		if err != nil || !res.again() {
			return res, err
		}
		fmt.Fprintln(c.out, res.problem())
	}
}

func (c *client) choose(methods []string) (string, error) {
	known := []string{shinkai.MethodPIN, shinkai.MethodEmailOTP, shinkai.MethodPhoneOTP, shinkai.MethodAuthenticator, shinkai.MethodRecoveryCode}
	var can []string
	for _, m := range methods {
		if slices.Contains(known, m) {
			can = append(can, m)
		}
	}
	switch len(can) {
	case 0:
		return "", fmt.Errorf("this example can't do any of: %s", strings.Join(methods, ", "))
	case 1:
		return can[0], nil
	}
	for {
		m, err := c.ask("Which one? " + strings.Join(can, ", "))
		if err != nil || slices.Contains(can, m) {
			return m, err
		}
	}
}

func (c *client) sendCode(ticket shinkai.Secret, method string) error {
	fields := map[string]string{"method": method}
	if method == shinkai.MethodPhoneOTP {
		fields["channel"] = c.channel
	}
	res, err := c.withTicket("challenge", ticket, fields)
	if err != nil {
		return err
	}
	if res.status != http.StatusAccepted {
		if !res.again() {
			return res.problem()
		}
		fmt.Fprintln(c.out, res.problem())
		return nil
	}
	var r shinkai.ChallengeResult
	if err := json.Unmarshal(res.body, &r); err != nil {
		return err
	}
	c.tellCode(r.Sent, r.ResendAfter)
	return nil
}

func (c *client) tellCode(sent *bool, wait int) {
	if sent != nil && !*sent {
		fmt.Fprintf(c.out, "No code was sent, please wait %d seconds. An empty line asks again.\n", wait)
		return
	}
	fmt.Fprintf(c.out, "A code is on its way. An empty line sends a new one, possible in %d seconds.\n", wait)
}

func (c *client) withTicket(call string, ticket shinkai.Secret, fields map[string]string) (*answer, error) {
	fields["ticket"] = string(ticket)
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	return c.send("/v1/login/"+call, body, c.dev.SignCall("shinkai/v1/login/"+call, body))
}

func (c *client) send(path string, body []byte, signature string) (*answer, error) {
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Device-Signature", signature)
	return c.do(req)
}

// refresh trades the refresh token for a new pair. The device signs the body, so the token alone is useless
// to a thief. Keep the new pair: the old tokens are dead. A browser sends {"refresh_nonce": ...} and its cookie instead.
func (c *client) refresh(token shinkai.Secret) (*shinkai.SignedIn, error) {
	body, err := json.Marshal(map[string]string{"refresh_token": string(token)})
	if err != nil {
		return nil, err
	}
	res, err := c.send("/v1/session/refresh", body, c.dev.SignCall("shinkai/v1/session/refresh", body))
	if err != nil {
		return nil, err
	}
	if res.status != http.StatusOK {
		return nil, res.problem()
	}
	var s shinkai.SignedIn
	return &s, json.Unmarshal(res.body, &s)
}

// logout ends the session of this token. The refresh token names it also after the access token ran out.
func (c *client) logout(token shinkai.Secret) error {
	req, err := http.NewRequest(http.MethodPost, c.base+"/v1/logout", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	res, err := c.do(req)
	if err != nil {
		return err
	}
	if res.status != http.StatusNoContent {
		return res.problem()
	}
	return nil
}

func (c *client) session(token shinkai.Secret) (*shinkai.SessionInfo, error) {
	req, err := http.NewRequest(http.MethodGet, c.base+"/v1/session", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+string(token))
	res, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if res.status != http.StatusOK {
		return nil, res.problem()
	}
	var info shinkai.SessionInfo
	return &info, json.Unmarshal(res.body, &info)
}

func (c *client) do(req *http.Request) (*answer, error) {
	res, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	return &answer{res.StatusCode, body}, err
}

type answer struct {
	status int
	body   []byte
}

func (a *answer) code() (code, title string, retryAfter int) {
	var doc struct {
		Errors []struct {
			Code  string `json:"code"`
			Title string `json:"title"`
			Meta  struct {
				RetryAfter int `json:"retry_after"`
			} `json:"meta"`
		} `json:"errors"`
	}
	if json.Unmarshal(a.body, &doc) != nil || len(doc.Errors) == 0 {
		return "", "", 0
	}
	e := doc.Errors[0]
	return e.Code, e.Title, e.Meta.RetryAfter
}

func (a *answer) problem() error {
	code, title, wait := a.code()
	s := fmt.Sprintf("%d %s %s", a.status, code, title)
	if wait > 0 {
		s += fmt.Sprintf(" (%d seconds)", wait)
	}
	return errors.New(s)
}

func (a *answer) again() bool {
	code, _, _ := a.code()
	switch a.status {
	case http.StatusBadRequest, http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return true
	case http.StatusUnauthorized:
		return code != shinkai.CodeExpired && code != shinkai.CodePINLocked && code != shinkai.CodeMFALocked
	}
	return false
}

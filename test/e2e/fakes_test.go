package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// newCert is its own authority. The service trusts it with SSL_CERT_FILE.
func newCert(file string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "shinkai e2e"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	err = os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// message is what really arrived, by mail, SMS or WhatsApp.
type message struct {
	channel, to, subject, text, code string
	read                             bool
}

// inbox holds the messages of all people.
type inbox struct {
	mu      sync.Mutex
	list    []*message
	refused map[string]bool // receivers that the mail server refuses for now
	tries   map[string]int  // how often it refused them
	problem []string        // something a sender must never do
}

func (b *inbox) add(m message) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if m.code != "" {
		secret(m.code)
	}
	b.list = append(b.list, &m)
}

func (b *inbox) bad(s string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.problem = append(b.problem, s)
}

func (b *inbox) refuse(to string, on bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.refused[to] = on
}

func (b *inbox) refusedTries(to string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.tries[to]
}

// all returns the messages with a code, or the notices, for one receiver.
func (b *inbox) all(to string, codes bool) (out []message) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, m := range b.list {
		if m.to == to && (m.code != "") == codes {
			out = append(out, *m)
		}
	}
	return out
}

// take waits for the next unread message with a code.
func (b *inbox) take(c *C, to string) message {
	c.Helper()
	return b.wait(c, to, "a code", func(m *message) bool { return m.code != "" })
}

func (b *inbox) notice(c *C, to, subject string) message {
	c.Helper()
	return b.wait(c, to, "the notice "+subject, func(m *message) bool { return m.code == "" && strings.Contains(m.subject, subject) })
}

func (b *inbox) wait(c *C, to, what string, fits func(*message) bool) message {
	c.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		b.mu.Lock()
		for _, m := range b.list {
			if m.to == to && !m.read && fits(m) {
				m.read = true
				b.mu.Unlock()
				return *m
			}
		}
		b.mu.Unlock()
	}
	c.Fatalf("%s did not arrive", what)
	return message{}
}

const smtpUser, smtpPassword = "mailer", "smtp-kata-sandi-uji"

// serveSMTP is a small mail server. Without a certificate it doesn't offer STARTTLS.
func serveSMTP(b *inbox, cert *tls.Certificate) (net.Listener, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serveMail(b, c, cert)
		}
	}()
	return l, nil
}

func serveMail(b *inbox, c net.Conn, cert *tls.Certificate) {
	defer func() { c.Close() }()
	c.SetDeadline(time.Now().Add(time.Minute))
	r, secure, signedIn, to := bufio.NewReader(c), false, false, ""
	say := func(s string) { io.WriteString(c, s+"\r\n") }
	say("220 localhost")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		up := strings.ToUpper(line)
		if !secure && !strings.HasPrefix(up, "EHLO") && up != "STARTTLS" && up != "QUIT" {
			b.bad("smtp without encryption: " + strings.Fields(up + " -")[0])
		}
		switch {
		case strings.HasPrefix(up, "EHLO"):
			switch {
			case secure:
				say("250-localhost\r\n250 AUTH PLAIN")
			case cert != nil:
				say("250-localhost\r\n250 STARTTLS")
			default:
				say("250-localhost\r\n250 AUTH PLAIN")
			}
		case up == "STARTTLS" && cert != nil:
			say("220 go")
			t := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{*cert}})
			if t.Handshake() != nil {
				return
			}
			c, r, secure = t, bufio.NewReader(t), true
		case strings.HasPrefix(up, "AUTH PLAIN "):
			v, _ := base64.StdEncoding.DecodeString(line[len("AUTH PLAIN "):])
			if signedIn = string(v) == "\x00"+smtpUser+"\x00"+smtpPassword; signedIn {
				say("235 ok")
			} else {
				say("535 no")
			}
		case strings.HasPrefix(up, "MAIL FROM:") && signedIn:
			say("250 ok")
		case strings.HasPrefix(up, "RCPT TO:") && signedIn:
			if to != "" {
				b.bad("smtp: more than one receiver")
			}
			to = strings.Trim(line[len("RCPT TO:"):], "<> ")
			b.mu.Lock()
			no := b.refused[to]
			if no {
				b.tries[to]++
			}
			b.mu.Unlock()
			if no {
				to = ""
				say("451 later")
				continue
			}
			say("250 ok")
		case up == "DATA" && to != "":
			say("354 go")
			var raw bytes.Buffer
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				raw.WriteString(strings.TrimPrefix(l, "."))
			}
			m, err := readMail(raw.Bytes())
			if err != nil || m.to != to {
				b.bad(fmt.Sprintf("smtp: unreadable mail or another receiver in the header: %v", err))
			}
			b.add(m)
			to = ""
			say("250 ok")
		case up == "QUIT":
			say("221 bye")
			return
		default:
			say("502 no")
		}
	}
}

var codeLine = regexp.MustCompile(`\b\d{6}\b`)

func readMail(raw []byte) (message, error) {
	out := message{channel: "email"}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return out, err
	}
	all, err := m.Header.AddressList("To")
	if err != nil || len(all) != 1 || len(m.Header["To"]) != 1 || m.Header.Get("Cc") != "" || m.Header.Get("Bcc") != "" {
		return out, fmt.Errorf("receivers: %v", err)
	}
	out.to = all[0].Address
	if out.subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil {
		return out, err
	}
	_, p, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		return out, err
	}
	parts := multipart.NewReader(m.Body, p["boundary"])
	text, err := parts.NextPart()
	if err != nil {
		return out, err
	}
	b, err := io.ReadAll(text) // quoted-printable is undone by multipart
	out.text = string(b)
	out.code = codeLine.FindString(out.text)
	return out, err
}

const apiKey = "kunci-api-uji-7Qx"

// serveAPI is the provider for SMS and WhatsApp, with https.
func serveAPI(b *inbox, cert tls.Certificate) *httptest.Server {
	mux := http.NewServeMux()
	take := func(channel string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var in map[string]string
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || r.Header.Get("Authorization") != "Bearer "+apiKey {
				b.bad(channel + ": wrong request to the provider")
				http.Error(w, "no", http.StatusBadRequest)
				return
			}
			b.add(message{channel: channel, to: in["to"], text: in["text"], code: codeLine.FindString(in["text"] + in["code"])})
		}
	}
	mux.HandleFunc("POST /sms", take("sms"))
	mux.HandleFunc("POST /whatsapp", take("whatsapp"))
	mux.HandleFunc("POST /moved", func(w http.ResponseWriter, r *http.Request) {
		b.add(message{channel: "moved", to: "moved"})
		http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/target", func(http.ResponseWriter, *http.Request) { b.bad("a redirect of the provider was followed") })
	s := httptest.NewUnstartedServer(mux)
	s.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	return s
}

// wire is a TCP proxy in front of PostgreSQL that can be cut.
type wire struct {
	l      net.Listener
	target string
	mu     sync.Mutex
	cut    bool
	conns  map[net.Conn]bool
}

func newWire(target string) (*wire, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	w := &wire{l: l, target: target, conns: map[net.Conn]bool{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go w.join(c)
		}
	}()
	return w, nil
}

func (w *wire) join(c net.Conn) {
	defer c.Close()
	d, err := net.Dial("tcp", w.target)
	if err != nil {
		return
	}
	defer d.Close()
	w.mu.Lock()
	if w.cut {
		w.mu.Unlock()
		return
	}
	w.conns[c], w.conns[d] = true, true
	w.mu.Unlock()
	go func() { io.Copy(d, c); d.Close() }()
	io.Copy(c, d)
}

func (w *wire) set(cut bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cut = cut
	if cut {
		for c := range w.conns {
			c.Close()
		}
		clear(w.conns)
	}
}

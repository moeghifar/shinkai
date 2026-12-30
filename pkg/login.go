package shinkai

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Login is every way to log in. All rules are here, so HTTP and direct calls can't differ.
type Login struct{ s *Shinkai }

// Options is the same for everybody.
func (l *Login) Options() Options {
	var o Options
	for _, x := range l.s.set.Login.Options {
		o.FirstSteps = append(o.FirstSteps, x.Steps[0])
	}
	for _, x := range l.s.set.Identity.Identifiers {
		o.Identifiers = append(o.Identifiers, x.Field)
	}
	if p := l.s.set.Methods.PhoneOTP; p != nil {
		o.PhoneChannels = p.Channels
	}
	return o
}

// device is what the request proved about the client.
type device struct {
	typ  string
	key  []byte
	hash []byte // SHA-256 of key
}

func clientIP(ip string) (netip.Addr, error) {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.IsUnspecified() {
		return a, invalid("", errors.New("the IP of the client is missing"))
	}
	return a.Unmap().WithZone(""), nil
}

// Start is the first step. The body is a LoginInput.
func (l *Login) Start(ctx context.Context, c SignedCall) (*LoginResult, error) {
	return call(ctx, l.s, "login", CodeFailed, func(ctx context.Context, ev *Event) (*LoginResult, error) { return l.start(ctx, ev, c) })
}

func (l *Login) start(ctx context.Context, ev *Event, c SignedCall) (*LoginResult, error) {
	s := l.s
	ip, err := clientIP(c.IP)
	if err != nil {
		return nil, err
	}
	ev.IP = ip.String()
	var in LoginInput
	ev.Reason = "bad_request"
	if err := strictJSON(c.Body, &in); err != nil {
		return nil, invalid("", err)
	}
	if t := in.Device.Type; t != "web" && t != "mobile" {
		return nil, invalid("/device/type", nil)
	} else if c.Web != (t == "web") {
		ev.Reason = "origin"
		return nil, fail(CodeOriginForbidden, nil)
	}
	ev.Reason = ""
	if _, ok := s.rules.option(in.Method); !ok {
		return nil, fail(CodeMethodOff, nil)
	}
	ev.Method = in.Method
	dev, err := s.firstDevice(in, c)
	if err != nil {
		return nil, err
	}
	if n := s.limit.login(ip); n > 0 {
		ev.Reason = "ip_limit"
		return nil, wait(CodeRateLimited, n)
	}
	if in.Method == MethodPassword {
		return l.password(ctx, ev, in, dev, ip)
	}
	return l.firstCode(ctx, ev, in, dev, ip)
}

// firstDevice checks the fields, then that the key in the body signed exactly this body.
func (s *Shinkai) firstDevice(in LoginInput, c SignedCall) (*device, error) {
	d := in.Device
	bad := func(field string) error { return invalid("/device/"+field, nil) }
	if len(in.Identifier) > 512 || strings.ContainsAny(in.Identifier, "\r\n") {
		return nil, invalid("/identifier", nil)
	}
	if len(in.Password) > 4096 || in.Method != MethodPassword && in.Password != "" || in.Method == MethodPassword && in.Password == "" {
		return nil, invalid("/password", nil)
	}
	if in.Method == MethodPassword && (in.Channel != "" || in.Locale != "") || in.Method == MethodEmailOTP && in.Channel != "" {
		return nil, invalid("", errors.New("field of another method"))
	}
	key, ok := decode64(d.Key, 65)
	if !ok || !validKey(key) {
		return nil, bad("key")
	}
	sum := sha256.Sum256(c.Body)
	if !verifyDevice(key, c.Signature, "shinkai/v1/login", base64.RawURLEncoding.EncodeToString(sum[:])) {
		return nil, invalid("", errors.New("Device-Signature is not of this key over this body"))
	}
	at, err := time.Parse(time.RFC3339, d.SignedAt)
	now := time.Now()
	if skew := s.set.Session.DeviceClockSkew.D(); err != nil || now.Sub(at).Abs() > skew {
		e := invalid("/device/signed_at", nil)
		e.Meta = map[string]any{"server_time": now.UTC().Format(time.RFC3339)}
		return nil, e
	}
	h := sha256.Sum256(key)
	return &device{d.Type, key, h[:]}, nil
}

func decode64(v string, size int) ([]byte, bool) {
	if len(v) != base64.RawURLEncoding.EncodedLen(size) {
		return nil, false
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return b, err == nil && len(b) == size
}

func validKey(key []byte) bool {
	_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	return err == nil
}

// verifyDevice checks an ECDSA P-256 signature (r and s, 32 bytes each) over the lines.
func verifyDevice(key []byte, signature string, lines ...string) bool {
	sig, ok := decode64(signature, 64)
	if !ok {
		return false
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key)
	if err != nil {
		return false
	}
	h := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

// orNil turns "no row" into a nil account: unknown is a normal case here.
func orNil(a *Account, err error) (*Account, error) {
	if errors.Is(err, ErrNoRow) {
		return nil, nil
	}
	return a, err
}

func (l *Login) password(ctx context.Context, ev *Event, in LoginInput, dev *device, ip netip.Addr) (*LoginResult, error) {
	s := l.s
	field, clean, ok := s.id.resolve(in.Identifier)
	if !ok {
		field, clean = "", in.Identifier // fits no field: goes on as an unknown address
	}
	lookup := s.lookup(field, clean)
	a, err := orNil(s.store.AccountByIdentifier(ctx, field, lookup, dev.hash))
	if err != nil {
		return nil, err
	}
	known := a != nil && a.KnownDevice
	if a != nil {
		ev.AccountID = a.ID
	}
	if !known {
		if n := max(s.limit.blocked(ip), s.limit.pair(ip, lookup)); n > 0 {
			ev.Reason = "ip_limit"
			return nil, wait(CodeRateLimited, n)
		}
	}
	c := s.counter(MethodPassword, lookup, a, dev.hash)
	try, err := s.store.Count(ctx, c.kind, c.hash, c.rule)
	if err != nil {
		return nil, err
	}
	if !try.OK {
		ev.Reason = "blocked"
		return nil, blocked(CodeRateLimited, try)
	}
	sealed, owner := s.dummy, ""
	if a != nil && a.PasswordHash != nil {
		sealed, owner = *a.PasswordHash, a.ID.String()
	}
	encoded, err := s.keys.open("shinkai_accounts", "password_hash", owner, sealed)
	if err != nil {
		return nil, err
	}
	pw := normalize(string(in.Password))
	right, outdated, err := s.hash.verify(ctx, who{ip, known}, pw, string(encoded))
	if err != nil {
		if IsCode(err, CodeBusy) { // nothing was checked
			return nil, errors.Join(err, s.store.TakeBack(ctx, c.kind, c.hash, try.Tries))
		}
		return nil, err
	}
	switch {
	case a == nil:
		ev.Reason = "unknown_identifier"
	case a.PasswordHash == nil:
		ev.Reason = "no_password"
	case !right:
		ev.Reason = "wrong_password"
	case a.Status != "active":
		ev.Reason = "status_" + a.Status
	}
	if ev.Reason != "" {
		s.lock(ctx, c, a, try)
		s.limit.failed(ip)
		return nil, fail(CodeInvalid, nil)
	}
	if outdated {
		s.rehash(ctx, a, who{ip, known}, pw)
	}
	r := &LoginRow{FirstMethod: MethodPassword, Done: []string{MethodPassword}, DeviceType: dev.typ, DeviceKey: dev.key, AccountID: &a.ID, LoginVersion: a.LoginVersion}
	return l.next(ctx, ev, r, dev.hash, &taken{c, try.Tries}, nil)
}

// rehash stores the same password in the current form. The login goes on if it fails.
func (s *Shinkai) rehash(ctx context.Context, a *Account, w who, pw string) {
	enc, err := s.hash.make(ctx, w, pw)
	if err != nil {
		return
	}
	sealed, key, err := s.keys.seal("shinkai_accounts", "password_hash", a.ID.String(), []byte(enc))
	if err == nil {
		err = s.store.Rehash(ctx, a.ID, *a.PasswordHash, sealed, key)
	}
	if err != nil && !errors.Is(err, ErrNoRow) {
		s.log.WarnContext(ctx, "shinkai: password not stored in the new form", "error", err.Error())
	}
}

// firstCode starts a login with a code by message. Everything is the same for an unknown address, only nothing is sent.
func (l *Login) firstCode(ctx context.Context, ev *Event, in LoginInput, dev *device, ip netip.Addr) (*LoginResult, error) {
	s := l.s
	field, clean, ok := s.id.resolve(in.Identifier)
	if !ok || s.id.typeOf(field) != addressType(in.Method) {
		return nil, invalid("/identifier", nil)
	}
	channel, err := s.channel(in.Method, in.Channel)
	if err != nil {
		return nil, err
	}
	if n := s.limit.code(ip); n > 0 {
		ev.Reason = "ip_limit"
		return nil, wait(CodeRateLimited, n)
	}
	lookup := s.lookup(field, clean)
	a, err := orNil(s.store.AccountByIdentifier(ctx, field, lookup, dev.hash))
	if err != nil {
		return nil, err
	}
	ticket, hash := newToken()
	r := LoginRow{TicketHash: hash, FirstMethod: in.Method, DeviceType: dev.typ, DeviceKey: dev.key, Lookup: lookup, Channel: channel, Locale: s.msg.locale(in.Locale)}
	ask := codeAsk{Method: in.Method, Ticket: hash, Lookup: lookup, Lane: "open", Channel: channel, Purpose: "login", Locale: r.Locale}
	ev.Reason = "unknown_identifier"
	if a != nil {
		ev.AccountID, ev.Reason = a.ID, ""
		r.AccountID, r.LoginVersion, ask.AccountID = &a.ID, a.LoginVersion, &a.ID
		if a.KnownDevice {
			ask.Lane = "proven"
		}
		if a.Status == "active" {
			ask.Address = clean
		} else {
			ev.Reason = "status_" + a.Status
		}
		if in.Locale == "" {
			ask.Locale = s.msg.locale(a.Locale)
		}
	}
	m := &Missing{Ticket: ticket, ExpiresIn: seconds(s.set.Login.TicketTTL.D()), Next: Next{actVerify, []string{in.Method}}, Sent: new(bool)}
	err = s.store.Tx(ctx, func(tx Store) error {
		if err := tx.InsertLogin(ctx, r, s.set.Login.TicketTTL.D()); err != nil {
			return err
		}
		*m.Sent, m.ResendAfter, err = s.msg.ask(ctx, tx, ask)
		return err
	})
	if err != nil {
		return nil, err
	}
	s.msg.wake()
	ev.Result = "pending"
	return &LoginResult{Missing: m}, nil
}

func addressType(method string) string {
	if method == MethodPhoneOTP {
		return "phone"
	}
	return "email"
}

func (s *Shinkai) channel(method, wish string) (string, error) {
	if method != MethodPhoneOTP {
		if wish != "" {
			return "", invalid("/channel", nil)
		}
		return "email", nil
	}
	all := s.set.Methods.PhoneOTP.Channels
	if wish == "" {
		return all[0], nil
	}
	if !slices.Contains(all, wish) {
		return "", invalid("/channel", nil)
	}
	return wish, nil
}

func (s *Shinkai) lookup(field, clean string) []byte {
	return s.keys.hash("identifier", []byte(field), []byte(clean))
}

func seconds(d time.Duration) int { return int((d + time.Second - 1) / time.Second) }

// ---- calls with a ticket

type ticketBody struct {
	Ticket  string `json:"ticket"`
	Method  string `json:"method"`
	PIN     string `json:"pin,omitempty"`
	Code    string `json:"code,omitempty"`
	Channel string `json:"channel,omitempty"`
}

// ticket is a running login whose device has signed exactly this call and body.
type ticket struct {
	body ticketBody
	row  *LoginRow
	acc  *Account // nil: unknown address
	dev  []byte   // hash of the device key
	ip   netip.Addr
}

func (l *Login) open(ctx context.Context, ev *Event, c SignedCall, name string) (*ticket, error) {
	s, t := l.s, &ticket{}
	var err error
	if t.ip, err = clientIP(c.IP); err != nil {
		return nil, err
	}
	ev.IP = t.ip.String()
	if n := s.limit.login(t.ip); n > 0 {
		ev.Reason = "ip_limit"
		return nil, wait(CodeRateLimited, n)
	}
	if err := strictJSON(c.Body, &t.body); err != nil {
		return nil, invalid("", err)
	}
	b := t.body
	pin, code := b.Method == MethodPIN, b.Method == MethodAuthenticator || b.Method == MethodRecoveryCode || b.Method == MethodEmailOTP || b.Method == MethodPhoneOTP
	step := name == "step"
	if !pin && !code || (b.PIN != "") != (step && pin) || (b.Code != "") != (step && code) || b.Channel != "" && name != "challenge" {
		return nil, invalid("", errors.New("fields don't fit the method"))
	}
	ev.Method = b.Method
	expired := func(reason string) error { ev.Reason = reason; return fail(CodeExpired, nil) }
	h := tokenHash(b.Ticket)
	if h == nil {
		return nil, expired("bad_ticket")
	}
	if t.row, err = s.store.Login(ctx, h); errors.Is(err, ErrNoRow) {
		return nil, expired("unknown_ticket")
	} else if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(c.Body)
	if !verifyDevice(t.row.DeviceKey, c.Signature, "shinkai/v1/login/"+name, base64.RawURLEncoding.EncodeToString(sum[:])) {
		return nil, expired("wrong_device")
	}
	if c.Web != (t.row.DeviceType == "web") {
		return nil, fail(CodeOriginForbidden, nil)
	}
	d := sha256.Sum256(t.row.DeviceKey)
	t.dev = d[:]
	if t.row.AccountID == nil {
		return t, nil
	}
	ev.AccountID = *t.row.AccountID
	if t.acc, err = s.store.AccountByID(ctx, *t.row.AccountID, t.dev); err != nil {
		if errors.Is(err, ErrNoRow) {
			return nil, expired("account_gone")
		}
		return nil, err
	}
	// Until the first step is proven, no answer depends on the account.
	if len(t.row.Done) > 0 && !current(t.acc, t.row) {
		return nil, expired("account_changed")
	}
	return t, nil
}

func current(a *Account, r *LoginRow) bool {
	return a.Status == "active" && a.LoginVersion == r.LoginVersion
}

// needs is what the login of this account needs now.
func (s *Shinkai) needs(r *LoginRow, a *Account) (string, []string) {
	return s.rules.need(r.FirstMethod, r.Done, s.owns(a))
}

func (s *Shinkai) owns(a *Account) (h has) {
	if a == nil {
		return
	}
	for f := range a.Verified {
		h.Email = h.Email || s.id.typeOf(f) == "email"
		h.Phone = h.Phone || s.id.typeOf(f) == "phone"
	}
	for _, k := range a.Factors {
		h.Factors = append(h.Factors, map[string]string{"totp": MethodAuthenticator, "passkey": MethodPasskey, "device": MethodDeviceLock}[k])
	}
	h.PIN = a.PINHash != nil
	_, left := s.set.MFA.Migration.grace(a.CreatedAt, time.Now(), a.GraceLogins)
	h.Grace = left > 0
	return h
}

// Challenge sends a code, or sends it again.
func (l *Login) Challenge(ctx context.Context, c SignedCall) (*ChallengeResult, error) {
	return call(ctx, l.s, "challenge", CodeFailed, func(ctx context.Context, ev *Event) (*ChallengeResult, error) {
		s := l.s
		t, err := l.open(ctx, ev, c, "challenge")
		if err != nil {
			return nil, err
		}
		m := t.body.Method
		if act, methods := s.needs(t.row, t.acc); act != actVerify || !slices.Contains(methods, m) || addressMethod(m) == "" {
			return nil, invalid("/method", nil)
		}
		if n := s.limit.code(t.ip); n > 0 {
			ev.Reason = "ip_limit"
			return nil, wait(CodeRateLimited, n)
		}
		wish := t.body.Channel
		if wish == "" && m == t.row.FirstMethod && m == MethodPhoneOTP {
			wish = t.row.Channel
		}
		channel, err := s.channel(m, wish)
		if err != nil {
			return nil, err
		}
		ask := codeAsk{Method: m, Ticket: t.row.TicketHash, Lookup: t.row.Lookup, Lane: "open", AccountID: t.row.AccountID, Channel: channel, Purpose: s.purpose(t.row, m), Locale: s.msg.locale(t.row.Locale)}
		if t.acc != nil {
			if t.row.Locale == "" {
				ask.Locale = s.msg.locale(t.acc.Locale)
			}
			if len(t.row.Done) > 0 || t.acc.KnownDevice {
				ask.Lane = "proven"
			}
			if lookup, addr, err := s.address(ctx, t.acc, m, t.row); err != nil {
				return nil, err
			} else if t.acc.Status == "active" && addr != "" {
				ask.Lookup, ask.Address = lookup, addr
			}
		}
		out := &ChallengeResult{Sent: new(bool)}
		err = s.store.Tx(ctx, func(tx Store) error {
			r, err := tx.LockLogin(ctx, t.row.TicketHash)
			if err != nil {
				return expiredRow(err)
			}
			if len(r.Done) != len(t.row.Done) {
				return fail(CodeExpired, nil)
			}
			*out.Sent, out.ResendAfter, err = s.msg.ask(ctx, tx, ask)
			return err
		})
		if err != nil {
			return nil, err
		}
		s.msg.wake()
		return out, nil
	})
}

func addressMethod(m string) string {
	if m == MethodEmailOTP || m == MethodPhoneOTP {
		return m
	}
	return ""
}

// purpose: a code that the option asks for is a login step; every other one confirms adding a PIN or MFA method.
func (s *Shinkai) purpose(r *LoginRow, method string) string {
	if o, _ := s.rules.option(r.FirstMethod); slices.Contains(o.Steps, method) {
		return "login"
	}
	return "confirm"
}

// address is where a code goes: in the first step what was typed, later the first verified address of the kind.
func (s *Shinkai) address(ctx context.Context, a *Account, method string, r *LoginRow) ([]byte, string, error) {
	for _, f := range s.set.Identity.Identifiers {
		h, ok := a.Verified[f.Field]
		if !ok || f.Type != addressType(method) || len(r.Done) == 0 && !slices.Equal(h, r.Lookup) {
			continue
		}
		v, err := s.values(ctx, s.store, a.ID)
		if err != nil {
			return nil, "", err
		}
		text, _ := v[f.Field].(string)
		return h, text, nil
	}
	return nil, "", nil
}

func expiredRow(err error) error {
	if errors.Is(err, ErrNoRow) {
		return fail(CodeExpired, nil)
	}
	return err
}

// Setup starts adding a PIN or MFA method that is needed but missing. nil result: there is nothing to show.
func (l *Login) Setup(ctx context.Context, c SignedCall) (*SetupResult, error) {
	return call(ctx, l.s, "setup", CodeFailed, func(ctx context.Context, ev *Event) (*SetupResult, error) {
		s := l.s
		t, err := l.open(ctx, ev, c, "setup")
		if err != nil {
			return nil, err
		}
		if act, methods := s.needs(t.row, t.acc); act != actSetup || !slices.Contains(methods, t.body.Method) {
			return nil, invalid("/method", nil)
		}
		if t.body.Method == MethodPIN {
			return nil, nil
		}
		secret, params, text, url := newTOTP(s.set.Methods.Authenticator, s.set.ServiceName)
		f := Factor{ID: uuid.Must(uuid.NewV7()), AccountID: t.acc.ID, Kind: "totp", Status: "pending"}
		sealed, key, err := s.keys.seal("shinkai_factors", "secret", factorOwner(&f), secret)
		if err != nil {
			return nil, err
		}
		f.Secret, f.KeyID = &sealed, &key
		if f.Params, err = json.Marshal(params); err != nil {
			return nil, err
		}
		err = s.store.Tx(ctx, func(tx Store) error {
			r, err := tx.LockLogin(ctx, t.row.TicketHash)
			if err != nil {
				return expiredRow(err)
			}
			a, err := tx.LockAccount(ctx, t.acc.ID, t.dev)
			if err != nil {
				return expiredRow(err)
			}
			if act, _ := s.needs(r, a); !current(a, r) || act != actSetup {
				return fail(CodeExpired, nil)
			}
			if err := tx.InsertFactor(ctx, f); err != nil {
				return err
			}
			return tx.SetSetupFactor(ctx, r.TicketHash, f.ID)
		})
		if err != nil {
			return nil, err
		}
		return &SetupResult{Secret: Secret(text), OTPAuthURL: Secret(url)}, nil
	})
}

package shinkai

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/moeghifar/libgo/pkg/xerr"
)

// Accounts are Go functions for your own signup and admin pages. Your code must check who may call them.
type Accounts struct{ s *Shinkai }

type AccountOption func(*accountOptions)
type accountOptions struct {
	verified     []string
	password     Secret
	passwordHash string
	locale       string
}

// WithVerified marks identifiers as proven, such as "email". Only say so if you have proven it.
func WithVerified(fields ...string) AccountOption {
	return func(o *accountOptions) { o.verified = fields }
}
func WithPassword(p string) AccountOption     { return func(o *accountOptions) { o.password = Secret(p) } }
func WithPasswordHash(h string) AccountOption { return func(o *accountOptions) { o.passwordHash = h } } // import
func WithLocale(l string) AccountOption       { return func(o *accountOptions) { o.locale = l } }

// Create adds a person. values follow identity.schema. An email or phone works for login only
// when it is proven: see WithVerified.
func (a *Accounts) Create(ctx context.Context, values map[string]any, opts ...AccountOption) (uuid.UUID, error) {
	s, id := a.s, uuid.Must(uuid.NewV7())
	n, err := s.newAccount(ctx, id, values, opts) // hashing takes time: not inside the transaction
	err = a.change(ctx, id, "create", func(tx Store) error {
		if err != nil {
			return err
		}
		return tx.InsertAccount(ctx, n)
	})
	if err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func (s *Shinkai) newAccount(ctx context.Context, id uuid.UUID, values map[string]any, opts []AccountOption) (NewAccount, error) {
	n := NewAccount{ID: id, Status: "active", Data: map[string]string{}}
	var o accountOptions
	for _, f := range opts {
		f(&o)
	}
	doc, err := s.id.merge(nil, values)
	if err != nil {
		return n, err
	}
	if o.locale != "" {
		n.Locale = s.msg.locale(o.locale)
	}
	for _, f := range s.set.Identity.Identifiers {
		if v, ok := doc[f.Field].(string); ok {
			n.Identifiers = append(n.Identifiers, NewIdentifier{f.Field, s.lookup(f.Field, v),
				f.Type != "email" && f.Type != "phone" || slices.Contains(o.verified, f.Field)})
		}
	}
	if len(n.Identifiers) == 0 {
		return n, fail(CodeAccountInvalid, errors.New("no identifier"))
	}
	for _, f := range o.verified {
		if !slices.ContainsFunc(n.Identifiers, func(x NewIdentifier) bool { return x.Field == f }) {
			return n, fail(CodeAccountInvalid, errors.New("WithVerified: no such identifier"))
		}
	}
	enc := o.passwordHash
	if o.password != "" {
		pw := normalize(string(o.password))
		if enc != "" || s.set.Methods.Password == nil {
			return n, fail(CodeAccountInvalid, errors.New("password and hash, or passwords are off"))
		}
		if err := checkNewPassword(s.set.Methods.Password, s.set.ServiceName, pw, texts(doc)); err != nil {
			return n, err
		}
		if enc, err = s.hash.make(ctx, who{}, pw); err != nil {
			return n, err
		}
	} else if enc != "" {
		start := time.Now()
		if _, _, err := s.hash.verify(ctx, who{}, "", enc); IsCode(err, CodeBusy) {
			return n, err
		} else if err != nil { // a form we can't read
			return n, fail(CodeAccountInvalid, err)
		}
		if time.Since(start) > s.set.Login.MinAnswerTime.D()/3 { // several at once wait for each other
			s.log.WarnContext(ctx, "shinkai: this imported password form is slow for this login.min_answer_time: until the first login, answer times can show that the address has an account")
		}
	}
	for k, v := range doc {
		b, err := json.Marshal(v)
		if err != nil {
			return n, err
		}
		if n.Data[k], n.KeyID, err = s.keys.seal("shinkai_identity", k, id.String(), b); err != nil {
			return n, err
		}
	}
	if enc != "" {
		sealed, key, err := s.keys.seal("shinkai_accounts", "password_hash", id.String(), []byte(enc))
		if err != nil {
			return n, err
		}
		n.PasswordHash, n.KeyID = &sealed, key
	}
	return n, nil
}

// Find returns the account with this proven email, phone or username, written in full. Its error tells whether an
// address has an account: only for your own staff, never for a public page.
func (a *Accounts) Find(ctx context.Context, identifier string) (uuid.UUID, error) {
	field, clean, ok := a.s.id.resolve(identifier)
	if !ok {
		return uuid.Nil, fail(CodeAccountMissing, errors.New("fits no identifier"))
	}
	acc, err := a.s.store.AccountByIdentifier(ctx, field, a.s.lookup(field, clean), nil)
	switch {
	case errors.Is(err, ErrNoRow):
		return uuid.Nil, fail(CodeAccountMissing, err)
	case err != nil:
		return uuid.Nil, fail(CodeAccountFailed, err)
	}
	return acc.ID, nil
}

// Verify marks an identifier as proven. ErrTaken: another account has proven the same value first.
func (a *Accounts) Verify(ctx context.Context, id uuid.UUID, field string) error {
	return a.change(ctx, id, "verify", func(tx Store) error { return tx.VerifyIdentifier(ctx, id, field) })
}

// Unlock ends every block after wrong tries.
func (a *Accounts) Unlock(ctx context.Context, id uuid.UUID) error {
	return a.change(ctx, id, "unlock", func(tx Store) error { return a.unlock(ctx, tx, id, allMethods) })
}

var allMethods = []string{MethodPassword, MethodEmailOTP, MethodPhoneOTP, MethodPIN, MethodAuthenticator, MethodRecoveryCode}

func (a *Accounts) unlock(ctx context.Context, tx Store, id uuid.UUID, methods []string) error {
	s := a.s
	acc, err := tx.LockAccount(ctx, id, nil)
	if err != nil {
		return err
	}
	if err := s.clear(ctx, tx, acc, nil, methods, true); err != nil {
		return err
	}
	devices, err := tx.Devices(ctx, id)
	if err != nil {
		return err
	}
	acc.KnownDevice = true
	for _, d := range devices {
		if err := s.clear(ctx, tx, acc, d, methods, true); err != nil {
			return err
		}
	}
	return nil
}

// ResetPIN removes the PIN, forgets the known devices and ends all sessions.
func (a *Accounts) ResetPIN(ctx context.Context, id uuid.UUID) error {
	return a.change(ctx, id, "reset_pin", func(tx Store) error {
		if err := a.unlock(ctx, tx, id, []string{MethodPIN}); err != nil {
			return err
		}
		return errors.Join(tx.SetPIN(ctx, id, nil, 0), tx.ForgetDevices(ctx, id), tx.EndSessions(ctx, id))
	})
}

// ResetMFA removes all MFA methods and recovery codes, forgets the known devices and ends all sessions.
func (a *Accounts) ResetMFA(ctx context.Context, id uuid.UUID) error {
	return a.change(ctx, id, "reset_mfa", func(tx Store) error {
		if err := a.unlock(ctx, tx, id, []string{MethodAuthenticator, MethodRecoveryCode}); err != nil {
			return err
		}
		return errors.Join(tx.DeleteFactors(ctx, id), tx.ForgetDevices(ctx, id), tx.EndSessions(ctx, id))
	})
}

// change runs one function of this page in a transaction, with one event.
func (a *Accounts) change(ctx context.Context, id uuid.UUID, reason string, fn func(Store) error) error {
	ev := Event{Action: "account", Reason: reason, Result: "ok", AccountID: id}
	err := a.s.store.Tx(ctx, fn)
	var e *xerr.Error
	switch {
	case err == nil || errors.As(err, &e):
	case errors.Is(err, ErrNoRow):
		err = fail(CodeAccountMissing, err)
	case !errors.Is(err, ErrTaken):
		err = fail(CodeAccountFailed, err)
	}
	if err != nil {
		if ev.Result = xerr.CodeOf(err); errors.Is(err, ErrTaken) {
			ev.Result = "taken"
		}
		ev.Err = err
	}
	a.s.emit(ctx, ev)
	return err
}

// values opens all values of a person.
func (s *Shinkai) values(ctx context.Context, st Store, id uuid.UUID) (map[string]any, error) {
	data, err := st.Identity(ctx, id)
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, sealed := range data {
		b, err := s.keys.open("shinkai_identity", k, id.String(), sealed)
		if err != nil {
			return nil, err
		}
		var v any
		if err := json.Unmarshal(b, &v); err != nil {
			return nil, errors.New("a stored value can't be read")
		}
		out[k] = v
	}
	return out, nil
}

// texts are all text values, at any depth: a new password or PIN must not contain them.
func texts(v any) (out []string) {
	switch x := v.(type) {
	case string:
		out = append(out, x)
	case []any:
		for _, e := range x {
			out = append(out, texts(e)...)
		}
	case map[string]any:
		for _, e := range x {
			out = append(out, texts(e)...)
		}
	}
	return out
}

package shinkai

import (
	"context"

	"github.com/google/uuid"
)

// Senders deliver messages. See SendersFrom.
type Senders struct{ Email, SMS, WhatsApp Sender }

// Sender delivers one message. Wrap an error in Permanent if trying again is useless.
type Sender interface {
	Send(ctx context.Context, m Message) error
}

// Message has everything a provider may need. Code is empty in a notice.
type Message struct {
	ID, To, Subject, Text, HTML string
	Locale, Purpose             string
	Code                        Secret
}

type Permanent struct{ Err error }

func (p Permanent) Error() string { return p.Err.Error() }
func (p Permanent) Unwrap() error { return p.Err }

// SendersFrom builds the senders of the config. getenv gives the secrets, usually os.Getenv.
func SendersFrom(d DeliverySettings, getenv func(string) string) (Senders, error) {
	return Senders{}, errTodo
}

type messenger struct{ s *Shinkai }

// newMessenger loads and checks the templates and the delivery settings.
func newMessenger(s *Shinkai, senders Senders) (*messenger, error) { return nil, errTodo }

// codeAsk is a request for a code. Address "" = unknown person: the same rows and answers, nothing is sent.
type codeAsk struct {
	Method    string // email_otp, phone_otp
	Ticket    []byte // hash
	Lookup    []byte
	Lane      string // open, proven
	AccountID *uuid.UUID
	Channel   string
	Purpose   string // login, confirm
	Address   string
	Locale    string
}

// ask takes the sending place and starts the code. tx must hold the lock on the login row.
func (m *messenger) ask(ctx context.Context, tx Store, a codeAsk) (sent bool, resendAfter int, err error) {
	return false, 0, errTodo
}

// check counts the try for the code, then for the address (c), then compares.
// Wrong, used or expired: CodeCodeInvalid. Blocked: CodeRateLimited. The caller ends the code after success (EndCode).
func (m *messenger) check(ctx context.Context, l *LoginRow, method, purpose, code string, c counter) (Counted, error) {
	return Counted{}, errTodo
}

// notice queues a security notice in the transaction of the change. No verified email or switched off: only an event.
func (m *messenger) notice(ctx context.Context, tx Store, a *Account, name, detail string) error {
	return errTodo
}

// run sends codes and notices until ctx ends.
func (m *messenger) run(ctx context.Context) error { return errTodo }

// locale returns the wish if it is configured, else the default.
func (m *messenger) locale(wish string) string { return "en" }

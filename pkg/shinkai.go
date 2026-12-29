// Package shinkai is a slim authentication service that you import: login with password, codes, PIN and MFA,
// on PostgreSQL. Start with New.
package shinkai

import (
	"context"
	"errors"
	"log/slog"
)

// Config starts Shinkai. Shinkai never reads environment variables itself.
type Config struct {
	Store             Store
	MasterKey         []byte    // 32 random bytes, kept away from the database
	PreviousMasterKey []byte    // only while changing the master key
	Settings          *Settings // from ParseSettings; nil = defaults
	Senders           Senders
	OnEvent           func(context.Context, Event) // your audit log
	Logger            *slog.Logger                 // nil = slog.Default()
}

type Shinkai struct {
	Login   *Login
	Session *Sessions
	Account *Accounts

	set     *Settings
	store   Store
	log     *slog.Logger
	onEvent func(context.Context, Event)
	id      *identity
	keys    *protector
	hash    *hasher
	limit   *limiter
	msg     *messenger
}

var errTodo = errors.New("shinkai: not built")

// New checks everything and loads the keys. The tables must exist, see Migrate.
func New(ctx context.Context, c Config) (*Shinkai, error) { return nil, errTodo }

// Run sends messages and cleans up every hour, until ctx ends. Start it once per process.
func (s *Shinkai) Run(ctx context.Context) error { return errTodo }

type Login struct{ s *Shinkai }

func (l *Login) Options() Options { return Options{} }
func (l *Login) Start(ctx context.Context, in LoginInput) (*LoginResult, error) {
	return nil, errTodo
}
func (l *Login) Challenge(ctx context.Context, c TicketCall) (*ChallengeResult, error) {
	return nil, errTodo
}
func (l *Login) Step(ctx context.Context, c TicketCall) (*LoginResult, error)  { return nil, errTodo }
func (l *Login) Setup(ctx context.Context, c TicketCall) (*SetupResult, error) { return nil, errTodo }

type Sessions struct{ s *Shinkai }

// Check returns who is signed in. Any error means: not signed in.
func (x *Sessions) Check(ctx context.Context, token string) (*SessionInfo, error) {
	return nil, errTodo
}

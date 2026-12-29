package shinkai

import (
	"context"

	"github.com/google/uuid"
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

// Create adds a person. values follow identity.schema.
func (a *Accounts) Create(ctx context.Context, values map[string]any, opts ...AccountOption) (uuid.UUID, error) {
	return uuid.Nil, errTodo
}
func (a *Accounts) Verify(ctx context.Context, id uuid.UUID, field string) error { return errTodo }
func (a *Accounts) Unlock(ctx context.Context, id uuid.UUID) error               { return errTodo }
func (a *Accounts) ResetPIN(ctx context.Context, id uuid.UUID) error             { return errTodo }
func (a *Accounts) ResetMFA(ctx context.Context, id uuid.UUID) error             { return errTodo }

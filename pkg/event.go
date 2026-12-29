package shinkai

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// Event is one result for your audit log. It never holds a password, PIN, code, token or address.
type Event struct {
	Time      time.Time
	Action    string // login, step, challenge, setup, session, logout, refresh, account, notice, message, start
	Method    string
	Result    string // "ok", "pending", or an error code
	Reason    string // the exact reason, such as unknown_identifier or wrong_password
	AccountID uuid.UUID
	IP        string
	Err       error
	after     []Event // skipped notices: reported when no transaction runs any more
}

// emit reports to OnEvent and the log. A crash in OnEvent never breaks a login.
func (s *Shinkai) emit(ctx context.Context, e Event) {
	for _, x := range e.after {
		s.emit(ctx, x)
	}
	e.after = nil
	e.Time = time.Now().UTC()
	defer func() {
		if r := recover(); r != nil {
			s.log.ErrorContext(ctx, "shinkai: OnEvent panicked")
		}
	}()
	attrs := []any{"action", e.Action, "method", e.Method, "result", e.Result}
	if s.set.Show.Log {
		attrs = append(attrs, "reason", e.Reason, "account_id", e.AccountID, "ip", e.IP)
		if e.Err != nil {
			attrs = append(attrs, "error", e.Err.Error())
		}
	}
	lvl := slog.LevelInfo
	if e.Result == CodeFailed || e.Result == CodeSessionFailed || e.Result == CodeAccountFailed {
		lvl = slog.LevelError
		attrs = append(attrs, "cause", category(e.Err))
	}
	s.log.Log(ctx, lvl, "shinkai", attrs...)
	if s.onEvent != nil {
		s.onEvent(ctx, e)
	}
}

// category names a failure without its text: database errors can quote values.
func category(err error) string {
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &pg):
		return "postgres " + pg.Code
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	}
	return fmt.Sprintf("%T", err)
}

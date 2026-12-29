package shinkai

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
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
}

// emit reports to OnEvent and the log. A crash in OnEvent never breaks a login.
func (s *Shinkai) emit(ctx context.Context, e Event) {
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
	}
	s.log.Log(ctx, lvl, "shinkai", attrs...)
	if s.onEvent != nil {
		s.onEvent(ctx, e)
	}
}

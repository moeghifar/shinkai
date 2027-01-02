package shinkai

import (
	"context"
	"encoding/binary"
	"fmt"
	"hash/maphash"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/maypok86/otter/v2"
	"golang.org/x/sync/singleflight"
)

type reads struct {
	writes
	flights singleflight.Group

	ttl      time.Duration
	sessions *otter.Cache[[32]byte, seenSession]

	mu    sync.Mutex
	last  atomic.Uint64
	ended [1 << 16]atomic.Uint64
	seed  maphash.Seed
}

type seenSession struct {
	SessionRow
	start  time.Time
	number uint64
}

func newReads(st Store, set CacheSettings) *reads {
	r := &reads{ttl: set.SessionTTL.D(), seed: maphash.MakeSeed()}
	r.writes = writes{st, r.changed}
	if r.ttl > 0 {
		r.sessions = otter.Must(&otter.Options[[32]byte, seenSession]{
			MaximumSize:      set.SessionMax,
			ExpiryCalculator: otter.ExpiryWriting[[32]byte, seenSession](r.ttl),
		})
	}
	return r
}

func (r *reads) slot(key []byte) *atomic.Uint64 {
	return &r.ended[maphash.Bytes(r.seed, key)%uint64(len(r.ended))]
}

func (r *reads) changed(keys ...[]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.last.Load() + 1
	for _, k := range keys {
		r.slot(k).Store(n)
	}
	r.last.Store(n)
}

func (r *reads) Tx(ctx context.Context, fn func(Store) error) error {
	var keys [][]byte
	defer func() { r.changed(keys...) }()
	return r.Store.Tx(ctx, func(tx Store) error {
		return fn(writes{tx, func(k ...[]byte) { keys = append(keys, k...) }})
	})
}

type writes struct {
	Store
	note func(keys ...[]byte)
}

func (w writes) TrimSessions(ctx context.Context, id uuid.UUID, deviceType string, places int) error {
	defer w.note(id[:])
	return w.Store.TrimSessions(ctx, id, deviceType, places)
}

func (w writes) PutSession(ctx context.Context, s NewSession) (SessionRow, error) {
	defer w.note(s.AccountID[:])
	return w.Store.PutSession(ctx, s)
}

func (w writes) EndSession(ctx context.Context, tokenHash []byte) (uuid.UUID, error) {
	id, err := w.Store.EndSession(ctx, tokenHash)
	w.note(tokenHash, id[:])
	return id, err
}

func (w writes) RefreshSession(ctx context.Context, r SessionRefresh) (*SessionRow, error) {
	defer w.note(r.AccountID[:])
	return w.Store.RefreshSession(ctx, r)
}

func (w writes) EndSessions(ctx context.Context, id uuid.UUID) error {
	defer w.note(id[:])
	return w.Store.EndSessions(ctx, id)
}

func share[T any](ctx context.Context, r *reads, query func(context.Context) (T, error), method string, args ...[]byte) (T, error) {
	return join(ctx, r, r.last.Load(), query, method, args...)
}

func join[T any](ctx context.Context, r *reads, number uint64, query func(context.Context) (T, error), method string, args ...[]byte) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	key := binary.BigEndian.AppendUint64(make([]byte, 0, 128), number)
	key = append(append(key, method...), 0)
	for _, a := range args {
		key = append(binary.AppendUvarint(key, uint64(len(a))), a...)
	}
	ch := r.flights.DoChan(string(key), func() (v any, err error) {
		defer func() {
			if p := recover(); p != nil {
				v, err = nil, fmt.Errorf("shinkai: the store panicked: %T", p)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
		defer cancel()
		return query(ctx)
	})
	select {
	case res := <-ch:
		v, _ := res.Val.(T)
		return v, res.Err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

func (r *reads) AccountByIdentifier(ctx context.Context, field string, lookup, deviceHash []byte) (*Account, error) {
	return share(ctx, r, func(ctx context.Context) (*Account, error) {
		return r.Store.AccountByIdentifier(ctx, field, lookup, deviceHash)
	}, "AccountByIdentifier", []byte(field), lookup, deviceHash)
}

func (r *reads) AccountByID(ctx context.Context, id uuid.UUID, deviceHash []byte) (*Account, error) {
	return share(ctx, r, func(ctx context.Context) (*Account, error) {
		return r.Store.AccountByID(ctx, id, deviceHash)
	}, "AccountByID", id[:], deviceHash)
}

func (r *reads) Identity(ctx context.Context, id uuid.UUID) (map[string]string, error) {
	return share(ctx, r, func(ctx context.Context) (map[string]string, error) {
		return r.Store.Identity(ctx, id)
	}, "Identity", id[:])
}

func (r *reads) Login(ctx context.Context, ticketHash []byte) (*LoginRow, error) {
	return share(ctx, r, func(ctx context.Context) (*LoginRow, error) {
		return r.Store.Login(ctx, ticketHash)
	}, "Login", ticketHash)
}

func (r *reads) Factors(ctx context.Context, account uuid.UUID, kind string) ([]Factor, error) {
	return share(ctx, r, func(ctx context.Context) ([]Factor, error) {
		return r.Store.Factors(ctx, account, kind)
	}, "Factors", account[:], []byte(kind))
}

func (r *reads) Factor(ctx context.Context, id uuid.UUID) (*Factor, error) {
	return share(ctx, r, func(ctx context.Context) (*Factor, error) {
		return r.Store.Factor(ctx, id)
	}, "Factor", id[:])
}

func (r *reads) SessionByRefresh(ctx context.Context, refreshHash []byte) (*RefreshRow, error) {
	return share(ctx, r, func(ctx context.Context) (*RefreshRow, error) {
		return r.Store.SessionByRefresh(ctx, refreshHash)
	}, "SessionByRefresh", refreshHash)
}

func (r *reads) Sessions(ctx context.Context, id uuid.UUID, web, mobile int, maxAge, idle time.Duration) ([]SessionView, error) {
	return share(ctx, r, func(ctx context.Context) ([]SessionView, error) {
		return r.Store.Sessions(ctx, id, web, mobile, maxAge, idle)
	}, "Sessions", id[:])
}

func (r *reads) SessionByAccess(ctx context.Context, accessHash []byte, web, mobile int) (*SessionRow, error) {
	if row := r.cached(accessHash); row != nil {
		return row, nil
	}
	places := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, uint64(web)), uint64(mobile))
	query := func(ctx context.Context) (*seenSession, error) {
		number, start := r.last.Load(), time.Now()
		row, err := r.Store.SessionByAccess(ctx, accessHash, web, mobile)
		if err != nil {
			return nil, err
		}
		s := &seenSession{*row, start, number}
		if r.sessions != nil {
			r.sessions.Set([32]byte(accessHash), *s)
		}
		return s, nil
	}
	s, err := join(ctx, r, 0, query, "SessionByAccess", accessHash, places)
	if err == nil && r.changedSince(s, accessHash) {
		s, err = share(ctx, r, query, "SessionByAccess", accessHash, places)
	}
	if err != nil {
		return nil, err
	}
	return &s.SessionRow, nil
}

func (r *reads) changedSince(s *seenSession, accessHash []byte) bool {
	return r.slot(accessHash).Load() > s.number || r.slot(s.AccountID[:]).Load() > s.number
}

func (r *reads) cached(accessHash []byte) *SessionRow {
	if r.sessions == nil {
		return nil
	}
	s, ok := r.sessions.GetIfPresent([32]byte(accessHash))
	if !ok {
		return nil
	}
	age := time.Since(s.start)
	s.Now = s.Now.Add(age)
	if age >= r.ttl || !s.Now.Before(s.ExpiresAt) || r.changedSince(&s, accessHash) {
		return nil
	}
	return &s.SessionRow
}

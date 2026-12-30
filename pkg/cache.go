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

// reads is the Store outside of transactions. Equal reads at the same time share one query, and found sessions may
// stay in memory for a short time. Only plain reads are here: what counts, claims, locks or writes always runs alone.
//
// The order is always: memory, then the shared query, then the database. What is found in memory never pays for the
// sharing, and when it runs out, everybody who asks waits for one query.
//
// Shared results are read-only for everybody.
type reads struct {
	writes
	flights singleflight.Group

	ttl      time.Duration
	sessions *otter.Cache[[32]byte, seenSession] // by access hash; nil: off

	// Every change gets the next number. What was read under a lower number than the last change of its account or
	// token is old, even if it is stored after that change. Two keys in one slot only cost a query more.
	mu    sync.Mutex
	last  atomic.Uint64
	ended [1 << 16]atomic.Uint64
	seed  maphash.Seed
}

type seenSession struct {
	SessionRow
	start  time.Time // before the query, monotonic
	number uint64
}

func newReads(st Store, set CacheSettings) *reads {
	r := &reads{ttl: set.SessionTTL.D(), seed: maphash.MakeSeed()}
	r.writes = writes{st, r.changed}
	if r.ttl > 0 {
		r.sessions = otter.Must(&otter.Options[[32]byte, seenSession]{
			MaximumSize:      set.SessionMax,
			ExpiryCalculator: otter.ExpiryWriting[[32]byte, seenSession](r.ttl), // only frees memory: cached decides
		})
	}
	return r
}

func (r *reads) slot(key []byte) *atomic.Uint64 {
	return &r.ended[maphash.Bytes(r.seed, key)%uint64(len(r.ended))]
}

// changed comes after a write: from now on nobody joins a query from before it, and the sessions of these accounts
// or tokens are read again.
func (r *reads) changed(keys ...[]byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := r.last.Load() + 1
	for _, k := range keys {
		r.slot(k).Store(n)
	}
	r.last.Store(n)
}

// Tx gives fn the store of the transaction: nothing in there is shared or cached.
func (r *reads) Tx(ctx context.Context, fn func(Store) error) error {
	var keys [][]byte
	defer func() { r.changed(keys...) }() // also after an error: a commit without an answer may have worked
	return r.Store.Tx(ctx, func(tx Store) error {
		return fn(writes{tx, func(k ...[]byte) { keys = append(keys, k...) }})
	})
}

// writes passes everything on and notes whose sessions a write can end.
// A new Store method that ends sessions belongs here.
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

func (w writes) EndSession(ctx context.Context, accessHash []byte) error {
	defer w.note(accessHash)
	return w.Store.EndSession(ctx, accessHash)
}

func (w writes) EndSessions(ctx context.Context, id uuid.UUID) error {
	defer w.note(id[:])
	return w.Store.EndSessions(ctx, id)
}

// share runs query once for all callers with the same method and arguments since the last change.
func share[T any](ctx context.Context, r *reads, query func(context.Context) (T, error), method string, args ...[]byte) (T, error) {
	return join(ctx, r, r.last.Load(), query, method, args...)
}

// join runs query once for all callers with the same number, method and arguments.
// A caller whose ctx ends leaves alone. The query has its own time limit and no values of any caller.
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
			if p := recover(); p != nil { // singleflight would end the process. The value may hold input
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

// SessionByAccess is the only read with a cache. accessHash is a SHA-256; web and mobile never change while running.
// It joins any running query and looks afterwards if this session has changed: else every login of anybody would
// stop the sharing.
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
		s, err = share(ctx, r, query, "SessionByAccess", accessHash, places) // from after the change
	}
	if err != nil {
		return nil, err
	}
	return &s.SessionRow, nil
}

func (r *reads) changedSince(s *seenSession, accessHash []byte) bool {
	return r.slot(accessHash).Load() > s.number || r.slot(s.AccountID[:]).Load() > s.number
}

// cached returns a session from memory, nil if there is none that still counts.
func (r *reads) cached(accessHash []byte) *SessionRow {
	if r.sessions == nil {
		return nil
	}
	s, ok := r.sessions.GetIfPresent([32]byte(accessHash))
	if !ok {
		return nil
	}
	age := time.Since(s.start)
	s.Now = s.Now.Add(age) // the clock of the database, at most the time of the query too late: only stricter
	if age >= r.ttl || !s.Now.Before(s.ExpiresAt) || r.changedSince(&s, accessHash) {
		return nil
	}
	return &s.SessionRow
}

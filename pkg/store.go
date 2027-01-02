package shinkai

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// ErrNoRow means that nothing matched.
var ErrNoRow = errors.New("shinkai: no row")

// Store is SQL only: every method is one statement, on data that is already hashed or encrypted.
// Every rule is in the usecases. Every time comes from the clock of the database.
//
// Outside of Tx, equal reads at the same time share one call. Its context has a time limit, but no values of a caller.
//
// The interface is not stable before version 1.0.
type Store interface {
	// Tx runs fn in one READ COMMITTED transaction. An error rolls back.
	// Rows are locked in the order: login, account, sending place.
	Tx(ctx context.Context, fn func(Store) error) error

	// keys
	LockKeys(ctx context.Context) error // advisory transaction lock, so two first starts make one set of keys
	Keys(ctx context.Context) ([]KeyRow, error)
	InsertKey(ctx context.Context, k KeyRow) error
	RewrapKey(ctx context.Context, id int64, wrapped string) error
	HasAccounts(ctx context.Context) (bool, error)

	// accounts
	InsertAccount(ctx context.Context, a NewAccount) error
	// AccountByIdentifier finds a VERIFIED identifier. ErrNoRow otherwise.
	AccountByIdentifier(ctx context.Context, field string, lookup, deviceHash []byte) (*Account, error)
	AccountByID(ctx context.Context, id uuid.UUID, deviceHash []byte) (*Account, error)
	// LockAccount is AccountByID with the row locked FOR NO KEY UPDATE. Only inside Tx.
	LockAccount(ctx context.Context, id uuid.UUID, deviceHash []byte) (*Account, error)
	Identity(ctx context.Context, id uuid.UUID) (map[string]string, error) // field → encrypted value
	// VerifyIdentifier marks the field as proven and raises login_version. ErrTaken if another account proved the same value.
	VerifyIdentifier(ctx context.Context, id uuid.UUID, field string) error
	// Rehash stores the same password in a new form, only if the stored text is still old.
	Rehash(ctx context.Context, id uuid.UUID, old, new string, keyID int64) error
	// SetPIN sets (hash) or removes (nil) the PIN and raises login_version.
	SetPIN(ctx context.Context, id uuid.UUID, hash *string, keyID int64) error
	SetLocked(ctx context.Context, id uuid.UUID, until *time.Time, reasons ...string) error // the later block stays; until nil ends the blocks of these reasons
	NoteLogin(ctx context.Context, id uuid.UUID, graceUsed bool) error                      // first_login_at if empty; grace logins + 1
	TouchDevice(ctx context.Context, id uuid.UUID, deviceHash []byte) error
	ForgetDevices(ctx context.Context, id uuid.UUID) error
	// Devices returns the hash of every known device: logged in within the last 90 days.
	Devices(ctx context.Context, id uuid.UUID) ([][]byte, error)
	// EndSessions raises session_version and login_version: every session and running login of the account ends.
	EndSessions(ctx context.Context, id uuid.UUID) error

	// wrong tries
	// Count counts one try BEFORE it is checked. OK false: blocked now, nothing was counted.
	Count(ctx context.Context, kind string, hash []byte, r CountRule) (Counted, error)
	// TakeBack gives a try back; n is Counted.Tries of that try. It ends a block only if this try started it.
	// busy is the rule of the count if the try was never checked, and nil for a correct try: then count and block
	// become what they would be if the try had never come. Only for counts that CountBlocked never touches.
	TakeBack(ctx context.Context, kind string, hash []byte, n int, busy *CountRule) error
	// CountBlocked counts a wrong try that was checked during a block. From lockAfter tries on the block is for ever.
	CountBlocked(ctx context.Context, kind string, hash []byte, lockAfter int) error
	ClearCounts(ctx context.Context, kinds []string, hashes [][]byte) error // every pair of kind and hash

	// running logins
	InsertLogin(ctx context.Context, l LoginRow, ttl time.Duration) error
	Login(ctx context.Context, ticketHash []byte) (*LoginRow, error)     // not expired; ErrNoRow
	LockLogin(ctx context.Context, ticketHash []byte) (*LoginRow, error) // the same, FOR UPDATE
	// AdvanceLogin notes a correct step and replaces the ticket. It returns how long the login has left.
	// false: somebody else used this ticket first.
	AdvanceLogin(ctx context.Context, ticketHash, newHash []byte, step string, accountID uuid.UUID, loginVersion int, ttl time.Duration) (time.Duration, bool, error)
	DeleteLogin(ctx context.Context, ticketHash []byte) (bool, error)
	SetSetupFactor(ctx context.Context, ticketHash []byte, factor uuid.UUID) error

	// sessions
	TrimSessions(ctx context.Context, id uuid.UUID, deviceType string, places int) error // deletes places above the limit
	PutSession(ctx context.Context, s NewSession) (SessionRow, error)
	SessionByAccess(ctx context.Context, accessHash []byte, web, mobile int) (*SessionRow, error)
	// SessionByRefresh finds a session by its refresh token, the current one or the one before. It may have ended.
	SessionByRefresh(ctx context.Context, refreshHash []byte) (*RefreshRow, error)
	// RefreshSession replaces both tokens, only if the session is alive at that moment. ErrNoRow: it is not.
	RefreshSession(ctx context.Context, r SessionRefresh) (*SessionRow, error)
	// EndSession deletes the session that has this access or refresh token, also the refresh token before the
	// current one. It returns the account. ErrNoRow: there is none.
	EndSession(ctx context.Context, tokenHash []byte) (uuid.UUID, error)
	// Sessions lists the sessions of an account that work or can still be refreshed, the newest login first.
	Sessions(ctx context.Context, id uuid.UUID, web, mobile int, maxAge, idle time.Duration) ([]SessionView, error)

	// codes by message
	TakePlace(ctx context.Context, p Place) (Placed, error)
	StartCode(ctx context.Context, ticketHash, lookup, salt []byte, at time.Time, channel, locale string) error
	CountCode(ctx context.Context, ticketHash []byte, ttl time.Duration, tries int) (*CodeRow, error) // ErrNoRow: no living code
	EndCode(ctx context.Context, ticketHash []byte) error
	ResetPlace(ctx context.Context, lookup []byte, first time.Duration) error // lane proven only
	ClaimCode(ctx context.Context, lease time.Duration, maxAge time.Duration) (*OTPJob, error)
	FinishCode(ctx context.Context, j OTPJob, status, lastError string, nextIn time.Duration) error // only while this worker still owns it

	// notices
	QueueNotice(ctx context.Context, n NoticeEvent) error
	ClaimNotice(ctx context.Context, lease time.Duration) (*NoticeJob, error)
	SentNotice(ctx context.Context, j NoticeJob, repeatAfter time.Duration, perDay int) error
	RetryNotice(ctx context.Context, j NoticeJob, nextIn time.Duration, failed bool, lastError string) error

	// MFA methods
	InsertFactor(ctx context.Context, f Factor) error
	Factors(ctx context.Context, account uuid.UUID, kind string) ([]Factor, error) // active ones
	Factor(ctx context.Context, id uuid.UUID) (*Factor, error)
	// UseFactorCounter moves the counter forward. false: this code was used already.
	UseFactorCounter(ctx context.Context, id uuid.UUID, counter int64) (bool, error)
	ActivateFactor(ctx context.Context, id uuid.UUID, counter int64) (bool, error) // pending → active, raises login_version of the account
	ReplaceRecoveryCodes(ctx context.Context, account uuid.UUID, hashes [][]byte) error
	UseRecoveryCode(ctx context.Context, account uuid.UUID, hash []byte) (bool, error)
	DeleteFactors(ctx context.Context, account uuid.UUID) error // with recovery codes; raises login_version

	// Purge deletes what no longer matters. Returns the number of rows. A session goes when its login is older
	// than maxAge, or its last refresh older than idle.
	Purge(ctx context.Context, maxAge, idle time.Duration) (int64, error)
}

// ErrTaken means that another account already proved this value.
var ErrTaken = errors.New("shinkai: value is taken")

// KeyRow is one stored key, wrapped by the master key.
type KeyRow struct {
	ID      int64
	Purpose string // encrypt, lookup, otp
	Wrapped string
}

// Account is everything a login decides on.
type Account struct {
	ID             uuid.UUID
	Status         string // after shinkai_account_status
	PasswordHash   *string
	PINHash        *string
	SessionVersion int
	LoginVersion   int
	Locale         string
	GraceLogins    int
	FirstLoginAt   *time.Time
	CreatedAt      time.Time
	Verified       map[string][]byte // field → lookup hash, verified identifiers only
	Factors        []string          // kinds of active MFA methods: totp, passkey, device
	KnownDevice    bool              // the device logged in within the last 90 days
}

// NewAccount is an account to insert, already encrypted.
type NewAccount struct {
	ID           uuid.UUID
	Status       string
	PasswordHash *string
	Locale       string
	Data         map[string]string // field → encrypted value
	KeyID        int64
	Identifiers  []NewIdentifier
}

// NewIdentifier is one address or name of a NewAccount.
type NewIdentifier struct {
	Field    string
	Lookup   []byte
	Verified bool
}

// CountRule is a Throttle in the form the counting statement needs.
type CountRule struct {
	TriesPerDelay int
	Delays        []time.Duration
	FinalWait     time.Duration // 0 = until Unlock
	ResetAfter    time.Duration
	LockAfter     int        // tries in a row until the block is for ever. 0 = never
	AccountID     *uuid.UUID // the count belongs to this account or to one of its devices: deleted with it. nil for an address
}

// Counted is the result of counting one try.
type Counted struct {
	OK         bool
	Tries      int
	BlockedFor time.Duration // a block that started with this try, or is running (OK false). 0 with Forever
	Forever    bool
}

// LoginRow is a login that has started and is not finished.
type LoginRow struct {
	TicketHash   []byte
	AccountID    *uuid.UUID
	LoginVersion int
	FirstMethod  string
	Done         []string
	OIDCJoined   bool
	DeviceType   string
	DeviceKey    []byte
	Challenge    []byte
	Lookup       []byte
	Channel      string
	Locale       string
	SetupFactor  *uuid.UUID
}

// NewSession is a session to insert.
type NewSession struct {
	AccountID      uuid.UUID
	DeviceType     string
	Places         int
	ID             uuid.UUID
	SessionVersion int
	DeviceKey      []byte
	AccessHash     []byte
	RefreshHash    []byte
	AccessTTL      time.Duration
	MaxAge         time.Duration
	AAL            int
	Methods        []string
	EmailProved    bool
	UserAgent      string // cut at 200 characters
	IPHash         []byte // keyed hash, never the address
}

// SessionRow is a stored session.
type SessionRow struct {
	ID          uuid.UUID
	AccountID   uuid.UUID
	DeviceType  string
	Methods     []string
	AAL         int
	MFAProvedAt *time.Time
	CreatedAt   time.Time
	RefreshedAt time.Time
	ExpiresAt   time.Time
	Now         time.Time // the clock of the database
}

// RefreshRow is what a refresh needs to know before it changes anything.
type RefreshRow struct {
	ID         uuid.UUID
	AccountID  uuid.UUID
	DeviceType string
	DeviceKey  []byte
}

// SessionRefresh is a refresh to store. Old is the hash of the refresh token that the device sent.
type SessionRefresh struct {
	ID          uuid.UUID
	AccountID   uuid.UUID
	Old         []byte
	AccessHash  []byte
	RefreshHash []byte
	AccessTTL   time.Duration
	MaxAge      time.Duration
	Idle        time.Duration
	Retry       time.Duration // how long the token before the current one still works
	Web, Mobile int           // places
	UserAgent   string
	IPHash      []byte
}

// Place is a request for the sending place of one address.
type Place struct {
	Lookup      []byte
	Lane        string // open, proven
	AccountID   *uuid.UUID
	TicketHash  []byte
	Channel     string // email, sms, whatsapp
	Purpose     string // login, confirm, verify
	Address     *string
	KeyID       *int64
	Locale      string
	ResendAfter []time.Duration
	PerDay      int
}

// Placed is the result of asking for a place to send a code.
type Placed struct {
	OK          bool // false: closed, nothing changed
	At          time.Time
	ResendAfter int // seconds until the next request is possible
}

// CodeRow is what is kept of a sent code. The code itself is not stored.
type CodeRow struct {
	Salt   []byte
	At     time.Time
	Tries  int
	Lookup []byte
}

// OTPJob is a code that waits to be sent.
type OTPJob struct {
	Lookup      []byte
	Lane        string
	TicketHash  []byte
	Channel     string
	Purpose     string
	Address     string
	Locale      string
	AccountID   *uuid.UUID
	SendTries   int
	RequestedAt time.Time
	NextAt      time.Time // identifies the lease
	Salt        []byte    // from the running login; nil: that login is gone, nothing is sent
	CodeAt      time.Time
}

// NoticeEvent is something a person should hear about.
type NoticeEvent struct {
	Lookup      []byte
	Name        string
	AccountID   uuid.UUID
	Address     string // encrypted
	KeyID       int64
	Locale      string
	Detail      string
	RepeatAfter time.Duration
	PerDay      int
}

// NoticeJob is a notice that waits to be sent.
type NoticeJob struct {
	Lookup    []byte
	Name      string
	AccountID uuid.UUID
	Address   string
	Locale    string
	Detail    string
	Events    int
	SendTries int
	FirstAt   time.Time
	NextAt    time.Time // identifies the lease
}

// Factor is one MFA method of an account.
type Factor struct {
	ID        uuid.UUID
	AccountID uuid.UUID
	Kind      string
	Status    string
	Secret    *string // encrypted
	KeyID     *int64
	Params    []byte // JSON
	Counter   int64
}

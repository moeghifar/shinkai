# Performance

How Shinkai stays fast, and what was measured. All numbers are from 2026-12-30, on one machine (32 threads) that ran the load tool, the service and PostgreSQL 18 together, with made-up data. Your numbers will differ: measure again with [`test/load`](../test/load).

- [What costs time](#what-costs-time)
- [Reads share one query](#reads-share-one-query)
- [Session cache](#session-cache)
- [Password checks](#password-checks)
- [Many accounts](#many-accounts)
- [Measured](#measured)
- [Not measured](#not-measured)

## What costs time

| Call | What it costs | Typical |
|---|---|---|
| `GET /v1/session` | one indexed query | 70,000 a second |
| `POST /v1/login` with a password | one password hash: 600,000 rounds of PBKDF2, on purpose | about 275 a second on 32 threads |
| a code, PIN or authenticator step | a few queries, no slow hash | far above the password login |

So the session check is the hot path, and the password hash is the limit for logins. Everything below follows from that.

## Reads share one query

When several equal reads run at the same moment, only one query goes to the database and all of them get its answer. This is called singleflight.

- Seven reads do it: finding an account by address or id, the identity, the running login, the MFA methods, one method, and the session check.
- Queries that lock, count or write always run alone. A wrong try is never shared.
- **It has no duration.** An answer is shared only while its query runs. Nothing old is served.
- A session check during a login of the same person asks again, so a new login or a logout is never missed.

Effect with 256 connections and no pause:

| Pattern | Before | After | Queries saved |
|---|---|---|---|
| a page that makes 6 checks at once | 71,953/s | 257,778/s | 83% |
| everybody uses the same session | 72,555/s | 454,945/s | 99% |
| some people much more active | 71,687/s | 96,832/s | 31% |
| every check for a random person | 71,193/s | 71,445/s | 0.2% |
| password logins | 276/s | 275/s | none |

For random people it costs about 20% more processor time per check and brings nothing. It pays off when one person or one page asks several times at once, which is the normal case for a web app.

### The rules for reads

1. **A plain read outside a transaction shares its query.** A test fails when somebody adds a store method without deciding this.
2. **Inside a transaction nothing is shared or cached.** There the answer must be the newest one, and it belongs to that transaction only.
3. **The order is memory, then the shared query, then the database.** Not the other way round.

| Session check, Go code only, without HTTP and database | Time |
|---|---|
| found in memory | 0.13 µs |
| not in memory: starts a shared query | 1.6 µs |

Memory comes first because a hit then skips the cost of sharing. The shared query comes second because it protects the database at the moment an entry runs out: everybody who asks then waits for one query.

A cache does not help when every request is for a different person. Nothing is found in memory, and looking there first costs about 9% more processor time. A cache pays off when the same person comes back within its time.

**When another read may get a cache:** it is asked for often, the same answer is asked for again within seconds, and an old answer does no harm for that long. Today only the session check meets this. Passwords, codes, wrong-try counters and running logins are never cached.

## Session cache

`cache.session_ttl` keeps the answer of a session check in memory. **It is off by default.** With it, an ended session keeps working on *other* servers for up to that time.

Measured from 0 to 60 seconds at 6,000 checks a second:

| Time | Queries saved, pages every 30 s | Queries saved, some people very active | An ended session still works elsewhere |
|---|---|---|---|
| 1 s | 3% | 56% | up to 1 s |
| **5 s** | **15%** | **69%** | **up to 5 s** |
| 30 s | 50% | 83% | up to 30 s |
| 60 s | 67% | 88% | up to 60 s |

- **Our advice: leave it off. If the database gets busy, use `5s`.** After about 5 seconds more time brings clearly less, and it costs more safety.
- The formula `queries per check = 1 / (1 + requests per second × time)` was at most 0.6% away from the measurement, so you can calculate your own case.
- Size: `cache.session_max` is 100,000 sessions by default, about 700 bytes each.
- The two patterns are assumptions, because there are no real users yet.

## Password checks

A password hash is slow on purpose. Without a limit, a burst of logins would take every processor and all memory.

- Only as many hashes run at once as the machine can carry. The others wait in line.
- A login that waits longer than `max_wait` (2 seconds) gets `503 LOGIN-BUSY` with `Retry-After`, not a stuck connection.
- A refused request (bad signature, limit per IP) costs no hash and no query.
- Every login answer takes at least `min_answer_time` (500 ms). This hides whether the address exists; it does not slow the server down, because the wait uses no processor.

## Many accounts

Tested with 100 million accounts in one PostgreSQL:

| | Result |
|---|---|
| disk | 85 GB, about 852 bytes per account |
| session check for anyone, caches emptied | 85,000 a second |
| hourly clean-up that finds nothing | under 5 ms (it was 74 s before the indexes) |
| new accounts without a password | 17,659 a second |
| new accounts with a password | 232 a second, the hash is the limit |

- Every clean-up statement uses its own index, and a test fails if one reads a whole table.
- New accounts don't wait for each other.
- **10 billion is calculated, not measured:** 7 to 9 TB for accounts, up to 18 TB with a session each. One PostgreSQL is sensible up to about 1 billion people; beyond that the data must be split, and Shinkai has nothing for that.

## Measured

| | Cache off | Cache 5 s |
|---|---|---|
| session checks, as fast as possible | 70,348/s | 512,630/s |
| highest steady rate with 99% of answers under 50 ms | 70,000/s | 74,000/s |
| password logins | 274/s | 273/s |

- The steady rate hardly grows with the cache, because in this test all sessions are equally busy and leave the cache together.
- 10 minutes with 2,000 checks and 50 logins a second: no errors, memory steady at about 60 MiB.

## Not measured

- other login services: there is no "faster than"
- several servers behind a real proxy, and a database on another machine
- real traffic patterns
- the load and scale tools after the change of the first-call signature on 2026-12-30: they compile, the numbers above are from before. The change adds no query and no hash.

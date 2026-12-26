# Design review

On 26 December 2026 three independent reviews compared this design with 17 open-source authentication servers and 18 Go libraries, among them Kratos, Authelia, Hanko, Zitadel, Supabase Auth, Keycloak, authentik, Kanidm, Rauthy, Better Auth, Logto, authboss, scs, river and goose. They judged it by our motto: **Simplicity, Security, Speed**.

**The proposals on this page are not part of the design yet.** The other pages describe the design as it stands.

- [Verdict](#verdict)
- [What the design does well](#what-the-design-does-well)
- [Proposed changes](#proposed-changes)
- [Decide before coding](#decide-before-coding)
- [What we could remove](#what-we-could-remove)
- [Can wait](#can-wait)

## Verdict

The login itself is strong. The gaps are around it: managing accounts, protecting your own pages, and changing the key.

## What the design does well

| Strength | Motto | How sure are we? |
|---|---|---|
| Every try is counted **before** the password is checked, in one database statement. Parallel guesses and extra servers don't help an attacker | Security | tested in the prototype |
| A stolen database gives no usable session, no readable email and no password hash to test guesses against | Security | tested; only holds if the key is stored elsewhere |
| Creating a session checks again that the account and password did not change | Security | tested at PostgreSQL's default isolation level |
| The number of passwords hashed at once is limited, and nobody waits longer than 2 seconds | Speed, Security | tested; the share per IP only in a small test |
| Unknown emails take the same path and do the same work | Security | by design; the time difference has not been measured |
| Three endpoints, four tables, one service to run | Simplicity | partly because version 1 does less than the others |
| Bun costs nothing when it isn't used | Simplicity | measured |

**A note on speed:** the session cache only helps when the same session is checked again within one second. Hashing takes most of the time of a login, about 63 of its milliseconds, and that is deliberate.

## Proposed changes

"Confirmed" means the problem was shown in the prototype or with the documented SQL.

### Must fix in version 1

| # | Problem | Smallest fix | Status |
|---|---|---|---|
| 1 | **Accounts can't be found by email.** An admin can't unban or reset someone who only gives their address | `Account.Find(ctx, email)`. The query already exists | gap in the API |
| 2 | **A stranger can keep someone locked out.** After the first 60 failures, 10 requests a day are enough | A **device cookie**: a browser that signed in before gets its own count, so a stranger's failures don't affect it. No table change. New devices stay affected | follows from the rules |
| 3 | **Your own pages accept requests from your other subdomains.** `RequireSession` doesn't check the origin | Do the login's origin check there too, for everything except reading. Add a `TrustedOrigins` setting for a page and API on different hosts | confirmed |
| 4 | **A key change can lose bans** that start after `Rekey` | Check bans under every key, count under the active one, and let `Rekey` merge both counts | confirmed; fix not tested |
| 5 | **A session can survive a password change** if the database runs at a stricter isolation level than the default | Start every transaction explicitly at `READ COMMITTED` | confirmed |
| 6 | **The old password can't be checked** without starting a session, so projects may skip that step | `Account.CheckPassword(ctx, id, password)`, with the same limits as login | gap in the API |
| 7 | **No "sign out everywhere"** without changing the password | `Session.LogoutAll(ctx, accountID)`. The query already exists | gap in the API |
| 8 | **The standalone service can't disable, delete, reset or change the key** | Thin commands over functions that exist | gap |

### Should fix in version 1

| # | Problem | Smallest fix |
|---|---|---|
| 9 | 1000 logins per minute per IP is loose. It allows trying one password on many accounts, can use a full CPU core, and made-up emails can add about 230 MB a day to the attempts table | Default to 100 per minute. Delete counts without a ban after 1 day instead of 30. Hash on half the CPUs |
| 10 | A server with a wrong key answers "wrong password" to everyone, and then bans them | Check at startup that the keys can open the stored data |
| 11 | `Migrate` doesn't know which schema version is installed, so a later new column would be skipped silently | A small version table |
| 12 | When the server is busy, tries can stay counted although nobody guessed wrong | Take the hashing place first, then count. Two queries disappear |
| 13 | Clearing the cache for a whole account is not described | Let the delete return the token hashes, then clear exactly those |
| 14 | Two-factor login later would break clients that treat every 200 as signed in | Promise now: an unfinished login is never a success, and new error codes and fields may appear |

## Decide before coding

These are cheap to change today and break every user later.

| Question | Proposal |
|---|---|
| Everyone who imports the package also compiles Fiber and libgo: 151 outside packages instead of 68. Move the HTTP part to its own package, or keep one package? | **Keep one package** while the users are Fiber and xttp projects. Split it now if `net/http` projects should be served too |
| `Store` is public, so every new query breaks stores written by others | Mark it as not stable until version 1.0 is proven |
| `Login`, `Session` and `Account` are interfaces, so every new method breaks code that implements them | Return plain structs. Callers can define the small interface they need |
| Go 1.27 has its own `uuid` package | Use it instead of google/uuid, if it works with pgx and Bun |

## What we could remove

Each removal makes the design smaller without losing a feature of version 1.

| Remove | Why |
|---|---|
| IP and browser name of a session, and `key_version` in sessions | They are stored but nothing can read them. They are personal data without a use, and the reason a key change has to wait for old sessions |
| The cache for finding an account, and the one for emails | They save about 40 microseconds next to 63 milliseconds of hashing, and can refuse a new password for a second. **Keep the session cache** |
| `PBKDF2SHA384` | A third option close to the default. scrypt remains as the alternative |
| `ByEmail` request rules | Bans already count per email |

## Can wait

- A transaction shared with your own database work
- A list of signed-in devices, and an idle timeout
- Changing an account's email
- Importing existing password hashes
- Test helpers for projects that import Shinkai

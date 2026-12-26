# Shinkai: final proposed design

**Status: proposed, open for review.** This is the design we intend to build. There is no product code yet.

Shinkai is a slim authentication service written in Go. You can import it into your own project or run it as a standalone service. Version 1 covers email and password login, session checks and logout.

## Contents

| Document | What it answers |
|---|---|
| **[Architecture](architecture/README.md)** | What are we building, why, and how is the code organised? |
| ↳ [Configuration](architecture/configuration.md) | Which settings exist, what are the defaults, and which can be overridden where? |
| ↳ [HTTP conventions](architecture/http.md) | What do requests, replies, errors and cookies look like? |
| ↳ [Database](architecture/database.md) | Which tables exist, how are queries written, and how does the cache work? |
| ↳ [Security](architecture/security.md) | How are data, passwords and keys protected, and how do limits and logs work? |
| **Modules** | How does each feature work, in full detail? |
| ↳ [Login](modules/login/README.md) | `POST /v1/login`, failed logins and bans |
| ↳ [Session](modules/session/README.md) | `GET /v1/session`, protecting pages, cleaning up |
| ↳ [Logout](modules/logout/README.md) | `POST /v1/logout` |
| ↳ [Account](modules/account/README.md) | Creating and managing accounts from Go, changing the secret key |

| **[Design review](review.md)** | How does the design compare with other projects, and what should change before we build? |

Files for tools:

- [openapi.yaml](openapi.yaml): the HTTP contract, OpenAPI 3.1
- [shinkai_bootstrap.sql](shinkai_bootstrap.sql): the full database schema, PostgreSQL 18

## How to review

1. Start with [Architecture](architecture/README.md). It explains the objectives, the structure and the [decisions with their reasons](architecture/README.md#decisions-and-reasons).
2. Then read the modules. Each feature follows the same order: objective, API, Go usage, settings, logic, queries, errors, security, acceptance tests.
3. Finish with the [known trade-offs](architecture/README.md#known-trade-offs), the [design review](review.md) and the open questions below. The review lists **proposed changes that are not part of the design yet**.

## What is proven, and what is not

The SQL and Go samples come from a throwaway prototype that ran on PostgreSQL 18. The prototype is not product code and is not in this repository.

**Tested in the prototype, with both pgx and Bun**
- the schema and every query
- the Go samples: all compile, and the main ones ran
- 94 HTTP replies against `openapi.yaml`
- the password rules, all three hashing options, and switching between them
- the secret key: a stolen database, swapped hashes, a wrong key, and a key change while passwords were changing
- bans: short, 1-day and permanent, over two servers, a restart and a key change
- the cache, the request limit, proxies, and hiding of secrets when printed

**Not tested yet**
- the standalone service
- `POST /v1/logout` when the database fails
- the browser sample, which was only checked for syntax
- the hashing limit per IP under heavy load; it worked in a small test
- the warnings in the log
- a full comparison of answer times for known and unknown emails

## Open questions

| # | Question | Proposal |
|---|---|---|
| 1 | Should logging in again on the same device end its old session? | **Yes.** It is a small change and leaves fewer open sessions. It is not in the [login steps](modules/login/README.md#logic) yet. |
| 2 | Should session check and logout have a request limit too? | **Not in v1.** Tokens can't realistically be guessed. Each made-up token does cost one database lookup. |
| 3 | The request limit counts in fixed windows, so a burst around the change of minute can reach twice the limit. Accept this? | **Yes.** Bans per email don't depend on it. |
| 4 | Which list of common passwords do we ship? | Only leaked passwords of 15 or more characters, because shorter ones are refused anyway. An ordinary "10,000 most common" list has almost none of these. The source needs a suitable licence. |
| 5 | When do the regular security tests run? | A quick run for every feature, a longer one weekly, a deep one every two weeks. To be scheduled once there is code. |

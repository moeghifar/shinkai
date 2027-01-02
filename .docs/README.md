# Shinkai: design

**Status: the login, refresh and logout are built and tested.** Not built yet: OIDC, passkey, device lock, Bun and most account functions. Pages describe them as planned.

Shinkai is a slim authentication service written in Go. You can import it into your own project or run it as a standalone service. Our motto: **Simplicity, Security, Speed.**

Login ways are combined in one config file: password, code by email or phone, OIDC providers such as Google, passkey, device lock, PIN, and MFA on top.

## Contents

**Tech spec**

| Document | What it answers | Status |
|---|---|---|
| **[Architecture](architecture/README.md)** | What are we building, why, and how is the code organised? | final |
| [Configuration](architecture/configuration.md) | Which settings exist, their defaults, and what is refused at start? | matches the code |
| [HTTP conventions](architecture/http.md) | What do requests, signatures, cookies and errors look like? | final for login |
| [Database](architecture/database.md) | Which tables exist, and how are they used? | final for login |

**API: logic, security and cost of every call**

| Document | What it answers | Status |
|---|---|---|
| **[Login](modules/login/README.md)** | Options, the calls, every step, creating the session | built |
| [PIN and MFA](modules/login/pin-and-mfa.md) | PIN in the login, MFA methods, adding a missing one | built |
| [Codes and notices](modules/messages/README.md) | Codes by email, SMS and WhatsApp; security notices; how flooding is stopped | built |
| [Session](modules/session/README.md) | Checking who is signed in, refresh, a lost device key, the list of devices | built |
| [Account](modules/account/README.md) | Go functions for accounts | partly built |
| [Logout](modules/logout/README.md) | Ending a session, and all sessions of a person | built |
| [OIDC](modules/login/oidc.md) | Login with a provider, joining accounts, merging data | designed, not built |

**Security**

| Document | What it answers | Status |
|---|---|---|
| **[Security](architecture/security.md)** | How are data, keys and passwords protected? Which limits apply? | final for login |
| [Review](review.md) | Attacks and answers, what stays a risk, what was tested | final for login |
| [Standards](compliance.md) | What of OWASP ASVS and NIST is followed, and what is open? Where are CSRF, XSS and PKCE? | checked 2026-12-30 |

**Speed**

| Document | What it answers | Status |
|---|---|---|
| **[Performance](performance.md)** | Which optimisations exist, what do they cost, what was measured? | measured 2026-12-30 |

**Using it**

| Document | What it answers | Status |
|---|---|---|
| **[Implementation](implementation.md)** | How do I get from nothing to a protected page? | matches the code |
| [Using the API](usage.md) | Which call comes next, in the login and after it? With examples | matches the code |
| [Recorded login flows](flows.md) | Every scenario call by call, as it really ran, with real mails and authenticator codes | recorded |

**State**

| Document | What it answers | Status |
|---|---|---|
| **[Features](features.md)** | What is built, partly built, not built? One line each | matches the code |
| [Next release](next-release.md) | The checklist | plan |

"Outline" means: the direction is agreed, and details are settled when that part is built.

Files for tools:

- [openapi.yaml](openapi.yaml): the HTTP contract, OpenAPI 3.1
- [shinkai_bootstrap.sql](shinkai_bootstrap.sql): the database schema, PostgreSQL 18

## How to read it

**You want to see it run?** Start the [demo](../README.md#try-it-with-docker). **You add it to your project?** Read [Implementation](implementation.md). **You build a login page or an app?** Start with [Using the API](usage.md): which call, and when. Then the [frontend guide](https://github.com/moeghifar/shinkai-web/blob/main/docs/frontend.md).

1. [Architecture](architecture/README.md): the idea and the [decisions with their reasons](architecture/README.md#decisions-and-reasons).
2. [Login](modules/login/README.md), then the page of each method you use.
3. [What stays a risk](review.md#what-stays-a-risk). No design is without holes; these are the ones we know.
4. [Next release](next-release.md): what comes next.

## What is proven, and what is not

The login, refresh and logout are tested over HTTP on PostgreSQL 18: every flow, attacks and speed. The tests are in the repository. **Not tested:** real mail, SMS and WhatsApp providers, and nobody outside has tested it. The full list is in the [security review](review.md#tests).

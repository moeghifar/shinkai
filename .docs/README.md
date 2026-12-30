# Shinkai: design

**Status: the login is built and tested.** Not built yet: refresh, logout, OIDC, passkey, device lock, Bun and most account functions. Pages describe them as planned.

Shinkai is a slim authentication service written in Go. You can import it into your own project or run it as a standalone service. Our motto: **Simplicity, Security, Speed.**

Login ways are combined in one config file: password, code by email or phone, OIDC providers such as Google, passkey, device lock, PIN, and MFA on top.

## Contents

| Document | What it answers | Status |
|---|---|---|
| **[Architecture](architecture/README.md)** | What are we building, why, and how is the code organised? | final |
| ↳ [Configuration](architecture/configuration.md) | Which settings exist, and what is refused at start? | final for login |
| ↳ [HTTP conventions](architecture/http.md) | What do requests, signatures, cookies and errors look like? | final for login |
| ↳ [Database](architecture/database.md) | Which tables exist, and how are they used? | final for login |
| ↳ [Security](architecture/security.md) | How are data, keys and passwords protected? Which limits apply? | final for login |
| **[Using the API](usage.md)** | Which call comes next after the login? With examples | matches the code |
| **[Recorded login flows](flows.md)** | Every scenario call by call, as it really ran, with real mails and authenticator codes | recorded |
| **[Frontend guide](frontend.md)** | How do I build the login page or app, safely and easily? | matches the code |
| **[Login](modules/login/README.md)** | Options, the calls, every step, creating the session | final |
| ↳ [PIN and MFA](modules/login/pin-and-mfa.md) | PIN in the login, MFA methods, adding a missing one | final |
| ↳ [OIDC](modules/login/oidc.md) | Login with a provider, joining accounts, merging data | final, not built |
| ↳ [Codes and notices](modules/messages/README.md) | Codes by email, SMS and WhatsApp; security notices; how flooding is stopped | final |
| **[Session](modules/session/README.md)** | Checking who is signed in, refresh, cleaning up | check: final. Refresh: outline |
| **[Logout](modules/logout/README.md)** | Ending a session | outline |
| **[Account](modules/account/README.md)** | Go functions for accounts | outline |
| **[Security review](review.md)** | Attacks and answers, what stays a risk, what was tested | final for login |
| **[Standards](compliance.md)** | What of OWASP ASVS and NIST is followed, and what is open? Where are CSRF, XSS and PKCE? | checked 2026-12-30 |
| **[Performance](performance.md)** | Why is it fast, what was measured, how far does it scale? | measured 2026-12-30 |
| **[Features](features.md)** | What is built, partly built, not built? One line each | matches the code |
| **[Shinkai and the others](comparison.md)** | Where is it ahead of other login projects, and what does it lack? | read 2026-12-30 |
| **[Roadmap](roadmap.md)** | The checklist of everything that comes next, in order | plan |
| **[Logo](logo/README.md)** | Which logo file do I use where? | final |
| **[Design system](design.md)** | Which colours and type go together, on light and dark? | final |

"Outline" means: the direction is agreed, and details are settled when that part is built, right after the login.

Files for tools:

- [openapi.yaml](openapi.yaml): the HTTP contract, OpenAPI 3.1
- [shinkai_bootstrap.sql](shinkai_bootstrap.sql): the database schema, PostgreSQL 18

## How to read it

**You build a login page or an app?** Start with [Using the API](usage.md): which call, and when. Then the [frontend guide](frontend.md).

1. [Architecture](architecture/README.md): the idea and the [decisions with their reasons](architecture/README.md#decisions-and-reasons).
2. [Login](modules/login/README.md), then the page of each method you use.
3. [What stays a risk](review.md#what-stays-a-risk). No design is without holes; these are the ones we know.
4. [Roadmap](roadmap.md): what is missing, and in which order it comes.

## What is proven, and what is not

The login is tested over HTTP on PostgreSQL 18: every flow, attacks and speed. The tests are in the repository. **Not tested:** real mail, SMS and WhatsApp providers, real browsers, and nobody outside has tested it. The full list is in the [security review](review.md#tests).

## What changed since the first version of these docs

| Before | Now |
|---|---|
| email and password only | options from the config, with OIDC, codes, passkeys, PIN and MFA |
| one call, `POST /v1/login` | a login can have several steps; only 200 means signed in |
| one 7-day token | 1-hour access token and a refresh token that works once, bound to the device |
| keys in the config, changed by version | one master key from your secret manager or environment, the other keys encrypted in the database |
| a ban blocks an email for everybody | counts per method; devices you used before have their own count |
| a 1-second cache for sessions | off by default, `cache.session_ttl`; without it, ending a session works at once on every server |

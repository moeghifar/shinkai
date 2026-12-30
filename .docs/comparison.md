# Shinkai and the others

Where Shinkai is ahead of other login projects, and what it lacks. Read this before you choose.

**How this was made.** On 2026-12-30 we read the public code and docs of 13 projects: Ory Kratos, Keycloak, Zitadel, Authentik, SuperTokens, Supabase Auth, Authelia, Logto, Casdoor, Hanko, Authgear, Authboss and better-auth. For projects with a paid edition we looked at the **open-source edition** only. Projects change: check the date, and tell us if a line is wrong. We measured none of them, so nothing here says "faster".

**What we don't claim.** Not "the best", not "more secure than X". Shinkai has no day in production and nobody outside has tested it. The others have years of real attackers behind them.

- [In short](#in-short)
- [Where Shinkai is ahead](#where-shinkai-is-ahead)
- [What Shinkai lacks](#what-shinkai-lacks)
- [Left out on purpose](#left-out-on-purpose)
- [Who should choose what](#who-should-choose-what)

## In short

- **The login itself protects more by default** than the open-source editions we read. This is built and tested by us.
- **Everything around the login is missing**: refresh, logout, forgotten password, signup, passkeys, social login. Every project above has most of these.
- Today: *a careful small login to build on, not yet a product.* The [roadmap](roadmap.md) is the way from one to the other.

## Where Shinkai is ahead

"Ahead" means: built, tested by us, on by default, and not found like this in the open-source edition of the projects read.

| # | Point | Shinkai | Others, as read |
|---|---|---|---|
| 1 | **Guessing is stopped by default** | every method counts wrong tries before it checks; growing waits, then a lock after 100. A device you used before has its own count, so a stranger can't lock your phone | Kratos: only in the paid editions. Keycloak, Zitadel: exists, off by default. Supabase: per IP only. SuperTokens: none in the core |
| 2 | **Who has an account stays hidden, by default** | same answer, same minimum time (500 ms), same mail behaviour for known and unknown addresses | Kratos: a setting, off by default. Casdoor answers that the account doesn't exist |
| 3 | **Personal data is encrypted in the database, by default** | addresses encrypted, found by a keyed hash | Kratos: possible, off by default. Keycloak, Authentik: not for personal data |
| 4 | **A stolen database gives no tokens and no codes** | session tokens stored only as hashes; codes by message are never stored, they are calculated again | Kratos and better-auth keep session tokens readable in the database |
| 5 | **Every login call is signed by the device** | the whole body of all four calls. A stolen ticket doesn't work on another device, and a recorded call can't be changed | a cookie or a CSRF token. The idea exists for tokens (DPoP) and cookies (DBSC), not for login steps |
| 6 | **Sending codes is limited per address** | one sending place per address, waits from 70 s to 1 h, at most 28 mails a day caused by strangers; an own place after a proven step | Supabase: one 60 s window. Kratos: no limit per address found |
| 7 | **Login steps are config** | any order of password, code, PIN and authenticator, per option, with a forced setup of a missing method inside the login | Kratos and Authentik need flows or stages; Authelia is fixed: first factor, then second |
| 8 | **PIN as a step of the server** | a second step with its own guess budget over several logins | not found |
| 9 | **It tells you when your config is weak** | a warning at start for each setting below NIST or ASVS; no start with a method that isn't built | not found |
| 10 | **Small** | one Go package or one binary, PostgreSQL only, 6 calls | Keycloak: Java and a cache cluster. SuperTokens: a Java core plus an SDK in your app. Authelia: Redis for several servers |
| 11 | **Measured and written down** | [speed](performance.md) up to 100 million accounts, [recorded flows](flows.md), a public list of [risks that stay](review.md#what-stays-a-risk) and of [gaps to the standards](compliance.md) | Authelia has a similar page of security measures |

**Equal, not ahead:** the server decides the next step (Hanko, Kratos and Authgear do it too), authenticator apps, recovery codes, sessions that can be ended on the server, "one SQL database only" (Kratos needs no more).

**The price of point 5:** your client must hold a key and sign. In a browser [shinkai.js](https://github.com/moeghifar/shinkai-web/blob/main/web/shared/shinkai.js) does it; a mobile app must write it. Kratos, Hanko and Supabase need no cryptography in the client.

## What Shinkai lacks

| # | Missing | Who has it | In the roadmap |
|---|---|---|---|
| 1 | Refresh, logout, sign out everywhere | everyone | phase 1 |
| 2 | Forgotten password, change password | everyone with passwords | phase 2 |
| 3 | Account control: suspend, close, end sessions, set a password | every server | phase 2 |
| 4 | Signup with a check of the address | all of them | phase 3 |
| 5 | Add or remove MFA, see devices (self-service) | Kratos, Hanko, every server | phase 3 |
| 6 | Step-up: prove MFA again inside a session | Kratos, Keycloak | phase 3 |
| 7 | Updates of the database tables | every server | phase 3 |
| 8 | Passkeys | Kratos, Keycloak, Zitadel, Authentik, Hanko, Authgear | phase 4 |
| 9 | Login with Google and other providers | every server, better-auth | phase 5 |
| 10 | Handlers for `net/http` (today Fiber and xttp, or direct calls) | Authboss and all servers don't have the question | phase 5 |
| 11 | Webhooks or a stored event log | Kratos, Zitadel, Supabase, Logto, Keycloak | phase 5 |
| 12 | Ready code for mobile apps | SDKs of Kratos, Supabase, SuperTokens, better-auth | phase 4 |
| 13 | A hook for a CAPTCHA | Authentik, Supabase, Logto | phase 5 |
| 14 | An outside security test; years in production | Authentik and Keycloak have public audits; Keycloak runs since 2013 | before the first release |
| 15 | More languages than English and Indonesian | Keycloak, Zitadel: dozens | when asked for |

## Left out on purpose

| Not built, not planned | Use this |
|---|---|
| being an OIDC or OAuth provider for other apps | [Ory Hydra](https://github.com/ory/hydra) in front, Shinkai as its login and consent app (planned) |
| SAML, Active Directory, LDAP | Keycloak, Authentik |
| organisations and many tenants in one installation | Zitadel, Keycloak, Logto |
| pages inside the engine | [Shinkai Web](https://github.com/moeghifar/shinkai-web), a separate project: sign-in pages and a small admin console for people and config. For a full admin console: Keycloak, Zitadel, Authentik, Logto |

Shinkai stays small so that you can read it, change it and control every rule. That is the point of it.

## Who should choose what

| You want | Take |
|---|---|
| a small login inside your own Go and PostgreSQL project, for your own web and mobile apps, with protection on by default, and you can wait for the roadmap | Shinkai |
| single sign-on for a company, SAML, an admin console, today | Keycloak, Zitadel or Authentik |
| passkeys and social login today, as a service beside your app | Kratos, Hanko or Logto |
| a login inside a JavaScript app | better-auth or Supabase Auth |
| software that outsiders have attacked for years | any of the older ones, not Shinkai yet |

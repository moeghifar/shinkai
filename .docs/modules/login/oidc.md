# Login: OIDC

> **Not built yet.** This page is the plan. Everything here says how it will work, not what works today. A config with `methods.oidc` or a step such as `oidc:google` is refused at start, and a request with such a method gets 403 `LOGIN-METHOD-OFF`. When it comes: [next release](../../next-release.md).

People will log in with a provider such as Google or Keycloak. Shinkai will be the client. A provider will always be the first step, and PIN and MFA can follow.

```mermaid
sequenceDiagram
    participant C as Page or app
    participant S as Shinkai
    participant P as Provider
    C->>S: POST /v1/login, method oidc:google
    S-->>C: ticket, redirect_url
    C->>P: person logs in
    P-->>C: back to redirect_url with code, state
    C->>S: POST /v1/login/step with ticket, code, state
    S->>P: exchange code, with PKCE and client secret
    S->>S: check the ID token, find, join or create
    S-->>C: 202 next step, or 200
```

**What will be checked:** first `state`, `redirect_url` and `iss`, before anything is sent to the provider. If the provider's metadata says it always sends `iss`, a missing one is refused. The metadata must name exactly the configured `issuer`. Then the ID token: signature with the provider's keys (never `none` or HMAC), `iss`, `aud`, `azp`, `exp` and `iat` with `clock_skew`, `nonce`. `state` is the challenge of this login and is used up before the code is sent, so it works once. If the provider doesn't answer, the person starts again.

**Who is it?** The plan, asked in this order:

| Situation | `same_email: "join"` | `same_email: "refuse"` |
|---|---|---|
| provider's user id is linked already | log in | log in |
| no email, or the provider doesn't say it is verified | 403 `OIDC-EMAIL-UNVERIFIED` | the same |
| an account has this **verified** email, but is linked to another user of the same provider | 409 `OIDC-EMAIL-EXISTS` | the same |
| an account has this **verified** email | **join it** | 409 `OIDC-EMAIL-EXISTS` |
| nobody has it, `new_person: "create"` | new account, see below | the same |
| nobody has it, `new_person: "refuse"` | 403 `OIDC-UNKNOWN` | the same |

- **Joining is off by default.** `new_person` is also `refuse` by default.
- **Join needs more if the person has MFA:** then their own MFA is always asked, even with `mfa.mode: "off"`.
- **Join and create also need a code to that email**, asked right after the provider, unless its domain is in `trusted_email_domains`. A provider can only vouch for mail domains it runs itself. For Google, list only `gmail.com`: Google itself [recommends an extra check](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token) for addresses it doesn't host, because the address may have a new owner.
- Without this for new accounts, the former owner of an address could claim it here first. The domain must match exactly; subdomains don't count.
- **At a join, nothing is written to the account before the login is complete:** no link, no data.
- A new account is stored together with its link, as soon as the email is proven or trusted. If a required field is missing, the account is created and your app asks for it. So someone who closes the page during the PIN setup can come back.
- The link is the provider and its user id (`sub`), never the email.

**Merging data, `fill` (planned):** `{ "email": "email", "name": "name" }` means claim → field.
- Only when creating or joining, not at every login.
- Only **empty** fields are filled. What the person has stays.
- Every value must pass your schema. A wrong one is left out and reported to `OnEvent`.
- An email or phone counts as verified only if the provider says so, and only if no other account has it. Otherwise the value is left out.
- Tokens of the provider are not stored.

**Your callback page** should load nothing from other websites and send `Referrer-Policy: no-referrer`.

## Settings per provider

Planned. Today any provider in the config stops the start.

| Setting | Default | Meaning |
|---|---|---|
| `issuer`, `client_id`, `client_secret_env`, `scopes` | | from your provider; the secret stays in the environment |
| `clock_skew` | `60s` | allowed difference of the clocks |
| `redirect_url` | | one for `web`, one for `mobile`, not shared with another provider |
| `same_email` | `refuse` | `join`: join the account with the same verified email |
| `new_person` | `refuse` | `create`: make an account |
| `trusted_email_domains` | none | domains this provider runs itself; no extra code by email |
| `fill` | none | claim → field |

## Acceptance tests

For the time when it is built, with a fake provider:

| # | Test |
|---|---|
| 1 | Wrong signature, `none`, HMAC, wrong `iss`, `aud`, `azp` or `nonce`, and an old token are refused |
| 2 | A `state` works once, and only in the login that got it |
| 3 | An answer of one provider at the address of another is refused |
| 4 | An unverified email never joins or creates an account |
| 5 | Join and create need a code by email, unless the domain is listed; subdomains don't count |
| 6 | At a join, a person with MFA must use it, also with `mfa.mode: "off"` |
| 7 | A join that isn't finished leaves nothing in the account |
| 8 | A filled value never replaces an existing one and never breaks the schema |
| 9 | Every row of the table "Who is it?" gives exactly this result |

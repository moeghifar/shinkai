# Features: what is built

Checked on 2027-01-02 against the code of branch `feat/session-refresh`. What comes next is in [the next release](next-release.md).

Marks: `[v]` built and tested, `[~]` partly built (what is missing stands behind it), `[ ]` not built.

| Feature | Built | Partly | Not built |
|---|---|---|---|
| Login | 7 | 0 | 0 |
| Login by code | 6 | 0 | 0 |
| PIN | 4 | 0 | 2 |
| MFA | 6 | 1 | 1 |
| Sessions | 6 | 1 | 0 |
| Session refresh | 6 | 0 | 0 |
| Logout | 2 | 0 | 0 |
| Account | 9 | 3 | 5 |
| OIDC | 0 | 1 | 2 |
| Passkey and device lock | 0 | 1 | 2 |
| Codes and notices | 8 | 0 | 0 |
| Protection against attacks | 15 | 0 | 2 |
| Encryption and keys | 6 | 0 | 1 |
| Configuration | 5 | 0 | 0 |
| Ways to use it | 7 | 0 | 1 |
| Database | 4 | 0 | 2 |
| Speed | 6 | 0 | 0 |
| Tests | 4 | 1 | 3 |
| Docs | 4 | 1 | 0 |
| **Total** | **105** | **9** | **21** |

## Feature Login
- Login API: `POST /v1/login` [v]
- Next step of a login: `POST /v1/login/step` [v]
- List of login ways for your login page: `GET /v1/login/options` [v]
- Login with email and password [v]
- Login with username or phone number and password [v]
- Several login ways and their steps, chosen in the config [v]
- No step can be skipped, repeated or swapped [v]

## Feature Login by code
- Send a code, or send it again: `POST /v1/login/challenge` [v]
- Code by email as the first step [v]
- Code by WhatsApp or SMS as the first step [v]
- Code as an extra step after the password [v]
- A code works once, for a short time and a few tries [v]
- Growing waits before "send again", and a limit per day [v]

## Feature PIN
- PIN as an extra step of a login [v]
- Choose a PIN at the first login: `POST /v1/login/step` [v]
- Easy PINs are refused (123456, birthday, part of the phone number) [v]
- Wrong PINs end the login, then block the PIN for a day [v]
- A wrong PIN that starts a wait says how long (`retry_after`) [v]
- Change the PIN while signed in [ ]
- Ask for the PIN again inside your app [ ]

## Feature MFA
- Authenticator app as the second step [v]
- Add the authenticator app during login: `POST /v1/login/setup` [v]
- Recovery codes, each works once [v]
- Wrong authenticator codes: 3, then 10 seconds; the 9th ends the login; after 27 a day of waiting [v]
- MFA off or required, also per login way [v]
- MFA optional [~] who has it must use it, but nobody can add it by choice yet
- Code by email or phone before a PIN or MFA is added [v]
- Extra time for old accounts before MFA is required [v]
- Add or remove MFA and get new recovery codes while signed in [ ]

## Feature Sessions
- Who is signed in: `GET /v1/session` [v]
- Protect your own pages, also pages that need MFA [v]
- Safe cookies for web, tokens in the answer for mobile apps [v]
- Limit of devices per person; the oldest one makes room [v]
- A suspended account, or a reset of PIN or MFA, ends the sessions for good [v]
- A session that ended is deleted; sessions that ran out and known devices that were not used for 90 days are cleaned up [v]
- See your own devices and sign one out [~] the list is a Go function (`Session.List`): no HTTP call yet, and no signing out of another device

## Feature Session refresh
- The login gives out a refresh token [v]
- Stay signed in for 7 days: `POST /v1/session/refresh`, signed by the device [v]
- Try again after a lost answer, for 60 seconds [v]
- A refresh token without the key of its device is useless and ends the session [v]
- Two tabs and a reloaded page are not taken for a thief [v]
- An end after a time without a refresh (`session.idle_timeout`) [v]

## Feature Logout
- Logout: `POST /v1/logout`, and `Session.End` in Go [v]
- Sign out on all devices: `POST /v1/logout/all`, and `Session.EndAll` in Go [v]

## Feature Account
- Create a person, from Go or with `account create` [v]
- Your own fields per person, checked by your rules [v]
- Mark an email or phone as verified, from Go or with `account verify` [v]
- Only a verified email or phone can log in, and only for one account [v]
- Weak passwords are refused [v]
- Import people with their old password hash [v]
- End a block after wrong tries, from Go or with `account unlock` [v]
- Reset PIN or MFA of a person, from Go [v]
- Reset PIN or MFA with a command [ ]
- Suspend or close an account [~] the status is obeyed and ends the sessions, but only SQL can set it
- Delete a person [~] closed accounts are deleted on their date, but nothing closes one yet
- Find a person by proven email, phone or username, in Go [v]
- Read and change a person [ ]
- Set or change a password [ ]
- Forgotten password [ ]
- Signup by the person [ ]
- Code to verify a new email or phone [~] texts are ready, nothing sends them

## Feature OIDC
- Login with Google and other providers [ ]
- Join a provider login with an existing account [ ]
- Database table and notice text [~] ready, nothing uses them

## Feature Passkey and device lock
- Passkey as the first or second step [ ]
- Device lock (fingerprint, face or phone PIN) [ ]
- Database columns for both [~] ready, nothing uses them

## Feature Codes and notices
- Email by your mail server (SMTP), only encrypted [v]
- SMS and WhatsApp by the web API of your provider [v]
- Sending queue that tries again after a failure [v]
- Texts in English and Indonesian, or your own templates [v]
- Notice: login from a new device [v]
- Notice: PIN or authenticator app added [v]
- Notice: recovery code used, or a step was blocked [v]
- Many events of one kind give one mail; limit of messages per minute [v]

## Feature Protection against attacks
- Growing block after wrong passwords and codes [v]
- Right passwords never use up a limit; wrong ones stay counted [v]
- Lock after 100 wrong tries in a row (`lock_after`) [v]
- Strangers can't lock you out of a device you used before [v]
- Limits per IP address for logins and codes [v]
- Limit per IP address for refresh and logout [v]
- A token that is unknown or has ended gives an event, at most 10 a minute for one IP address [v]
- A try that a busy server never checked doesn't bring a block closer [v]
- Known and unknown addresses get the same answer, after the same time [v]
- The device signs the whole body of every login call, so a stolen ticket is useless on another device [v]
- Other websites can't log in or act for a person [v]
- The own address from the config (`public_origin`) [v]
- Protective headers on every answer; HSTS with own TLS [v]
- About 22,000 common passwords are refused [v]
- Check of new passwords against leaked ones [ ]
- Only strict JSON requests; made-up client IPs don't count [v]
- Too many password checks at once: "busy" with `Retry-After` instead of a stuck server [v]
- Every login result goes to your audit function (Go package); the service writes it to its log [v]
- Warning when many accounts are attacked at once [ ]

## Feature Encryption and keys
- Personal data, password and PIN hashes and MFA secrets are encrypted [v]
- Tokens are stored only as hashes, codes never [v]
- The service makes its own keys; a missing or wrong master key stops the start [v]
- Change the master key [v]
- The database refuses to delete keys [v]
- No password, code or token in logs [v]
- Change the key that encrypts the data [ ]

## Feature Configuration
- One JSON file, plus environment variables for the service [v]
- A wrong setting stops the start and is named; a risky one gives a warning [v]
- Warning for a setting below NIST or ASVS [v]
- A login way that isn't built yet is refused at start [v]
- Every setting has an effect [v]

## Feature Ways to use it
- Go package: all routes with one call, or login without HTTP [v]
- Fiber app with your own paths [v]
- Own service: `serve`, `db up`, `db status`, `key`, `health` [v]
- Health checks: `GET /livez`, `GET /readyz` [v]
- Docker image, and Docker Compose to try it [v]
- Example client for the command line: login, refresh, logout [v]
- Licence (Apache 2.0) and a security policy [v]
- Published release with a version number [ ]

## Feature Database
- PostgreSQL 18: make all tables, safe to run again [v]
- Update the tables to a newer version: numbered steps, all or nothing, same result as a new install [v]
- The service refuses to start on tables that are older or newer than the program [v]
- Hourly clean-up of old rows: under 5 ms with 100 million accounts [v]
- New accounts don't wait for each other [v]
- Several servers on one database [v]
- Bun instead of pgx [ ]

## Feature Speed
- Equal reads at the same time share one query [v]
- Session checks keep sharing while others log in [v]
- Optional session cache, off by default [v]
- Best cache time, measured: 5 seconds if you turn it on [v]
- Load test tool, and first results in the docs [v]
- Final load test, with a 10-minute endurance run [v]

## Feature Tests
- Tests for the package, every login flow, and attacks on the real service [v]
- Full login flow and attack runs pass on the newest code [v]
- 14 login scenarios recorded with a real mail server and authenticator app [v]
- Slow attack tests and long random tests [~] only run by hand
- Automatic checks on GitHub, passed on 2026-12-30 [v]
- Real mail, SMS and WhatsApp providers [ ]
- Real browsers, phones and a real proxy [ ]
- Security test by somebody outside [ ]

## Feature Docs
- README with a quick start [v]
- Design, configuration, security and known risks [v]
- Guide: using the API [v]
- Performance, standards, next release [v]
- API file `openapi.yaml` [~] every answer of the tests matches it; the health checks are missing

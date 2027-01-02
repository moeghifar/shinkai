# Configuration

One JSON file sets the behaviour. Secrets are never in it.

- [Starting](#starting)
- [Complete example](#complete-example)
- [What each block does](#what-each-block-does)
- [Every setting](#every-setting)
- [Throttle](#throttle)
- [Refused at start](#refused-at-start)
- [Warnings at start](#warnings-at-start)

## Starting

```go
sk, err := shinkai.New(ctx, shinkai.Config{
	Store:     shinkai.PGX(pool),
	MasterKey: masterKey, // 32 random bytes
	Settings:  settings,  // from shinkai.ParseSettings(file)
	Senders:   senders,   // secrets come from your environment
	OnEvent:   audit,     // optional
})
```

- **Smallest settings:** `{}`. That is email and password, no MFA.
- In the standalone service, secrets come from the environment: `DB_DSN`, `SHINKAI_MASTER_KEY`, `SHINKAI_PREVIOUS_MASTER_KEY` while you change it, and the names used in the file, such as `password_env`. `SHINKAI_CONFIG` is the path of the file. The full list is in the [README](../../README.md).
- As a package, Shinkai never reads environment variables. `SendersFrom(settings.Delivery, os.Getenv)` makes the senders of the file, with a function of yours that gives the secrets.
- An unknown or wrong setting stops the start and is named.
- The file is read on top of the defaults. A list in the file replaces the whole default list. `notices.send` and `session.max_devices` keep the default of every key you don't name.
- A request can never change a setting.

## Complete example

It shows every block. The values are examples, not all of them defaults: those are in [Every setting](#every-setting). OIDC, passkey and device lock aren't built yet: with these blocks the service refuses to start. [shinkai.example.json](../../shinkai.example.json) works today.

```json
{
  "service_name": "Tokoku",
  "identity": {
    "identifiers": [{ "field": "email", "type": "email" }, { "field": "phone", "type": "phone", "country": "62" }],
    "schema": {
      "type": "object",
      "additionalProperties": false,
      "required": ["email"],
      "properties": {
        "email": { "type": "string" },
        "phone": { "type": "string" },
        "username": { "type": "string", "pattern": "^[a-z][a-z0-9._-]{2,31}$" },
        "nik": { "type": "string", "pattern": "^[0-9]{16}$" },
        "address": {
          "type": "object",
          "additionalProperties": false,
          "required": ["city"],
          "properties": {
            "city": { "type": "string", "maxLength": 100 },
            "postcode": { "type": "string", "pattern": "^[0-9]{5}$" }
          }
        },
        "name": { "type": "string", "maxLength": 200 }
      }
    }
  },
  "login": {
    "options": [
      { "steps": ["identifier_password", "pin"], "mfa": "required" },
      { "steps": ["email_otp", "pin"], "mfa": "required" },
      { "steps": ["oidc:google"], "mfa": "required" },
      { "steps": ["mfa_passkey"] }
    ],
    "ticket_ttl": "15m",
    "min_answer_time": "500ms"
  },
  "methods": {
    "identifier_password": {
      "min_len": 15,
      "max_len": 256,
      "blocklist": [],
      "hash": { "algorithm": "pbkdf2-sha256", "iterations": 600000 },
      "max_parallel": 0,
      "max_wait": "2s",
      "throttle": {
        "tries_per_delay": 10,
        "delays": ["10m", "10m", "10m", "10m", "10m"],
        "final": { "action": "wait", "wait": "24h" },
        "reset_after": "720h"
      }
    },
    "email_otp": {
      "digits": 6,
      "ttl": "10m",
      "tries_per_code": 5,
      "resend_after": ["70s", "2m", "5m", "15m", "1h"],
      "per_day": 30,
      "throttle": {
        "tries_per_delay": 10,
        "delays": ["10m", "1h"],
        "final": { "action": "wait", "wait": "24h" },
        "reset_after": "168h"
      }
    },
    "phone_otp": {
      "channels": ["whatsapp", "sms"],
      "digits": 6,
      "ttl": "5m",
      "tries_per_code": 5,
      "resend_after": ["70s", "2m", "10m", "1h"],
      "per_day": 5,
      "throttle": {
        "tries_per_delay": 10,
        "delays": ["10m", "1h"],
        "final": { "action": "wait", "wait": "24h" },
        "reset_after": "168h"
      }
    },
    "mfa_authenticator": {
      "kind": "totp",
      "algorithms": ["sha1", "sha256", "sha512"],
      "default": "sha1",
      "digits": 6,
      "period": "30s",
      "skew_steps": { "back": 1, "ahead": 0 },
      "throttle": {
        "tries_per_delay": 3,
        "delays": ["10s", "10s"],
        "new_logins": 2,
        "final": { "action": "wait", "wait": "24h" },
        "reset_after": "168h"
      }
    },
    "mfa_passkey": { "rp_id": "example.com", "origins": ["https://app.example.com"] },
    "mfa_device_lock": { "algorithms": ["ml-dsa-65+p256"] },
    "recovery_codes": {
      "count": 10,
      "throttle": {
        "tries_per_delay": 5,
        "delays": ["10m", "1h"],
        "final": { "action": "wait", "wait": "24h" },
        "reset_after": "168h"
      }
    },
    "pin": {
      "min_length": 6,
      "max_length": 6,
      "throttle": {
        "delays": ["1s", "2m", "5m"],
        "new_logins": 2,
        "final": { "action": "wait", "wait": "24h" },
        "reset_after": "24h"
      }
    },
    "oidc": {
      "google": {
        "issuer": "https://accounts.google.com",
        "client_id": "<id>",
        "client_secret_env": "SHINKAI_OIDC_GOOGLE_SECRET",
        "scopes": ["openid", "email"],
        "clock_skew": "60s",
        "redirect_url": { "web": "https://app.example.com/login/google", "mobile": "https://app.example.com/m/login/google" },
        "same_email": "refuse",
        "trusted_email_domains": ["gmail.com"],
        "new_person": "create",
        "fill": { "email": "email", "name": "name" }
      }
    }
  },
  "mfa": {
    "mode": "optional",
    "methods": ["mfa_authenticator", "mfa_passkey", "mfa_device_lock"],
    "confirm": "auto",
    "migration": { "since": "2027-01-15", "grace_days": 14, "grace_logins": 5 }
  },
  "session": {
    "access_ttl": "1h",
    "max_age": "168h",
    "idle_timeout": "168h",
    "retry_window": "60s",
    "max_devices": { "web": 1, "mobile": 1 },
    "device_clock_skew": "5m",
    "aal2_max_age": "24h"
  },
  "cache": { "session_ttl": "0s", "session_max": 100000 },
  "rate_limit": {
    "login_per_ip": "100/1m",
    "login_failures_per_ip": "50/10m",
    "login_per_ip_and_identifier": "3/1m",
    "refresh_per_ip": "300/1m",
    "codes_per_ip": "10/1m"
  },
  "delivery": {
    "email": {
      "from": "Tokoku <no-reply@example.com>",
      "type": "smtp",
      "host": "smtp.example.com",
      "port": 587,
      "tls": "starttls",
      "user_env": "SHINKAI_SMTP_USER",
      "password_env": "SHINKAI_SMTP_PASSWORD",
      "connect_timeout": "5s",
      "send_timeout": "15s"
    },
    "sms": {
      "type": "api",
      "url": "https://api.sms-provider.example/v1/send",
      "headers": { "Authorization": "Bearer ${SHINKAI_SMS_API_KEY}" },
      "body": { "to": "{{to}}", "text": "{{text}}" },
      "send_timeout": "15s"
    },
    "whatsapp": {
      "type": "api",
      "url": "https://api.wa-provider.example/v1/messages",
      "headers": { "Authorization": "Bearer ${SHINKAI_WA_API_KEY}" },
      "body": { "to": "{{to}}", "template": "login_code_{{locale}}", "params": ["{{code}}"] },
      "send_timeout": "15s"
    },
    "queue": { "workers": 4, "retry_after": ["5s", "15s"], "lease": "2m", "max_per_minute": 300 },
    "templates_dir": ""
  },
  "notices": {
    "send": {
      "mfa_added": true,
      "pin_added": true,
      "oidc_linked": true,
      "recovery_code_used": true,
      "step_blocked": true,
      "new_device": true
    },
    "repeat_after": "1h",
    "per_day": 10,
    "ttl": "72h",
    "help": "https://app.example.com/help/security"
  },
  "i18n": { "default": "en", "locales": ["en", "id"] },
  "messages": { "id": { "LOGIN-INVALID": "Login atau kata sandi salah" } },
  "trusted_origins": [],
  "public_origin": "https://id.example.com",
  "trusted_proxies": [],
  "show": { "response": false, "log": false },
  "log": { "level": "info", "format": "json" }
}
```

## What each block does

| Block | Purpose | More |
|---|---|---|
| `service_name` | name in mails and in the authenticator app; refused as a password | |
| `identity` | the values of a person as JSON Schema 2020-12, and which fields they can log in with | [Identity](#identity) |
| `login` | the ways to log in, how long an unfinished login lives, the shortest answer time | [Login options](../modules/login/README.md#login-options) |
| `methods` | settings of each method; a method without settings can't be used. Passwords and their settings are there without a block; `"identifier_password": null` switches them off | [Throttle](#throttle) |
| `mfa` | who needs MFA, which methods count, the grace period for existing users | [Adding a method](../modules/login/pin-and-mfa.md#adding-a-missing-pin-or-mfa-method) |
| `session` | lifetimes, devices per type | [Session](../modules/session/README.md) |
| `cache` | sessions in memory, off by default | [Session cache](../modules/session/README.md#session-cache) |
| `rate_limit` | requests per IP | [Limits](security.md#limits) |
| `delivery` | how mails, SMS and WhatsApp messages are sent | [Messages](../modules/messages/README.md) |
| `notices` | which security notices are sent | [Messages](../modules/messages/README.md) |
| `i18n`, `messages` | languages, and your own texts per error code | |
| `trusted_origins` | other websites that may call the API | [HTTP](http.md#requests-from-other-websites) |
| `public_origin` | the address of this service as browsers see it, such as `https://id.example.com`. When set, only this and `trusted_origins` count as the own website, and the `Host` and `X-Forwarded-Host` headers are ignored for that. Set it in production. Empty: taken from the request | [HTTP](http.md#requests-from-other-websites) |
| `trusted_proxies` | whose `X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` are believed: an IP or a network, `/7` or smaller. **Behind a proxy you must set it**, otherwise everybody shares one IP | |
| `show` | reveal the exact reason of a failure, to clients or in the log. Both off | [Security](security.md#what-is-hidden) |
| `log` | level and format. Only the standalone service uses them; as a package, Shinkai writes to `Config.Logger` | |

## Every setting

"Range" is the smallest and largest value that is accepted. Every block has defaults, so you only write what you change: `"email_otp": {}` switches the method on with all defaults of the table.

**Login, MFA and session**

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `service_name` | `Shinkai` | 1 to 100 bytes | |
| `identity.identifiers`, `identity.schema` | email only, required | | see [Identity](#identity) |
| `login.options` | `[{ "steps": ["identifier_password"] }]` | at least one | the ways to log in |
| `login.options[].mfa` | the value of `mfa.mode` | `optional`, `required` | can't be set while `mfa.mode` is `off` |
| `login.options[].without_email` | `refuse` | `refuse`, `skip` | for a code as a later step, when the person has no verified address for it |
| `login.ticket_ttl` | `15m` | 1 minute to 1 hour | from the last correct step; at most 1 hour in total |
| `login.min_answer_time` | `500ms` | 100 ms to 5 s | no login answer comes earlier |
| `mfa.mode` | `optional` | `off`, `optional`, `required` | |
| `mfa.methods` | `["mfa_authenticator"]` if that method has settings, else empty | | only `mfa_authenticator` is built |
| `mfa.confirm` | `auto` | `auto`, `login` | `auto`: a code by message before a PIN or MFA method is added |
| `mfa.migration.since` | off without the block | a date | accounts made before it get a grace period |
| `mfa.migration.grace_days`, `grace_logins` | `14`, `5` | 1 to 90, 1 to 100 | whichever ends first |
| `session.access_ttl` | `1h` | 1 minute to 24 hours | access token. Not longer than `max_age`. A [refresh](../modules/session/README.md#refresh) gives a new one |
| `session.max_age` | `168h` | 1 to 720 hours | whole session, counted from the login. No refresh works after it |
| `session.idle_timeout` | `168h` | 1 minute to 720 hours, not shorter than `access_ttl` | no refresh after this long without one. As long as `max_age` or longer, it changes nothing: lower it to end sessions that are not used, and raise it together with `max_age` |
| `session.retry_window` | `60s` | 0 to 5 minutes | how long the refresh token before the current one still works, for a refresh whose answer was lost. `0s`: never |
| `session.max_devices` | 1 `web`, 1 `mobile` | 1 to 100 each | sessions of one person per device type. One login too many replaces the session of that type that was refreshed longest ago, see [Devices](../modules/session/README.md#devices) |
| `session.device_clock_skew` | `5m` | 30 s to 15 minutes | how far `device.signed_at` may be away from the server |
| `session.aal2_max_age` | `24h` | 1 minute to 168 hours | how long MFA counts |
| `cache.session_ttl` | `0s` | 0 to 60 s | above 0, a session ended on another server works up to this long |
| `cache.session_max` | `100000` | 1 to 10,000,000 | most sessions in memory, per server |

**Methods**

| Setting under `methods` | Default | Range | Meaning |
|---|---|---|---|
| `identifier_password.min_len` | `15` | 8 to 64 | characters |
| `identifier_password.max_len` | `256` | 64 to 256 | bytes |
| `identifier_password.blocklist` | empty | | your own refused passwords |
| `identifier_password.hash.algorithm` | `pbkdf2-sha256` | `pbkdf2-sha256`, `pbkdf2-sha384`, `scrypt` | also for PINs |
| `identifier_password.hash.iterations` | `600000` | 600,000 to 5,000,000; from 220,000 with `pbkdf2-sha384` | PBKDF2 only |
| `identifier_password.hash.ln`, `p` | `17`, `1` | 17 to 18, 1 to 4 | scrypt only: its cost N = 2^`ln`, and its value `p` |
| `identifier_password.max_parallel` | `0` | 0 to 256 | passwords and PINs hashed at once; 0 = three quarters of the processors, at least 1. The rest stays free for session checks, which would otherwise wait for seconds while many people log in. scrypt can get fewer places, so that they fit into half of the memory limit |
| `identifier_password.max_wait` | `2s` | 100 ms to 10 s | longest wait for a place, then `LOGIN-BUSY`. Its `Retry-After` is this time in whole seconds, at least 1 |
| `email_otp`, `phone_otp`: `digits` | `6` | 6 to 8 | |
| `ttl` | `10m` by email, `5m` by phone | 1 to 15 minutes | how long a code works |
| `tries_per_code` | `5` | 1 to 10 | |
| `resend_after` | email: `70s`, `2m`, `5m`, `15m`, `1h`; phone: `70s`, `2m`, `10m`, `1h` | 1 to 20 waits of 30 s to 24 hours, equal or growing | wait before the next code |
| `per_day` | `30` by email, `5` by phone | 1 to 100 | messages to one address. Requests from a known device or after a correct step have their own count |
| `phone_otp.channels` | `["whatsapp", "sms"]` | | the first is used if the app names none |
| `mfa_authenticator.kind` | `totp` | `totp` | |
| `mfa_authenticator.algorithms`, `default` | `sha1`, `sha256`, `sha512`; `sha1` | | `default` is used for new authenticators and must be in the list. Taking an algorithm out doesn't stop authenticators that already use it |
| `mfa_authenticator.digits`, `period` | `6`, `30s` | 6 to 8, 30 to 60 s | for new authenticators |
| `mfa_authenticator.skew_steps.back`, `ahead` | `1`, `0` | 0 to 2, 0 to 1 | how many codes before and after the current one also work |
| `recovery_codes.count` | `10` | 5 to 20 | they are always on when there is an MFA method |
| `pin.min_length`, `max_length` | `6`, `6` | 6 to 12 | digits |
| `mfa_passkey`, `mfa_device_lock`, `oidc` | | | **not built yet: refused at start** |

**Wrong tries**, in the block `throttle` of each method. The fields are explained in [Throttle](#throttle).

| Method | `tries_per_delay` | `delays` | `final` | `reset_after` | `lock_after` |
|---|---|---|---|---|---|
| `identifier_password` | `10` | 5 times `10m` | wait `24h` | `720h` | `100` |
| `email_otp`, `phone_otp` | `10` | `10m`, `1h` | wait `24h` | `168h` | `100` |
| `mfa_authenticator`, with `new_logins` `2` | `3` | `10s`, `10s` | wait `24h` | `168h` | `100` |
| `recovery_codes` | `5` | `10m`, `1h` | wait `24h` | `168h` | `100` |
| `pin`, with `new_logins` `2` | `1` | `1s`, `2m`, `5m` | wait `24h` | `24h` | `100` |

Ranges: `tries_per_delay` 1 to 100 (PIN: only 1), 1 to 20 `delays` of 1 second to 30 days, `final.wait` 1 minute to 30 days, `reset_after` 1 minute to 365 days, `new_logins` 0 to 10 for `pin` and `mfa_authenticator` (other methods: only 0), `lock_after` 0 or more.

**Requests per IP**, written as number/time. The number is 1 to 100,000, the time 1 second to 24 hours. What they count is in [Limits](security.md#limits).

| Setting under `rate_limit` | Default |
|---|---|
| `login_per_ip` | `100/1m` |
| `login_failures_per_ip` | `50/10m` |
| `login_per_ip_and_identifier` | `3/1m` |
| `codes_per_ip` | `10/1m` |
| `refresh_per_ip` | `300/1m`. Refreshes, logouts and sign out everywhere, together |

**Messages**

| Setting | Default | Range | Meaning |
|---|---|---|---|
| `delivery.email.type`, `port`, `tls` | `smtp`, `587`, `starttls` | `tls`: `starttls` or `tls` | |
| `delivery.email.from`, `host` | none | | needed in this block |
| `delivery.email.user_env`, `password_env` | none | both or neither | names of environment variables |
| `delivery.email.connect_timeout` | `5s` | 1 to 30 s | part of `send_timeout` |
| `delivery.email.send_timeout` | `15s` | 1 to 60 s | |
| `delivery.sms`, `delivery.whatsapp`: `type`, `send_timeout` | `api`, `15s` | 1 to 60 s | |
| `url`, `headers`, `body` | none | | `url` is `https` only. `headers` can hold `${NAME}` from the environment. `body` needs `{{to}}`, and `{{code}}` or `{{text}}`; it can also have `{{subject}}`, `{{html}}`, `{{id}}` and `{{locale}}` |
| `delivery.queue.workers` | `4` | 1 to 64 | messages sent at once |
| `delivery.queue.retry_after` | `5s`, `15s` | up to 10 pauses of 1 s to 10 minutes | pauses between the tries of one message |
| `delivery.queue.lease` | `2m` | 30 s to 1 hour | after this time another worker takes over a message. Must be longer than every `send_timeout` |
| `delivery.queue.max_per_minute` | `300` | 1 to 100,000 | per server |
| `delivery.templates_dir` | empty: the built-in ones | | a folder with your own templates |
| `notices.send` | all six `true` | | `mfa_added`, `pin_added`, `oidc_linked` (never happens yet), `recovery_code_used`, `step_blocked`, `new_device` |
| `notices.repeat_after` | `1h` | 1 minute to 24 hours | shortest time between two mails of the same notice |
| `notices.per_day` | `10` | 1 to 100 | mails of the same notice to one address |
| `notices.ttl` | `72h` | 48 to 168 hours | how long sending is tried |
| `notices.help` | empty | a plain `https` or `mailto` address | where a person gets help |

**The rest**

| Setting | Default | Meaning |
|---|---|---|
| `i18n.default`, `i18n.locales` | `en`; `en`, `id` | |
| `messages` | empty | language, then error code, then your text |
| `trusted_origins`, `trusted_proxies` | empty | |
| `public_origin` | empty | |
| `show.response`, `show.log` | `false` | |
| `log.level` | `info` | `debug`, `info`, `warn`, `error` |
| `log.format` | `json` | `json`, `text` |

### Identity

- `identity.identifiers` lists the login fields in order. The first field that a typed value fits is used. `type` says how it is cleaned: `email`, `phone`, `username` or `text`. A `phone` can have a `country` such as `62`, for numbers typed with a `0` in front. `text` needs a `pattern` that refuses empty text.
- Default: email only, required.
- Field names are small letters, digits and `_`, at most 32.
- The schema needs `"type": "object"`, `properties` and `additionalProperties: false`, and every `pattern` must be written as `^…$`. Otherwise JSON Schema also accepts longer text that only contains a match.
- `$ref` to a file or website is refused.

## Throttle

One rule for wrong tries, the same for every method:

```json
{ "tries_per_delay": 10, "delays": ["10m", "1h"], "final": { "action": "wait", "wait": "24h" }, "reset_after": "168h", "lock_after": 100 }
```

| Field | Meaning |
|---|---|
| `tries_per_delay` | after this many wrong tries, the next delay starts. For the PIN always 1 |
| `delays` | the waiting times, one after the other, equal or growing |
| `final` | when the list is used up. `wait`: this time, again and again. `lock`: until your app calls `Unlock` |
| `reset_after` | the count starts at zero after this long without a try. It can't be shorter than the longest wait |
| `lock_after` | after this many wrong tries in a row the method is locked until your app calls `Unlock`, whatever `final` says. Default 100 (NIST SP 800-63B). 0: never |
| `new_logins` | PIN and authenticator only: the last wrong try of a round ends the login, and this is how often a new login gives another round before `final`. See [PIN](../modules/login/pin-and-mfa.md#pin) and [Wrong codes](../modules/login/pin-and-mfa.md#wrong-codes). A config that sets the `throttle` of the authenticator without `new_logins` gets the default `2` |

This example: wrong try 10 waits 10 minutes, 20 waits 1 hour, 30, 40 and so on wait 24 hours, and try 100 locks the method.

## Refused at start

- an unknown setting, a value of the wrong kind or outside its range
- a method that isn't built yet: `mfa_passkey`, `mfa_device_lock`, `oidc`
- a missing or wrong master key, or one that is a pattern: all zero, repeated, or counting up or down; or missing keys while accounts exist
- two login options with the same first step, `pin` as first step, a method without settings
- `mfa: "required"` without any MFA method
- a PIN or MFA that may have to be added with `confirm: "auto"`, without `email_otp` or `phone_otp`
- a code method that a login can need, without a sender for each of its channels
- a `delivery.queue.lease` that isn't longer than every `send_timeout`
- a `session.access_ttl` that is longer than `session.max_age`, or a `session.idle_timeout` that is shorter than `session.access_ttl`
- waits that get shorter, or a `reset_after` that is shorter than the longest wait
- `trusted_proxies` with a network larger than `/7`: two halves would trust everybody
- sending tries that together take longer than the first `resend_after`: tries × `send_timeout` (which includes connecting) plus the pauses in `retry_after`
- mail without encryption, or an API address without `https`
- an environment variable that the file names but that is empty
- a template that is missing, doesn't fill, has a code in a notice, or no code in a code mail
- a line break in `service_name` or `from`; a `help` address that isn't a plain `https` or `mailto` address

All problems of the settings are reported together, so you can fix them in one go. The ranges are in [Every setting](#every-setting); in the code they are in `numbers()` in `pkg/settings.go`.

## Warnings at start

Allowed, but weaker:

- codes by phone as the only way in
- an option whose only step is a code by message, without MFA
- one option requires MFA while another one doesn't
- MFA without passkey or device lock: a fake login page can pass on the codes. Until those are built, every config that uses MFA gets this warning
- a password of fewer than 15 characters where it is the only step
- `lock_after` at 0 or above 100, for each method: NIST asks for a lock after at most 100 wrong tries in a row
- a code by message that works longer than 10 minutes, an authenticator code that works longer than 2 minutes, or `aal2_max_age` above 24 hours
- `show.response` is on
- a code method without its block in `delivery`: then your app must pass its own sender
- `mfa_added`, `pin_added`, `oidc_linked` or `recovery_code_used` is switched off, `help` is empty, or notices can happen but no mail is set up
- `cache.session_ttl` is above `0s`: a session ended on another server, by a command or with SQL works up to this long
- `min_answer_time` is shorter than checking a password in your current form. For imported forms, the warning comes when you import: from a third of `min_answer_time`, because several requests at once wait for each other

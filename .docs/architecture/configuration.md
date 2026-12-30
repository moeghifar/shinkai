# Configuration

One JSON file sets the behaviour. Secrets are never in it.

- [Starting](#starting)
- [Complete example](#complete-example)
- [What each block does](#what-each-block-does)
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
- In the standalone service, secrets come from the environment: `DB_DSN`, `SHINKAI_MASTER_KEY`, and the names used in the file, such as `password_env`. As a package, Shinkai never reads environment variables.
- An unknown or wrong setting stops the start and is named.
- A request can never change a setting.

## Complete example

It shows every block. The values are examples, not all of them defaults. OIDC, passkey and device lock aren't built yet: with these blocks the service refuses to start. [shinkai.example.json](../../shinkai.example.json) works today.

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
        "tries_per_delay": 5,
        "delays": ["10m", "1h"],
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
  "trusted_proxies": [],
  "show": { "response": false, "log": false },
  "log": { "level": "info", "format": "json" }
}
```

## What each block does

| Block | Purpose | More |
|---|---|---|
| `service_name` | name in mails; refused as a password | |
| `identity` | the values of a person as JSON Schema 2020-12, and which fields they can log in with | [Identity](#identity) |
| `login` | the ways to log in, how long an unfinished login lives, the shortest answer time | [Login options](../modules/login/README.md#login-options) |
| `methods` | settings of each method; a method without settings can't be used | [Throttle](#throttle) |
| `mfa` | who needs MFA, which methods count, the grace period for existing users | [Adding a method](../modules/login/pin-and-mfa.md#adding-a-missing-pin-or-mfa-method) |
| `session` | lifetimes, devices per type | [Session](../modules/session/README.md) |
| `cache` | sessions in memory, off by default | [Session cache](../modules/session/README.md#session-cache) |
| `rate_limit` | requests per IP | [Limits](security.md#limits) |
| `delivery` | how mails, SMS and WhatsApp messages are sent | [Messages](../modules/messages/README.md) |
| `notices` | which security notices are sent | [Messages](../modules/messages/README.md) |
| `i18n`, `messages` | languages, and your own texts per error code | |
| `trusted_origins` | other websites that may call the API | [HTTP](http.md#requests-from-other-websites) |
| `public_origin` | the address of this service as browsers see it, such as `https://id.example.com`. When set, only this and `trusted_origins` count as the own website, and the `Host` and `X-Forwarded-Host` headers are ignored for that. Set it in production. Empty: taken from the request | [HTTP](http.md#requests-from-other-websites) |
| `trusted_proxies` | whose `X-Forwarded-For` is believed. **Behind a proxy you must set it**, otherwise everybody shares one IP | |
| `show` | reveal the exact reason of a failure, to clients or in the log. Both off | [Security](security.md#what-is-hidden) |
| `log` | level and format | |

| Setting | Default | Meaning |
|---|---|---|
| `login.options` | `[{ "steps": ["identifier_password"] }]` | |
| `login.ticket_ttl` | `15m` | from the last correct step; at most 1 hour in total |
| `login.min_answer_time` | `500ms` | no login answer comes earlier |
| `mfa.mode` | `optional` | `off`, `optional` or `required` |
| `mfa.confirm` | `auto` | a code by message before a PIN or MFA method is added |
| `methods.identifier_password.max_parallel` | `0` | passwords hashed at once; 0 = three quarters of the processors, at least 1. The rest stays free for session checks, which would otherwise wait for seconds while many people log in |
| `methods.oidc.<name>.same_email` | `refuse` | or `join` |
| `methods.oidc.<name>.new_person` | `refuse` | or `create` |
| `session.access_ttl`, `max_age` | `1h`, `168h` | access token, whole session |
| `session.max_devices` | 1 web, 1 mobile | up to 100 |
| `session.aal2_max_age` | `24h` | how long MFA counts |
| `cache.session_ttl` | `0s` | 0 to 60 seconds. Above 0, a session ended on another server works up to this long |
| `cache.session_max` | `100000` | most sessions in memory, per server; 1 to 10,000,000 |

### Identity

- `rate_limit.refresh_per_ip` and `session.retry_window` do nothing until refresh is built. Taking an algorithm out of `mfa_authenticator.algorithms` doesn't stop authenticators that already use it.
- `identity.identifiers` lists the login fields in order. The first field that a typed value fits is used. `type` says how it is cleaned: `email`, `phone`, `username` or `text`.
- Default: email only, required.
- The schema needs `additionalProperties: false`, and every `pattern` must be written as `^…$`. Otherwise JSON Schema also accepts longer text that only contains a match.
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
| `lock_after` | after this many wrong tries in a row the method is locked until `Unlock` or a new password, whatever `final` says. Default 100 (NIST SP 800-63B). 0: never |
| `new_logins` | PIN only: how often a new login gives another round before `final`, see [PIN](../modules/login/pin-and-mfa.md#pin) |

This example: wrong try 10 waits 10 minutes, 20 waits 1 hour, 30, 40 and so on wait 24 hours, and try 100 locks the method.

## Refused at start

- an unknown setting, a value of the wrong kind or outside its range
- a missing, all-zero, repeated or wrong master key, or missing keys while accounts exist
- two login options with the same first step, `pin` as first step, a method without settings
- `mfa: "required"` without any MFA method
- a PIN or MFA that may have to be added with `confirm: "auto"`, `same_email: "join"` or `new_person: "create"`, while no code can be sent
- two OIDC providers with the same `redirect_url`
- sending tries that together take longer than the first `resend_after`: tries × `send_timeout` (which includes connecting) plus the pauses in `retry_after`
- mail without encryption, or an API address without `https`
- a template that is missing, doesn't fill, has a code in a notice, or no code in a code mail
- a line break in `service_name` or `from`; a `help` address that isn't a plain `https` or `mailto` address

The smallest and largest value of each number is in `numbers()` in `pkg/settings.go`; the error at start names both. For example: `notices.repeat_after` 1 minute to 24 hours, `notices.per_day` 1 to 100, `notices.ttl` 48 to 168 hours.

## Warnings at start

Allowed, but weaker:

- codes by phone as the only way in
- an option whose only step is a code by message, without MFA
- one option with `mfa: "required"` while another way in has neither that nor a passkey or device lock
- MFA without passkey or device lock
- a needed notice is switched off, `help` is empty, or notices can happen but no mail is set up
- `cache.session_ttl` is above `0s`: a session ended on another server, by a command or with SQL works up to this long
- `min_answer_time` is shorter than checking a password in your current form. For imported forms, the warning comes when you import: from a third of `min_answer_time`, because several requests at once wait for each other

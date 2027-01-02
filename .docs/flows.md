# Recorded login flows

Every call on this page really happened. `test/flows/run.sh` started the service, sent each request with `curl`, and
wrote down the request and the answer. If an answer isn't the expected one, the script fails.

| | |
|---|---|
| Recorded | 2026-12-30 (UTC) |
| Service | `shinkai serve` on PostgreSQL 18, one config for each part A to E |
| Mail | [Mailpit](https://mailpit.axllent.org) 1.35.1: Shinkai sends by SMTP with STARTTLS, the script reads the mailbox |
| Authenticator | [Vaultwarden](https://github.com/dani-garcia/vaultwarden) 1.38.0 with the Bitwarden client `bw` 2026.11.2: it keeps the secret and makes the codes |
| People | made up: `ana`, `budi`, `citra`, `dewi`, `eko`, `fitri`, all with the password `kopi hitam tanpa gula` |

Tickets, tokens, keys, signatures and authenticator secrets are shown with their first 8 characters and `…`.

**Not recorded:** codes by SMS and WhatsApp (they need a provider); refresh and logout, which were built after this
recording: their answers are on the pages [Session](modules/session/README.md#refresh) and
[Logout](modules/logout/README.md); and what isn't built yet: passkeys, login with Google.

## The scenarios

| Scenario | Steps | Result |
|---|---|---|
| [1. Email and password in a mobile app](#1-email-and-password-in-a-mobile-app) | 2 | signed in |
| [2. Email and password in a browser](#2-email-and-password-in-a-browser) | 2 | signed in, and a notice about the new device |
| [3. Wrong password, and an unknown email](#3-wrong-password-and-an-unknown-email) | 2 | both refused with the same answer |
| [4. Code by email, without a password](#4-code-by-email-without-a-password) | 5 | signed in after one wrong code |
| [5. Code by email for an unknown address](#5-code-by-email-for-an-unknown-address) | 1 | same answer, no mail |
| [6. Password, then a code by email](#6-password-then-a-code-by-email) | 4 | signed in |
| [7. First login: choosing a PIN](#7-first-login-choosing-a-pin) | 6 | PIN chosen, signed in, and a notice about the new PIN |
| [8. Later logins: password and PIN](#8-later-logins-password-and-pin) | 4 | signed in after one wrong PIN |
| [9. Trying to skip a step](#9-trying-to-skip-a-step) | 8 | six tries refused, the real login untouched |
| [10. First login: adding the authenticator app](#10-first-login-adding-the-authenticator-app) | 8 | authenticator added, signed in, and a notice about it |
| [11. Later logins: password and authenticator code](#11-later-logins-password-and-authenticator-code) | 4 | signed in; the used code is refused the second time |
| [12. The phone is lost: a recovery code](#12-the-phone-is-lost-a-recovery-code) | 3 | signed in, a notice was sent, and the code is used up |
| [13. The longest first login](#13-the-longest-first-login) | 9 | PIN and authenticator added, signed in |
| [14. The longest later login](#14-the-longest-later-login) | 5 | signed in |

## How a call is signed

Each device has one key pair. With `openssl`, as the script does it:

```sh
b64url() { basenc --base64url -w0 | tr -d '='; }
newdevice() { openssl ecparam -name prime256v1 -genkey -noout -out "$1.pem" 2>/dev/null; }
pubkey() { openssl ec -in "$1.pem" -pubout -outform DER 2>/dev/null | tail -c 65 | b64url; } # the point: 0x04, x, y
# openssl writes a signature as DER. The API wants r and s, 32 bytes each.
sign() {
  openssl dgst -sha256 -sign "$1.pem" | openssl asn1parse -inform DER |
    awk -F: '/INTEGER/ { printf "%064s", $4 }' | tr ' ' 0 | xxd -r -p | b64url
}

# every call of a login: the header Device-Signature covers the name of the call and the hash of the body
hash=$(printf '%s' "$body" | openssl dgst -sha256 -binary | b64url)
printf '%s\n%s' shinkai/v1/login "$hash" | sign phone        # the first step
printf '%s\n%s' shinkai/v1/login/step "$hash" | sign phone   # every later call: /step, /challenge, /setup
```

In a browser, [shinkai.js](https://github.com/moeghifar/shinkai-web/blob/main/web/shared/shinkai.js) does the same.

## A. Password, or a code by email

The part of the config that decides the flow:

```json
{
  "login": {
    "options": [
      {
        "steps": [
          "identifier_password"
        ]
      },
      {
        "steps": [
          "email_otp"
        ]
      }
    ]
  },
  "methods": {
    "email_otp": {}
  }
}
```

What a login page can ask the server:

```sh
curl -X GET http://localhost:55488/v1/login/options
```
```http
HTTP/1.1 200 OK

{
  "first_steps": [
    "identifier_password",
    "email_otp"
  ],
  "identifiers": [
    "email"
  ],
  "phone_channels": []
}
```

### 1. Email and password in a mobile app

The shortest login: one call.

**Step 1. Send email and password. The device signs the request with its own key.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: xyXkGqX2…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"ana@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BPNKneBf…","signed_at":"2026-12-30T05:37:45Z"}}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-5843-74c7-b7cb-6571043670ec",
  "account_id": "01a2c574-5717-7bdc-9eb5-b8e04aa93284",
  "device_type": "mobile",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:46.052446Z",
  "refresh_until": "2027-01-06T05:37:46.052446Z",
  "refresh_nonce": "dSyGUaEG…",
  "access_token": "c0Jmd1td…",
  "refresh_token": "uVcysHIZ…"
}
```

200 means signed in. A mobile app gets the tokens in the answer.

**Step 2. Use the access token.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Authorization: Bearer c0Jmd1td…'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-5843-74c7-b7cb-6571043670ec",
  "account_id": "01a2c574-5717-7bdc-9eb5-b8e04aa93284",
  "device_type": "mobile",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:46.052446Z",
  "refresh_until": "2027-01-06T05:37:46.052446Z"
}
```

### 2. Email and password in a browser

The same person on a new device. The browser must send `Origin`, and gets cookies instead of tokens.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Origin: http://localhost:55488' \
  -H 'Device-Signature: Z0e7GwoT…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"ana@example.com","password":"kopi hitam tanpa gula","device":{"type":"web","key":"BK0V8_js…","signed_at":"2026-12-30T05:37:46Z"}}'
```
```http
HTTP/1.1 200 OK
Set-Cookie: __Host-shinkai=ij_DIVGz…; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax
Set-Cookie: __Host-shinkai-refresh=vauN5S3p…; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Strict

{
  "session_id": "01a2c574-5a58-7bfd-9d37-ce4576f1497f",
  "account_id": "01a2c574-5717-7bdc-9eb5-b8e04aa93284",
  "device_type": "web",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:46.58568Z",
  "refresh_until": "2027-01-06T05:37:46.58568Z",
  "refresh_nonce": "XGHHC9FG…"
}
```

No token in the answer: scripts on the page can never read it.

**Step 2. Ask who is signed in. The browser sends the cookie by itself.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Cookie: __Host-shinkai=ij_DIVGz…'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-5a58-7bfd-9d37-ce4576f1497f",
  "account_id": "01a2c574-5717-7bdc-9eb5-b8e04aa93284",
  "device_type": "web",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:46.58568Z",
  "refresh_until": "2027-01-06T05:37:46.58568Z"
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| ana@example.com | New device logged in to your Tokoku account | Tokoku A device that we have not seen before (a web browser) logged in to your Tokoku account. Time: 2026-12-3 |

### 3. Wrong password, and an unknown email

Both get the same answer, so nobody can find out who has an account.

**Step 1. A wrong password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: zBtcG3ZJ…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"ana@example.com","password":"this is not my password","device":{"type":"mobile","key":"BPNKneBf…","signed_at":"2026-12-30T05:37:49Z"}}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "B5icwPYb…",
      "status": "401",
      "code": "LOGIN-INVALID",
      "title": "Login or password is incorrect"
    }
  ]
}
```

**Step 2. An email without an account.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: bZq_uoqZ…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"nobody@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BG16s3SN…","signed_at":"2026-12-30T05:37:49Z"}}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "NsF3mCtC…",
      "status": "401",
      "code": "LOGIN-INVALID",
      "title": "Login or password is incorrect"
    }
  ]
}
```

### 4. Code by email, without a password

The first call sends the code.

**Step 1. Ask for a code.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: S0rpqYbL…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"email_otp","identifier":"budi@example.com","device":{"type":"mobile","key":"BI8NrQOp…","signed_at":"2026-12-30T05:37:50Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "g8kZqI6O…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "email_otp"
    ]
  },
  "sent": true,
  "resend_after": 70
}
```

202 means: not signed in yet. `next` says what is missing, and `sent` that the code is on its way.

**Step 2. The person opens the mail.**

```sh
curl http://127.0.0.1:55426/api/v1/message/1407Kh2Kcge855GcgaFxDu      # the mailbox of budi@example.com
```
```text
From: no-reply@tokoku.example
To: budi@example.com
Subject: Your code to log in to Tokoku

Use this code to log in to Tokoku:

646784

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 3. Too impatient: "send again" before `resend_after` is over.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: upV5vkbx…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"g8kZqI6O…","method":"email_otp"}'
```
```http
HTTP/1.1 202 Accepted

{
  "sent": false,
  "resend_after": 70
}
```

`"sent": false`: nothing was sent. The page waits `resend_after` seconds.

**Step 4. A wrong code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: KRnRlAoQ…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"g8kZqI6O…","method":"email_otp","code":"646785"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "79Wqxx22…",
      "status": "401",
      "code": "LOGIN-CODE-INVALID",
      "title": "The code is wrong or no longer valid"
    }
  ]
}
```

The login goes on with the same ticket.

**Step 5. The right code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: ns0vqRko…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"g8kZqI6O…","method":"email_otp","code":"646784"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-6e77-7a75-970e-f5a6012e518d",
  "account_id": "01a2c574-57aa-7eae-8ef5-d209b79066ed",
  "device_type": "mobile",
  "methods": [
    "email_otp"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:51.735977Z",
  "refresh_until": "2027-01-06T05:37:51.735977Z",
  "refresh_nonce": "uJOT3BgT…",
  "access_token": "4oE0XKXg…",
  "refresh_token": "p93fs2BZ…"
}
```

### 5. Code by email for an unknown address

The answer is the same as for a real account, but no mail is sent.

**Step 1. Ask for a code.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: b4eA1oij…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"email_otp","identifier":"nobody@example.com","device":{"type":"mobile","key":"BG16s3SN…","signed_at":"2026-12-30T05:37:52Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "IvBfGm-8…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "email_otp"
    ]
  },
  "sent": true,
  "resend_after": 70
}
```

The mailbox stays empty (checked after 2 seconds).

## B. Password, then a code by email

The part of the config that decides the flow:

```json
{
  "login": {
    "options": [
      {
        "steps": [
          "identifier_password",
          "email_otp"
        ]
      }
    ]
  },
  "methods": {
    "email_otp": {}
  }
}
```

What a login page can ask the server:

```sh
curl -X GET http://localhost:55488/v1/login/options
```
```http
HTTP/1.1 200 OK

{
  "first_steps": [
    "identifier_password"
  ],
  "identifiers": [
    "email"
  ],
  "phone_channels": []
}
```

### 6. Password, then a code by email

Here the app asks for the code after the password was right.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: 4R6BH0kJ…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"citra@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGPH9hOC…","signed_at":"2026-12-30T05:37:55Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "_B2nT8v0…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "email_otp"
    ]
  }
}
```

No `sent` in the answer: no code is on its way yet.

**Step 2. Ask for the code.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: QrJvtErQ…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"_B2nT8v0…","method":"email_otp"}'
```
```http
HTTP/1.1 202 Accepted

{
  "sent": true,
  "resend_after": 70
}
```

**Step 3. The person opens the mail.**

```sh
curl http://127.0.0.1:55426/api/v1/message/66UeNsTSlVxdIflpJcXT7y      # the mailbox of citra@example.com
```
```text
From: no-reply@tokoku.example
To: citra@example.com
Subject: Your code to log in to Tokoku

Use this code to log in to Tokoku:

176617

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: 7nLnKwye…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"_B2nT8v0…","method":"email_otp","code":"176617"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-7fa2-7b31-b55b-38398784043f",
  "account_id": "01a2c574-7b16-7b15-bb38-03ef1c0ccceb",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:56.131654Z",
  "refresh_until": "2027-01-06T05:37:56.131654Z",
  "refresh_nonce": "rpsEoDYa…",
  "access_token": "T80mxLrZ…",
  "refresh_token": "qYSXJWI5…"
}
```

## C. Password, then a PIN

The part of the config that decides the flow:

```json
{
  "login": {
    "options": [
      {
        "steps": [
          "identifier_password",
          "pin"
        ]
      }
    ]
  },
  "methods": {
    "pin": {},
    "email_otp": {}
  }
}
```

What a login page can ask the server:

```sh
curl -X GET http://localhost:55488/v1/login/options
```
```http
HTTP/1.1 200 OK

{
  "first_steps": [
    "identifier_password"
  ],
  "identifiers": [
    "email"
  ],
  "phone_channels": []
}
```

### 7. First login: choosing a PIN

Dewi has no PIN yet. Before she may choose one, she proves that the mailbox is hers: a stolen password alone must not be enough to set the PIN.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: c-Cbfj7-…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"dewi@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGm42y0k…","signed_at":"2026-12-30T05:37:56Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "aBpEHeJ1…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "email_otp"
    ]
  }
}
```

**Step 2. Ask for the code.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: sX-9xfx3…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"aBpEHeJ1…","method":"email_otp"}'
```
```http
HTTP/1.1 202 Accepted

{
  "sent": true,
  "resend_after": 70
}
```

**Step 3. The person opens the mail.**

```sh
curl http://127.0.0.1:55426/api/v1/message/6wkanKycX9gcjitIIWmlJ7      # the mailbox of dewi@example.com
```
```text
From: no-reply@tokoku.example
To: dewi@example.com
Subject: Your code to confirm it's you at Tokoku

Use this code to confirm that it's you, before your Tokoku login is changed:

567635

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: GPsCXUFB…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"aBpEHeJ1…","method":"email_otp","code":"567635"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "ytH79t9c…",
  "expires_in": 900,
  "next": {
    "action": "setup",
    "methods": [
      "pin"
    ]
  }
}
```

`"action": "setup"`: something has to be added. The ticket is new: the old one is dead.

**Step 5. A PIN that is too easy.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: GX7H7Sg7…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"ytH79t9c…","method":"pin","pin":"123456"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "r0dA1Y_9…",
      "status": "400",
      "code": "PIN-VALIDATION",
      "title": "This PIN can't be used",
      "source": {
        "pointer": "/pin"
      }
    }
  ]
}
```

**Step 6. A better PIN.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: vOWYFj7J…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"ytH79t9c…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-8b3a-75ff-ba57-9094bc5b083f",
  "account_id": "01a2c574-8260-74c4-8c7b-d62906385c30",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp",
    "pin"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:37:59.099377Z",
  "refresh_until": "2027-01-06T05:37:59.099377Z",
  "refresh_nonce": "FWUYnugw…",
  "access_token": "tgJtC_4Q…",
  "refresh_token": "7JSmuAMB…"
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| dewi@example.com | A PIN was set for your Tokoku account | Tokoku A PIN was set for your Tokoku account. Time: 2026-12-30 05:37 UTC If this was you, there is nothing to  |

### 8. Later logins: password and PIN

Now the PIN exists.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: CiiABm7y…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"dewi@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGm42y0k…","signed_at":"2026-12-30T05:38:01Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "AnZ_elKb…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "pin"
    ]
  }
}
```

**Step 2. A wrong PIN.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: BCsF7-m8…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"AnZ_elKb…","method":"pin","pin":"111119"}'
```
```http
HTTP/1.1 401 Unauthorized
Retry-After: 1

{
  "errors": [
    {
      "id": "gpA7Kym0…",
      "status": "401",
      "code": "PIN-INVALID",
      "title": "The PIN is wrong",
      "meta": {
        "retry_after": 1
      }
    }
  ]
}
```

**Step 3. The right PIN, at once.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: SYViFajb…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"AnZ_elKb…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 429 Too Many Requests
Retry-After: 1

{
  "errors": [
    {
      "id": "jAu8abxB…",
      "status": "429",
      "code": "PIN-RATE-LIMITED",
      "title": "Please wait before trying the PIN again",
      "meta": {
        "retry_after": 1
      }
    }
  ]
}
```

After a wrong PIN there is a short wait. `Retry-After` says how long, already in the answer to the wrong PIN.

**Step 4. The right PIN, after the wait.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: y9-MjDoB…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"AnZ_elKb…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-9f32-72e2-859c-fd9d86fc119e",
  "account_id": "01a2c574-8260-74c4-8c7b-d62906385c30",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:38:04.211196Z",
  "refresh_until": "2027-01-06T05:38:04.211196Z",
  "refresh_nonce": "Jewucv8H…",
  "access_token": "tzgmGeNv…",
  "refresh_token": "cLu__ufL…"
}
```

### 9. Trying to skip a step

Every call that does not fit the state of the login is refused, and the state stays as it was.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: RT6M6MUW…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"dewi@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGm42y0k…","signed_at":"2026-12-30T05:38:04Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "oeU5UH-X…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "pin"
    ]
  }
}
```

**Step 2. Use the ticket as if it were a session.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Authorization: Bearer oeU5UH-X…'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "A_cRJUbW…",
      "status": "401",
      "code": "SESSION-INVALID",
      "title": "Not signed in"
    }
  ]
}
```

**Step 3. Skip the PIN: send an authenticator code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: 4nyodDSE…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"oeU5UH-X…","method":"mfa_authenticator","code":"123456"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "zAkwc_go…",
      "status": "400",
      "code": "LOGIN-VALIDATION",
      "title": "Invalid input",
      "source": {
        "pointer": "/method"
      }
    }
  ]
}
```

**Step 4. Ask for a new PIN although one exists.**

```sh
curl -X POST http://localhost:55488/v1/login/setup \
  -H 'Device-Signature: -isr88CR…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"oeU5UH-X…","method":"pin"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "UFBMExZk…",
      "status": "400",
      "code": "LOGIN-VALIDATION",
      "title": "Invalid input",
      "source": {
        "pointer": "/method"
      }
    }
  ]
}
```

**Step 5. Ask for a code by email that is not needed.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: Xjt9Qt7_…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"oeU5UH-X…","method":"email_otp"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "US-N21lm…",
      "status": "400",
      "code": "LOGIN-VALIDATION",
      "title": "Invalid input",
      "source": {
        "pointer": "/method"
      }
    }
  ]
}
```

**Step 6. The same ticket on another device.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: ahZWKO4u…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"oeU5UH-X…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "dIdrfgw_…",
      "status": "401",
      "code": "LOGIN-EXPIRED",
      "title": "This login has expired, please start again"
    }
  ]
}
```

**Step 7. The ticket of the finished login before.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: 33AuoEMD…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"AnZ_elKb…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "88hbvpET…",
      "status": "401",
      "code": "LOGIN-EXPIRED",
      "title": "This login has expired, please start again"
    }
  ]
}
```

**Step 8. After all that, the real login still works.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: VbmclLB4…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"oeU5UH-X…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-ad62-742d-a40e-38ec02d82c7e",
  "account_id": "01a2c574-8260-74c4-8c7b-d62906385c30",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin"
  ],
  "aal": 1,
  "expires_at": "2026-12-30T06:38:07.842578Z",
  "refresh_until": "2027-01-06T05:38:07.842578Z",
  "refresh_nonce": "Mc717W8V…",
  "access_token": "0R5k8GmA…",
  "refresh_token": "a12VZPnM…"
}
```

## D. Password, and an authenticator app for everybody

The part of the config that decides the flow:

```json
{
  "login": {
    "options": [
      {
        "steps": [
          "identifier_password"
        ]
      }
    ]
  },
  "methods": {
    "mfa_authenticator": {},
    "recovery_codes": {},
    "email_otp": {}
  },
  "mfa": {
    "mode": "required",
    "methods": [
      "mfa_authenticator"
    ]
  }
}
```

What a login page can ask the server:

```sh
curl -X GET http://localhost:55488/v1/login/options
```
```http
HTTP/1.1 200 OK

{
  "first_steps": [
    "identifier_password"
  ],
  "identifiers": [
    "email"
  ],
  "phone_channels": []
}
```

### 10. First login: adding the authenticator app

Eko has no authenticator yet, and the config wants one for everybody.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: mJQewuW7…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGPBdqL9…","signed_at":"2026-12-30T05:38:08Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "vEIjUxz3…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "email_otp"
    ]
  }
}
```

**Step 2. Ask for the code.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: -IMWM74_…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"vEIjUxz3…","method":"email_otp"}'
```
```http
HTTP/1.1 202 Accepted

{
  "sent": true,
  "resend_after": 70
}
```

**Step 3. The person opens the mail.**

```sh
curl http://127.0.0.1:55426/api/v1/message/19zPbaYldF0efXD3E07NXA      # the mailbox of eko@example.com
```
```text
From: no-reply@tokoku.example
To: eko@example.com
Subject: Your code to confirm it's you at Tokoku

Use this code to confirm that it's you, before your Tokoku login is changed:

263677

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: CkqnrT_A…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"vEIjUxz3…","method":"email_otp","code":"263677"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "fWet49Az…",
  "expires_in": 900,
  "next": {
    "action": "setup",
    "methods": [
      "mfa_authenticator"
    ]
  }
}
```

**Step 5. Ask for the secret of a new authenticator.**

```sh
curl -X POST http://localhost:55488/v1/login/setup \
  -H 'Device-Signature: lkNxKJy_…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"fWet49Az…","method":"mfa_authenticator"}'
```
```http
HTTP/1.1 202 Accepted

{
  "secret": "PFI3BI3K…",
  "otpauth_url": "otpauth://totp/Tokoku?secret=PFI3BI3K…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"
}
```

The page shows `otpauth_url` as a QR code.

**Step 6. The person scans the QR code. Here: the secret goes into Vaultwarden.**

```sh
bw get template item | jq '.name = "Tokoku (eko)" | .login.totp = "otpauth://totp/Tokoku?secret=PFI3BI3K…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"' | bw encode | bw create item
```

**Step 7. The authenticator shows a code.**

```sh
bw get totp fcc7baba-b359-4af6-bbc3-7f4feb04736d
```
```text
279563
```

**Step 8. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: bPxF6w3H…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"fWet49Az…","method":"mfa_authenticator","code":"279563"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c574-bba6-76d3-ae05-4eb0e35f50da",
  "account_id": "01a2c574-afe1-757f-94b1-95e150f3b37f",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-30T06:38:11.495464Z",
  "refresh_until": "2027-01-06T05:38:11.495464Z",
  "refresh_nonce": "BQ3oC9HS…",
  "access_token": "wk6yTRHa…",
  "refresh_token": "4kk2YL5D…",
  "recovery_codes": [
    "WTZRF-B2XJ2-WJTOJ-QGDKR-N4STRA",
    "2CB63-S32RI-IZUGZ-TMVFO-LWD7LA",
    "TEPYB-EEXZD-XGONE-DCHGA-DJX5Z4",
    "XXDZ3-H4RN6-7NYT5-JA24S-E7YYQA",
    "466B7-UGBON-IRE33-NMBSH-JZW7AI",
    "ASXOT-55NV5-YYSTN-ASTXL-L6IWDU",
    "YPIM6-L3ULQ-JD6FT-53GBV-7TO2M4",
    "U44N6-D3V5W-A4UQJ-EBLQR-SUF5H4",
    "JVGAC-AOJHO-5RQ4U-2GY4K-2N3YBQ",
    "2I6HU-WWVZM-G5V33-E2U47-LMP3D4"
  ]
}
```

`recovery_codes` come only this once: the page shows them now.

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| eko@example.com | A second step was added to your Tokoku account | Tokoku A second step to log in was added to your Tokoku account: an authenticator app. Time: 2026-12-30 05:38  |

### 11. Later logins: password and authenticator code

A code works once, so the script waits for the next one.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: PvGmR1mL…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGPBdqL9…","signed_at":"2026-12-30T05:38:14Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "Krck853M…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "mfa_authenticator",
      "recovery_code"
    ]
  }
}
```

**Step 2. The authenticator shows a code.**

```sh
bw get totp fcc7baba-b359-4af6-bbc3-7f4feb04736d
```
```text
302092
```

**Step 3. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: b_ylYSvk…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"Krck853M…","method":"mfa_authenticator","code":"302092"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c575-0b42-70f6-b764-4e8a8656e002",
  "account_id": "01a2c574-afe1-757f-94b1-95e150f3b37f",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-30T06:38:31.874982Z",
  "refresh_until": "2027-01-06T05:38:31.874982Z",
  "refresh_nonce": "Q40VD_8f…",
  "access_token": "CZu4Bo-8…",
  "refresh_token": "d_sczdO6…"
}
```

`"aal": 2`: this session was proven with two things.

**Step 4. The same code again, in a new login.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: YkEjqvij…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGPBdqL9…","signed_at":"2026-12-30T05:38:32Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "IqyZC-Lr…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "mfa_authenticator",
      "recovery_code"
    ]
  }
}
```
```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: AGnho40Q…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"IqyZC-Lr…","method":"mfa_authenticator","code":"302092"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "DvVYD0Sz…",
      "status": "401",
      "code": "MFA-INVALID",
      "title": "The second step was not correct"
    }
  ]
}
```

### 12. The phone is lost: a recovery code

One of the codes from the first login replaces the authenticator.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: k-WKFnZx…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGPBdqL9…","signed_at":"2026-12-30T05:38:33Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "f-Aa0MwU…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "mfa_authenticator",
      "recovery_code"
    ]
  }
}
```

**Step 2. Send a recovery code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: ZZrfVJNo…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"f-Aa0MwU…","method":"recovery_code","code":"WTZRF-B2XJ2-WJTOJ-QGDKR-N4STRA"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c575-135d-7f31-ac13-115e7f9f5767",
  "account_id": "01a2c574-afe1-757f-94b1-95e150f3b37f",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "recovery_code"
  ],
  "aal": 2,
  "expires_at": "2026-12-30T06:38:33.950274Z",
  "refresh_until": "2027-01-06T05:38:33.950274Z",
  "refresh_nonce": "M5xZJ7AE…",
  "access_token": "l9GOL5tD…",
  "refresh_token": "zFfQigLt…"
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| eko@example.com | A recovery code was used for your Tokoku account | Tokoku A recovery code was used to log in to your Tokoku account. Each recovery code works only once. Time: 20 |

**Step 3. The same recovery code in the next login.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: CYNhuFDZ…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BGPBdqL9…","signed_at":"2026-12-30T05:38:36Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "60xBsxJJ…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "mfa_authenticator",
      "recovery_code"
    ]
  }
}
```
```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: A9jOF5V6…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"60xBsxJJ…","method":"recovery_code","code":"WTZRF-B2XJ2-WJTOJ-QGDKR-N4STRA"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "oA1kOM4O…",
      "status": "401",
      "code": "MFA-INVALID",
      "title": "The second step was not correct"
    }
  ]
}
```

## E. Everything: password, PIN and authenticator

The part of the config that decides the flow:

```json
{
  "login": {
    "options": [
      {
        "steps": [
          "identifier_password",
          "pin"
        ]
      }
    ]
  },
  "methods": {
    "pin": {},
    "mfa_authenticator": {},
    "recovery_codes": {},
    "email_otp": {}
  },
  "mfa": {
    "mode": "required",
    "methods": [
      "mfa_authenticator"
    ]
  }
}
```

What a login page can ask the server:

```sh
curl -X GET http://localhost:55488/v1/login/options
```
```http
HTTP/1.1 200 OK

{
  "first_steps": [
    "identifier_password"
  ],
  "identifiers": [
    "email"
  ],
  "phone_channels": []
}
```

### 13. The longest first login

Fitri has neither a PIN nor an authenticator.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: TJ0aZirh…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"fitri@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BJGl2_Wt…","signed_at":"2026-12-30T05:38:37Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "IUatp7dZ…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "email_otp"
    ]
  }
}
```

**Step 2. Ask for the code.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: lkIUxhLb…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"IUatp7dZ…","method":"email_otp"}'
```
```http
HTTP/1.1 202 Accepted

{
  "sent": true,
  "resend_after": 70
}
```

**Step 3. The person opens the mail.**

```sh
curl http://127.0.0.1:55426/api/v1/message/1b4zGfpUosuv2dlrjNOmDL      # the mailbox of fitri@example.com
```
```text
From: no-reply@tokoku.example
To: fitri@example.com
Subject: Your code to confirm it's you at Tokoku

Use this code to confirm that it's you, before your Tokoku login is changed:

771514

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: 0ylV708A…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"IUatp7dZ…","method":"email_otp","code":"771514"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "PgAYwPXt…",
  "expires_in": 900,
  "next": {
    "action": "setup",
    "methods": [
      "pin"
    ]
  }
}
```

**Step 5. Choose a PIN.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: G5xlsGoP…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"PgAYwPXt…","method":"pin","pin":"580316"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "lgOiA0t2…",
  "expires_in": 900,
  "next": {
    "action": "setup",
    "methods": [
      "mfa_authenticator"
    ]
  }
}
```

**Step 6. Ask for the secret of a new authenticator.**

```sh
curl -X POST http://localhost:55488/v1/login/setup \
  -H 'Device-Signature: N77yzW5k…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"lgOiA0t2…","method":"mfa_authenticator"}'
```
```http
HTTP/1.1 202 Accepted

{
  "secret": "NT3D7WTT…",
  "otpauth_url": "otpauth://totp/Tokoku?secret=NT3D7WTT…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"
}
```

**Step 7. The secret goes into Vaultwarden.**

```sh
bw get template item | jq '.name = "Tokoku (fitri)" | .login.totp = "otpauth://totp/Tokoku?secret=NT3D7WTT…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"' | bw encode | bw create item
```

**Step 8. The authenticator shows a code.**

```sh
bw get totp 820f25cc-b8fb-43b4-ba7c-29e07c024302
```
```text
058387
```

**Step 9. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: S8pKAwBy…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"lgOiA0t2…","method":"mfa_authenticator","code":"058387"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c575-2ff6-7827-947b-e3b1259732fb",
  "account_id": "01a2c575-2225-7b69-96b3-4a96f26dcf1c",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp",
    "pin",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-30T06:38:41.271474Z",
  "refresh_until": "2027-01-06T05:38:41.271474Z",
  "refresh_nonce": "ZUL6Akps…",
  "access_token": "PJE6JP5v…",
  "refresh_token": "RPC--_Ge…",
  "recovery_codes": [
    "GKSFO-YJKPR-4GY5A-HCS2Y-4CDDKE",
    "DW4PI-PY5BG-H4ZQ3-H6DDD-5JS5YY",
    "B6OES-QOYT2-QYFLA-XXYHS-BUJUPU",
    "YK3YL-OYTSB-R7GND-UBVUZ-OPHIXE",
    "OVESL-2JJOB-CVJLB-LXTRG-LIWDSY",
    "W27PA-VVUSN-CO4HA-MCCHT-WZQBOY",
    "GUGKO-SLDUJ-YQNXF-NSJJY-VRMZ7U",
    "72B7X-XWIR2-LHHVK-IV34B-ACJNPM",
    "WIHXQ-6AUK4-ZFOWZ-3OKWW-QBMBMY",
    "WVM4S-3BEOT-3XHH7-GLVP3-PMNZ3I"
  ]
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| fitri@example.com | A PIN was set for your Tokoku account | Tokoku A PIN was set for your Tokoku account. Time: 2026-12-30 05:38 UTC If this was you, there is nothing to  |
| fitri@example.com | A second step was added to your Tokoku account | Tokoku A second step to log in was added to your Tokoku account: an authenticator app. Time: 2026-12-30 05:38  |

### 14. The longest later login

Password, PIN, authenticator: three calls.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Device-Signature: 558EsuFB…' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"fitri@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BJGl2_Wt…","signed_at":"2026-12-30T05:38:43Z"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "YHpWeWiF…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "pin"
    ]
  }
}
```

**Step 2. Send the PIN.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: dR5mt3kn…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"YHpWeWiF…","method":"pin","pin":"580316"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "zYaq7TGq…",
  "expires_in": 900,
  "next": {
    "action": "verify",
    "methods": [
      "mfa_authenticator",
      "recovery_code"
    ]
  }
}
```

**Step 3. The authenticator shows a code.**

```sh
bw get totp 820f25cc-b8fb-43b4-ba7c-29e07c024302
```
```text
031393
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: P857I-Zl…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"zYaq7TGq…","method":"mfa_authenticator","code":"031393"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c575-81b4-79a9-8965-6224775d3d01",
  "account_id": "01a2c575-2225-7b69-96b3-4a96f26dcf1c",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-30T06:39:02.196931Z",
  "refresh_until": "2027-01-06T05:39:02.196931Z",
  "refresh_nonce": "ZmbwPKrm…",
  "access_token": "VNUDybo2…",
  "refresh_token": "2_qWFetX…"
}
```

**Step 5. Use the access token.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Authorization: Bearer VNUDybo2…'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c575-81b4-79a9-8965-6224775d3d01",
  "account_id": "01a2c575-2225-7b69-96b3-4a96f26dcf1c",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-30T06:39:02.196931Z",
  "refresh_until": "2027-01-06T05:39:02.196931Z"
}
```

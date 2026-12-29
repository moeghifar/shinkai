# Recorded login flows

Every call on this page really happened. `test/flows/run.sh` started the service, sent each request with `curl`, and
wrote down the request and the answer. If an answer isn't the expected one, the script fails.

| | |
|---|---|
| Recorded | 2026-12-29 (UTC), commit `c42567e` |
| Service | `shinkai serve` on PostgreSQL 18, one config for each part A to E |
| Mail | [Mailpit](https://mailpit.axllent.org) 1.35.1: Shinkai sends by SMTP with STARTTLS, the script reads the mailbox |
| Authenticator | [Vaultwarden](https://github.com/dani-garcia/vaultwarden) 1.38.0 with the Bitwarden client `bw` 2026.11.2: it keeps the secret and makes the codes |
| People | made up: `ana`, `budi`, `citra`, `dewi`, `eko`, `fitri`, all with the password `kopi hitam tanpa gula` |

Tickets, tokens, keys, signatures and authenticator secrets are shown with their first 8 characters and `…`.

**Not recorded:** codes by SMS and WhatsApp (they need a provider), and what isn't built yet: refresh, logout, passkeys,
login with Google.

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

# POST /v1/login: device.signature covers 5 lines
printf '%s\n%s\n%s\n%s\n%s' shinkai/v1/login "$method" "$identifier" "$type" "$signed_at" | sign phone

# every call with a ticket: the header Device-Signature covers the call and the hash of the body
hash=$(printf '%s' "$body" | openssl dgst -sha256 -binary | b64url)
printf 'shinkai/v1/login/%s\n%s' step "$hash" | sign phone
```

In a browser, [shinkai.js](../examples/web/shinkai.js) does the same.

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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"ana@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BMWgtfl1…","signed_at":"2026-12-29T18:37:03Z","signature":"EKfSRNP1…"}}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-7242-7682-ae59-bd13fa6ab719",
  "account_id": "01a2c317-711d-72fa-9778-77c02536b375",
  "device_type": "mobile",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:03.427573Z",
  "refresh_until": "2027-01-05T18:37:03.427573Z",
  "refresh_nonce": "uO1_WAMM…",
  "access_token": "IIROCAPh…",
  "refresh_token": "nBGi_6Qp…"
}
```

200 means signed in. A mobile app gets the tokens in the answer.

**Step 2. Use the access token.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Authorization: Bearer IIROCAPh…'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-7242-7682-ae59-bd13fa6ab719",
  "account_id": "01a2c317-711d-72fa-9778-77c02536b375",
  "device_type": "mobile",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:03.427573Z",
  "refresh_until": "2027-01-05T18:37:03.427573Z"
}
```

### 2. Email and password in a browser

The same person on a new device. The browser must send `Origin`, and gets cookies instead of tokens.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Origin: http://localhost:55488' \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"ana@example.com","password":"kopi hitam tanpa gula","device":{"type":"web","key":"BHivJ4oi…","signed_at":"2026-12-29T18:37:03Z","signature":"LmMw4vTQ…"}}'
```
```http
HTTP/1.1 200 OK
Set-Cookie: __Host-shinkai=v3pYdZRE…; Max-Age=3600; Path=/; HttpOnly; Secure; SameSite=Lax
Set-Cookie: __Host-shinkai-refresh=1-1JcJRw…; Max-Age=604800; Path=/; HttpOnly; Secure; SameSite=Strict

{
  "session_id": "01a2c317-7454-781c-960a-f9e2379e78c7",
  "account_id": "01a2c317-711d-72fa-9778-77c02536b375",
  "device_type": "web",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:03.957454Z",
  "refresh_until": "2027-01-05T18:37:03.957454Z",
  "refresh_nonce": "YaZTcErK…"
}
```

No token in the answer: scripts on the page can never read it.

**Step 2. Ask who is signed in. The browser sends the cookie by itself.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Cookie: __Host-shinkai=v3pYdZRE…'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-7454-781c-960a-f9e2379e78c7",
  "account_id": "01a2c317-711d-72fa-9778-77c02536b375",
  "device_type": "web",
  "methods": [
    "identifier_password"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:03.957454Z",
  "refresh_until": "2027-01-05T18:37:03.957454Z"
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| ana@example.com | New device logged in to your Tokoku account | Tokoku A device that we have not seen before (a web browser) logged in to your Tokoku account. Time: 2026-12-2 |

### 3. Wrong password, and an unknown email

Both get the same answer, so nobody can find out who has an account.

**Step 1. A wrong password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"ana@example.com","password":"this is not my password","device":{"type":"mobile","key":"BMWgtfl1…","signed_at":"2026-12-29T18:37:06Z","signature":"qbTaQS86…"}}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "qno1lITo…",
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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"nobody@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BJqWUx_3…","signed_at":"2026-12-29T18:37:06Z","signature":"5l2E7KWZ…"}}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "5CwUVc9W…",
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
  -H 'Content-Type: application/json' \
  -d '{"method":"email_otp","identifier":"budi@example.com","device":{"type":"mobile","key":"BDoz4YkG…","signed_at":"2026-12-29T18:37:07Z","signature":"n-X9n7mU…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "6rwatKY4…",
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
curl http://127.0.0.1:55426/api/v1/message/4GfthBsftfyP9prK5UN1DS      # the mailbox of budi@example.com
```
```text
From: no-reply@tokoku.example
To: budi@example.com
Subject: Your code to log in to Tokoku

Use this code to log in to Tokoku:

892588

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 3. Too impatient: "send again" before `resend_after` is over.**

```sh
curl -X POST http://localhost:55488/v1/login/challenge \
  -H 'Device-Signature: G_dv3abq…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"6rwatKY4…","method":"email_otp"}'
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
  -H 'Device-Signature: VVhZiRd_…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"6rwatKY4…","method":"email_otp","code":"892589"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "qD3Z2KBQ…",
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
  -H 'Device-Signature: XsMffXrA…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"6rwatKY4…","method":"email_otp","code":"892588"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-886a-74a3-94ac-4be37b097f40",
  "account_id": "01a2c317-71ac-7f32-9fc5-3295cd6d901b",
  "device_type": "mobile",
  "methods": [
    "email_otp"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:09.098579Z",
  "refresh_until": "2027-01-05T18:37:09.098579Z",
  "refresh_nonce": "vg5lm3LC…",
  "access_token": "t5gvJ75J…",
  "refresh_token": "WpanW47Q…"
}
```

### 5. Code by email for an unknown address

The answer is the same as for a real account, but no mail is sent.

**Step 1. Ask for a code.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"email_otp","identifier":"nobody@example.com","device":{"type":"mobile","key":"BJqWUx_3…","signed_at":"2026-12-29T18:37:09Z","signature":"v_OF4L3i…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "j5nG2zoX…",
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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"citra@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BL8LEiT_…","signed_at":"2026-12-29T18:37:12Z","signature":"AGlDpO_f…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "nWJ5ohBd…",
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
  -H 'Device-Signature: 2JnNqm36…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"nWJ5ohBd…","method":"email_otp"}'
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
curl http://127.0.0.1:55426/api/v1/message/0xnCTW1ldcR547BREV5Q4b      # the mailbox of citra@example.com
```
```text
From: no-reply@tokoku.example
To: citra@example.com
Subject: Your code to log in to Tokoku

Use this code to log in to Tokoku:

829805

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: YW4Pa0Mr…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"nWJ5ohBd…","method":"email_otp","code":"829805"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-998f-707b-bf82-92c30a950a20",
  "account_id": "01a2c317-9505-7593-b8de-49b933e21511",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:13.487918Z",
  "refresh_until": "2027-01-05T18:37:13.487918Z",
  "refresh_nonce": "s9usYQ-y…",
  "access_token": "wYefacUn…",
  "refresh_token": "GVgRB1c8…"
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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"dewi@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BEfefbM5…","signed_at":"2026-12-29T18:37:14Z","signature":"7ciIxgjm…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "k2Eb8nLw…",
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
  -H 'Device-Signature: en4FZL1N…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"k2Eb8nLw…","method":"email_otp"}'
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
curl http://127.0.0.1:55426/api/v1/message/209CpZKCSntepoW5m3DxGJ      # the mailbox of dewi@example.com
```
```text
From: no-reply@tokoku.example
To: dewi@example.com
Subject: Your code to confirm it's you at Tokoku

Use this code to confirm that it's you, before your Tokoku login is changed:

624092

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: 08tvZA-U…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"k2Eb8nLw…","method":"email_otp","code":"624092"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "b6q00HHN…",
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
  -H 'Device-Signature: geFHk2uE…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"b6q00HHN…","method":"pin","pin":"123456"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "uVa6rO_T…",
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
  -H 'Device-Signature: riM5f62I…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"b6q00HHN…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-a522-7d6f-9d03-c6156e1cd503",
  "account_id": "01a2c317-9c4b-7a23-8f16-90858d9aa3c4",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp",
    "pin"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:16.45185Z",
  "refresh_until": "2027-01-05T18:37:16.45185Z",
  "refresh_nonce": "Pjy9vuo8…",
  "access_token": "Ypqnygj7…",
  "refresh_token": "LfcwipLy…"
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| dewi@example.com | A PIN was set for your Tokoku account | Tokoku A PIN was set for your Tokoku account. Time: 2026-12-29 18:37 UTC If this was you, there is nothing to  |

### 8. Later logins: password and PIN

Now the PIN exists.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"dewi@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BEfefbM5…","signed_at":"2026-12-29T18:37:18Z","signature":"98j2rCp-…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "52ldppkj…",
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
  -H 'Device-Signature: oeF0_h5A…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"52ldppkj…","method":"pin","pin":"111119"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "uVlB5oYv…",
      "status": "401",
      "code": "PIN-INVALID",
      "title": "The PIN is wrong"
    }
  ]
}
```

**Step 3. The right PIN, at once.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: gPrqfklf…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"52ldppkj…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 429 Too Many Requests
Retry-After: 1

{
  "errors": [
    {
      "id": "X7SAO10m…",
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

After a wrong PIN there is a short wait. `Retry-After` says how long.

**Step 4. The right PIN, after the wait.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: R50FMxaq…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"52ldppkj…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-b915-7e13-b6f9-deeab1f5dbb2",
  "account_id": "01a2c317-9c4b-7a23-8f16-90858d9aa3c4",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:21.558951Z",
  "refresh_until": "2027-01-05T18:37:21.558951Z",
  "refresh_nonce": "-eurUrM8…",
  "access_token": "Z85O80kB…",
  "refresh_token": "Pgwv4wri…"
}
```

### 9. Trying to skip a step

Every call that does not fit the state of the login is refused, and the state stays as it was.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"dewi@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BEfefbM5…","signed_at":"2026-12-29T18:37:22Z","signature":"DhIzv_F9…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "CFS52kSd…",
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
  -H 'Authorization: Bearer CFS52kSd…'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "Uny6ZWKQ…",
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
  -H 'Device-Signature: fHOR8f8N…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"CFS52kSd…","method":"mfa_authenticator","code":"123456"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "AYZEMA4D…",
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
  -H 'Device-Signature: 923umWJi…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"CFS52kSd…","method":"pin"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "m3oABdQY…",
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
  -H 'Device-Signature: aaSunAui…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"CFS52kSd…","method":"email_otp"}'
```
```http
HTTP/1.1 400 Bad Request

{
  "errors": [
    {
      "id": "KKQwamxS…",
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
  -H 'Device-Signature: 8zFvwNxt…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"CFS52kSd…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "D6m0DmrW…",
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
  -H 'Device-Signature: lP8V_uqB…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"52ldppkj…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "snNLgp-Y…",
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
  -H 'Device-Signature: PjlOgUoH…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"CFS52kSd…","method":"pin","pin":"493027"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-c747-7cdf-a0e2-624523393a48",
  "account_id": "01a2c317-9c4b-7a23-8f16-90858d9aa3c4",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin"
  ],
  "aal": 1,
  "expires_at": "2026-12-29T19:37:25.192142Z",
  "refresh_until": "2027-01-05T18:37:25.192142Z",
  "refresh_nonce": "_mU69NUs…",
  "access_token": "IEi6zrG5…",
  "refresh_token": "asXR5Ktf…"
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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BH7fcQbu…","signed_at":"2026-12-29T18:37:25Z","signature":"rfn7Ic7S…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "ArxHS7X7…",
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
  -H 'Device-Signature: -wM3N4xv…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"ArxHS7X7…","method":"email_otp"}'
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
curl http://127.0.0.1:55426/api/v1/message/7YITiFSIHXGxZ2bsAcqukk      # the mailbox of eko@example.com
```
```text
From: no-reply@tokoku.example
To: eko@example.com
Subject: Your code to confirm it's you at Tokoku

Use this code to confirm that it's you, before your Tokoku login is changed:

163301

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: rx1134iV…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"ArxHS7X7…","method":"email_otp","code":"163301"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "l81e2nIx…",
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
  -H 'Device-Signature: mWk0e8SI…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"l81e2nIx…","method":"mfa_authenticator"}'
```
```http
HTTP/1.1 202 Accepted

{
  "secret": "S2UOFUGO…",
  "otpauth_url": "otpauth://totp/Tokoku?secret=S2UOFUGO…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"
}
```

The page shows `otpauth_url` as a QR code.

**Step 6. The person scans the QR code. Here: the secret goes into Vaultwarden.**

```sh
bw get template item | jq '.name = "Tokoku (eko)" | .login.totp = "otpauth://totp/Tokoku?secret=S2UOFUGO…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"' | bw encode | bw create item
```

**Step 7. The authenticator shows a code.**

```sh
bw get totp 3b464105-3325-4211-88e6-0a312008649a
```
```text
651052
```

**Step 8. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: qGR3LFnn…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"l81e2nIx…","method":"mfa_authenticator","code":"651052"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c317-d51e-71e8-a34a-345759a41de5",
  "account_id": "01a2c317-c9ca-7c20-857b-1d9bc32d21e6",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-29T19:37:28.735181Z",
  "refresh_until": "2027-01-05T18:37:28.735181Z",
  "refresh_nonce": "6QAxFwpt…",
  "access_token": "3zxm9MbW…",
  "refresh_token": "JjYeLyN9…",
  "recovery_codes": [
    "MTAVR-BFVLA-CEX4A-D4ISC-HMIMEU",
    "WNN4P-N277E-HBDUA-OIIQ5-4QTU6Q",
    "BB7VX-IHS5K-BAS7R-YNUHJ-KKSG4U",
    "VHR4X-N7I7S-CUG5V-ZASB6-XU334Y",
    "Q5TZN-LH25E-DOLYW-SOVRT-WALAL4",
    "57UXJ-52AZN-RTWEP-27VPD-ZCHG6Q",
    "43TTH-NCXY2-HZTMT-QFHWZ-VOVZCE",
    "LWPG6-3MLE4-QHJKP-3G3ZC-XFWEQE",
    "NXKRO-D5YHI-2IWOP-24YWM-P6SFUY",
    "WY5WA-FYB47-SRZRH-SEOBR-UYJNUY"
  ]
}
```

`recovery_codes` come only this once: the page shows them now.

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| eko@example.com | A second step was added to your Tokoku account | Tokoku A second step to log in was added to your Tokoku account: an authenticator app. Time: 2026-12-29 18:37  |

### 11. Later logins: password and authenticator code

A code works once, so the script waits for the next one.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BH7fcQbu…","signed_at":"2026-12-29T18:37:31Z","signature":"LgS7zWr7…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "tvy4V6uW…",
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
bw get totp 3b464105-3325-4211-88e6-0a312008649a
```
```text
350579
```

**Step 3. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: rzt2mrLl…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"tvy4V6uW…","method":"mfa_authenticator","code":"350579"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c318-5777-74b9-ab6a-d2adbd8fe2e2",
  "account_id": "01a2c317-c9ca-7c20-857b-1d9bc32d21e6",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-29T19:38:02.104268Z",
  "refresh_until": "2027-01-05T18:38:02.104268Z",
  "refresh_nonce": "nQUE1GoA…",
  "access_token": "hM0T4blL…",
  "refresh_token": "OY_nXshw…"
}
```

`"aal": 2`: this session was proven with two things.

**Step 4. The same code again, in a new login.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BH7fcQbu…","signed_at":"2026-12-29T18:38:02Z","signature":"KWfiPEwe…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "cy-sVmiB…",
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
  -H 'Device-Signature: vmy8ZBdj…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"cy-sVmiB…","method":"mfa_authenticator","code":"350579"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "vNOSHPl9…",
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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BH7fcQbu…","signed_at":"2026-12-29T18:38:03Z","signature":"qSkjnHq_…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "okiV6ghz…",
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
  -H 'Device-Signature: 3GY84tga…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"okiV6ghz…","method":"recovery_code","code":"MTAVR-BFVLA-CEX4A-D4ISC-HMIMEU"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c318-5f8d-7ba5-9c86-bce8d6cb979a",
  "account_id": "01a2c317-c9ca-7c20-857b-1d9bc32d21e6",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "recovery_code"
  ],
  "aal": 2,
  "expires_at": "2026-12-29T19:38:04.174048Z",
  "refresh_until": "2027-01-05T18:38:04.174048Z",
  "refresh_nonce": "5ygKvQg2…",
  "access_token": "aKFmc4Xg…",
  "refresh_token": "Cub2jHqS…"
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| eko@example.com | A recovery code was used for your Tokoku account | Tokoku A recovery code was used to log in to your Tokoku account. Each recovery code works only once. Time: 20 |

**Step 3. The same recovery code in the next login.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"eko@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BH7fcQbu…","signed_at":"2026-12-29T18:38:06Z","signature":"deejTKdp…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "8gIX12-x…",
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
  -H 'Device-Signature: pbYims0t…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"8gIX12-x…","method":"recovery_code","code":"MTAVR-BFVLA-CEX4A-D4ISC-HMIMEU"}'
```
```http
HTTP/1.1 401 Unauthorized

{
  "errors": [
    {
      "id": "AF8PVSl4…",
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
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"fitri@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BExrjDz8…","signed_at":"2026-12-29T18:38:08Z","signature":"q9N9rvoI…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "mv1HXm4g…",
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
  -H 'Device-Signature: oPiLQZ-U…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"mv1HXm4g…","method":"email_otp"}'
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
curl http://127.0.0.1:55426/api/v1/message/4VW7bwjWp28jSzQ3xJiM5w      # the mailbox of fitri@example.com
```
```text
From: no-reply@tokoku.example
To: fitri@example.com
Subject: Your code to confirm it's you at Tokoku

Use this code to confirm that it's you, before your Tokoku login is changed:

982827

It works for 10 minutes. Never give this code to anyone, not even to us.

If you didn't ask for it, you can ignore this message.
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: -6VzWJGT…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"mv1HXm4g…","method":"email_otp","code":"982827"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "pFX9cpfw…",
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
  -H 'Device-Signature: xpx8NiEQ…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"pFX9cpfw…","method":"pin","pin":"580316"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "jSgyB0gI…",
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
  -H 'Device-Signature: 4HBqSoTS…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"jSgyB0gI…","method":"mfa_authenticator"}'
```
```http
HTTP/1.1 202 Accepted

{
  "secret": "3CYNYSZS…",
  "otpauth_url": "otpauth://totp/Tokoku?secret=3CYNYSZS…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"
}
```

**Step 7. The secret goes into Vaultwarden.**

```sh
bw get template item | jq '.name = "Tokoku (fitri)" | .login.totp = "otpauth://totp/Tokoku?secret=3CYNYSZS…&issuer=Tokoku&algorithm=SHA1&digits=6&period=30"' | bw encode | bw create item
```

**Step 8. The authenticator shows a code.**

```sh
bw get totp 5b6642fd-8056-44e2-b2d3-1361489edbad
```
```text
460321
```

**Step 9. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: Wv50I2Ar…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"jSgyB0gI…","method":"mfa_authenticator","code":"460321"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c318-7ba3-7a4d-8a48-f1e2dad556c7",
  "account_id": "01a2c318-6e4e-7d81-89df-222d65231cd1",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "email_otp",
    "pin",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-29T19:38:11.364575Z",
  "refresh_until": "2027-01-05T18:38:11.364575Z",
  "refresh_nonce": "2s6e4sxQ…",
  "access_token": "2R_yu_Sq…",
  "refresh_token": "QrIL8zuV…",
  "recovery_codes": [
    "P4UNT-MRBA3-DDSF6-E4D5Z-WWXINQ",
    "VKW3P-L5Z46-ORWCT-BMWVE-SG5XRI",
    "N34QQ-L4CC3-IX74E-53KDX-W3C35Q",
    "VMVNA-GIAIP-UBTY6-IAEE5-QBIJO4",
    "FBCQ3-RJZ7L-NKZMT-I3AUI-J7FWFI",
    "4NBKX-JR7ZV-AUQXT-FZGZC-EVNLTA",
    "W4MNR-O7N3R-2DGEW-XCWZ2-6PWQFA",
    "EROXW-ZGUZK-H2NX3-NNWG3-7DEGPA",
    "DUPHY-WFFMV-QTKWR-WQ2XY-KRG4HQ",
    "TLU6O-37UBH-34QAJ-TGKLO-QSPYVU"
  ]
}
```

Meanwhile in the mailbox, from Shinkai to the person:

| To | Subject | Text |
|---|---|---|
| fitri@example.com | A PIN was set for your Tokoku account | Tokoku A PIN was set for your Tokoku account. Time: 2026-12-29 18:38 UTC If this was you, there is nothing to  |
| fitri@example.com | A second step was added to your Tokoku account | Tokoku A second step to log in was added to your Tokoku account: an authenticator app. Time: 2026-12-29 18:38  |

### 14. The longest later login

Password, PIN, authenticator: three calls.

**Step 1. Send email and password.**

```sh
curl -X POST http://localhost:55488/v1/login \
  -H 'Content-Type: application/json' \
  -d '{"method":"identifier_password","identifier":"fitri@example.com","password":"kopi hitam tanpa gula","device":{"type":"mobile","key":"BExrjDz8…","signed_at":"2026-12-29T18:38:13Z","signature":"aRuMXJ9C…"}}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "tOpWkXG5…",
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
  -H 'Device-Signature: 2KfN3p_b…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"tOpWkXG5…","method":"pin","pin":"580316"}'
```
```http
HTTP/1.1 202 Accepted

{
  "ticket": "_1e-EuSh…",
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
bw get totp 5b6642fd-8056-44e2-b2d3-1361489edbad
```
```text
366366
```

**Step 4. Send the code.**

```sh
curl -X POST http://localhost:55488/v1/login/step \
  -H 'Device-Signature: 6M68-erx…' \
  -H 'Content-Type: application/json' \
  -d '{"ticket":"_1e-EuSh…","method":"mfa_authenticator","code":"366366"}'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c318-cd3b-75dd-ab9d-453551afd0b1",
  "account_id": "01a2c318-6e4e-7d81-89df-222d65231cd1",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-29T19:38:32.251654Z",
  "refresh_until": "2027-01-05T18:38:32.251654Z",
  "refresh_nonce": "UsBjs0y3…",
  "access_token": "RwOO7iTn…",
  "refresh_token": "2cCjVoEs…"
}
```

**Step 5. Use the access token.**

```sh
curl -X GET http://localhost:55488/v1/session \
  -H 'Authorization: Bearer RwOO7iTn…'
```
```http
HTTP/1.1 200 OK

{
  "session_id": "01a2c318-cd3b-75dd-ab9d-453551afd0b1",
  "account_id": "01a2c318-6e4e-7d81-89df-222d65231cd1",
  "device_type": "mobile",
  "methods": [
    "identifier_password",
    "pin",
    "mfa_authenticator"
  ],
  "aal": 2,
  "expires_at": "2026-12-29T19:38:32.251654Z",
  "refresh_until": "2027-01-05T18:38:32.251654Z"
}
```

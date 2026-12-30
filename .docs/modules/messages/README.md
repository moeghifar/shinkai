# Module: codes and notices

- [Codes](#codes)
  - [How a code is made](#how-a-code-is-made)
  - [How flooding is stopped](#how-flooding-is-stopped)
- [Sending](#sending)
- [Notices](#notices)
- [Rules for every message](#rules-for-every-message)
- [Queries](#queries)
- [Acceptance tests](#acceptance-tests)

| | Code | Notice |
|---|---|---|
| Purpose | proves something: a step, an address | tells the person that something happened |
| By | email, SMS, WhatsApp | email |
| Holds a secret | yes | never |

## Codes

**Codes** go by email, SMS or WhatsApp. Two things are kept apart:

| | Where | Holds |
|---|---|---|
| **the code** | the running login, `shinkai_logins` | salt and time. Never the code |
| **the sending place** | `shinkai_otp` | who may send to this address, and when. The queue |

### How a code is made

```
code = HMAC-SHA256(server key, "shinkai/v1/otp" + purpose + address hash + salt + time), as 6 digits
```
| Part | From | Why |
|---|---|---|
| server key | an own key for codes in `shinkai_keys`, encrypted with the master key. It can be replaced at any time; codes on their way then stop working | who steals the database has every salt and time. Without this key they could calculate all codes |
| salt | 32 random bytes, new for every code (`code_salt`) | a code works only in the login that asked for it. A fixed salt per user would add little: codes would then differ only by the time |
| time | the moment the request was accepted (`code_at`), from the clock of the database | "send again" gives a new code, and a code ends after `ttl` |

To check, the server calculates the code again and compares. The worker calculates it the same way when it sends, so two workers send the same code. This is the idea of an authenticator app (TOTP), but with the exact time of the request: with fixed 10-minute steps, a code sent at the end of a step would live for seconds only.

- A code is dead after one correct use, after `tries_per_code` wrong tries, after `ttl`, and when the same login asks for a new one. `ttl` starts with the request, also while the message waits.
- Every try is counted before it is compared, for the code and for the address ([Limits](../../architecture/security.md#limits)). A try in a login without a living code is refused and counts nothing.
- **After a proven step, the first try of each code is not refused by a block of the address.** Example: you gave the right password on a new phone, and the next step is a code by email. A stranger who used up the tries of your address can't kill the code you just received. A wrong first try still counts, so these tries end at `lock_after` too. **As a first step there is no such exception:** every new code would be a free guess for anyone who knows the address. So with a code as the only step, one address gets at most 30 guesses on the first day and 10 on each day after, each with a chance of 1 in 1,000,000, and after 100 wrong tries in a row the method is locked ([Throttle](../../architecture/configuration.md#throttle)).

### How flooding is stopped

1. Each address has **one sending place**. A request takes it in one SQL statement, or changes nothing. There is no list of waiting requests, so it can't grow.
2. After an accepted request the place is closed for `resend_after`: 70 seconds, then 2, 5, 15 minutes, then 1 hour each time. Asking earlier sends nothing, stores nothing in the queue and doesn't make the wait longer. The answer says how long to wait.
3. A stranger asking all day causes at most 28 mails, and never closes the place for more than 1 hour at a time. **In `proven` (below), a correct code starts the waits again** at 70 seconds, so people who log in often are not slowed down. In `open` it doesn't: a stranger would see from the shorter wait that the address has an account.
4. `per_day` is the last border. For email, the waits stay below it. For SMS and WhatsApp it is 5, because each costs money. **So 5 requests can close `open` for that number for the rest of the day.**
5. Above that: 10 requests for a code a minute per IP, and `max_per_minute` for the whole server. A message has one place and at most 70 seconds: all tries together must fit into the first `resend_after`, checked at start: number of tries × `send_timeout`, which includes connecting, plus the pauses in `retry_after`. By default 3 × 15 + 5 + 15 = 65 seconds. After that it counts as failed, and the person can ask again. A worker finishes only the message it started.
6. Unknown addresses take a place in the same way, so answers and waits look the same. Nothing is sent.

### Two places, `open` and `proven`

With only one, a stranger who knows your email could always take it just before you.

| Place | Used by |
|---|---|
| `open` | first steps from unknown devices, and codes for an OIDC join or new account. Anybody can ask |
| `proven` | after a correct first step, and first steps from a known device |

So one address never has more than 2 rows. A stranger can only disturb `open`. A code that you asked for after a proven step keeps working for its first try, whatever the stranger does.

## Sending

- Settings: `methods.email_otp` and `methods.phone_otp` for the code, `delivery` for sending.
- SMTP only with encryption. API only with `https` and without redirects.
- Templates per purpose and language: `login/id.subject.txt`, `login/id.txt`, `login/id.html`, `login/id.sms.txt`. English and Indonesian are built in, your own files replace them. All are checked at start.
- **Language:** a `locale` from the client is used only if it is in `i18n.locales`. Otherwise the default is used, with the same answer. So it can't choose a file or change the request to a provider. Values go into that request as JSON values, never as text pasted into text.
- **Purposes:** `login` is a code as a step of a login. `confirm` is the code before a PIN or MFA method is added ([Adding a method](../login/pin-and-mfa.md#adding-a-missing-pin-or-mfa-method)), and before an OIDC join or new account ([OIDC](../login/oidc.md)). `verify` is for later.
- Every message with a code says what the code is for, and never to give it to anyone.

## Notices

**Notices** tell the person what happened. They carry no code and no secret.

| Name | Sent when | Default |
|---|---|---|
| `mfa_added` | an MFA method becomes active | on, needed |
| `pin_added` | the first PIN is set | on, needed |
| `oidc_linked` | a provider is joined to an existing account | on, needed |
| `recovery_code_used` | a recovery code is accepted | on, needed |
| `step_blocked` | authenticator or recovery code gets blocked, or wrong PINs end a login. Somebody already passed the first step | on |
| `new_device` | a login is complete on a device not seen before. Not for the first login of an account | on |

| Setting | Meaning |
|---|---|
| `send` | each notice on or off. If a needed one is off, your app must tell the person; Shinkai warns at start |
| `repeat_after` | the same notice goes to the same address at most once in this time. What happens in between is counted and sent as one mail |
| `per_day` | most mails a day, **for each notice separately**. More are delayed and joined into one, never dropped. So nobody can use up the limit to hide "MFA was added" |
| `ttl` | how long Shinkai keeps trying, 48 hours or more. Then `failed`, reported to `OnEvent` |
| `help` | where the person gets help: `https` or `mailto`, no parameters. Empty gives a warning |

- By email only, to the verified email as it was **before** the change. Without one nothing is sent, and the event says so.
- Written in the same transaction as the change. A mail that can't be sent never undoes the change or stops a login.
- Same sender, queue and template folder as the codes: `mfa_added/id.subject.txt` and so on. Waiting codes go first. Tries: `delivery.queue.retry_after`, then once every `repeat_after` until `ttl`.
- A notice says: service name, what happened, time, kind of method or device, what to do if it wasn't you, and `help`. Never an address, IP, browser name, or anything a person typed. The `help` address is the only link.
- Checked at start: names, ranges, every template file, no code in a notice, a code in every code template, and no line break in `service_name` or `from`. Before sending: exactly one receiver, no line break in any header.

## Rules for every message

**Must contain**
- the name of the service, and in one sentence what happened or what the code is for
- a code: how many minutes it works, and never to give it to anyone
- a notice: the time, and what to do if it wasn't you

**Must never contain**
- a password, PIN, recovery code, token or authenticator secret
- anything a person typed, such as a name or browser name. So nobody can put text into our mails
- the address, also not half hidden, or an IP
- a link with a secret, or an address built from the request
- advertising

**Why codes and not links?** A code works only in the browser or app that asked for it, and mail scanners open links before the person does.

**If sending fails**, a change stays and a login goes on, except where the code itself is the step. `sent` means that the mail server took the message. Shinkai can't see whether it arrived.

## Queries

The order inside a transaction is always: login, account, sending place.

**1. Take the sending place.** No row back means: closed. Then nothing changes.

| Parameter | Meaning |
|---|---|
| `$1`, `$2` | hash of the address, `open` or `proven` |
| `$3`, `$4` | account (or NULL), hash of the ticket |
| `$5`, `$6` | channel, purpose |
| `$7`, `$8`, `$9` | encrypted address (NULL = unknown, nothing is sent), its key, language |
| `$10` | the time of the database, the same as in query 2 |
| `$11`, `$12` | `resend_after`, `per_day` |

```sql
INSERT INTO shinkai_otp AS o (lookup_hash, lane, account_id, ticket_hash, channel, purpose, address, key_id, locale,
    status, next_at, requested_at, resend_at, day_start, day_sends)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, CASE WHEN $7::text IS NULL THEN 'skipped' ELSE 'waiting' END,
    $10, $10, $10::timestamptz + ($11::interval[])[1], $10, 1)
ON CONFLICT (lookup_hash, lane) DO UPDATE SET
    account_id = excluded.account_id, ticket_hash = excluded.ticket_hash, channel = excluded.channel,
    purpose = excluded.purpose, address = excluded.address, key_id = excluded.key_id, locale = excluded.locale,
    status = excluded.status, send_tries = 0, last_error = NULL, next_at = $10, requested_at = $10,
    day_start = CASE WHEN o.day_start + interval '24h' <= $10 THEN $10 ELSE o.day_start END,
    day_sends = CASE WHEN o.day_start + interval '24h' <= $10 THEN 1 ELSE o.day_sends + 1 END,
    resend_at = $10::timestamptz + ($11::interval[])[
        CASE WHEN o.day_start + interval '24h' <= $10 THEN 1 ELSE least(o.day_sends + 1, cardinality($11::interval[])) END]
WHERE o.resend_at <= $10 AND (o.day_sends < $12 OR o.day_start + interval '24h' <= $10)
RETURNING 1;
```

**2. Start the code, in the same transaction.** `$2` time, `$3` new salt, `$4` hash of the address, `$5` channel, `$6` language.

```sql
UPDATE shinkai_logins SET code_at = $2, code_salt = $3, code_tries = 0,
    lookup_hash = $4, channel = $5, locale = $6
WHERE ticket_hash = $1;
```

**3. Count a try and get salt and time.** `$2` is `ttl` in seconds, `$3` is `tries_per_code`. No row back means: no living code. Then the try is counted for the address ([login, query 1](../login/README.md#queries)), and only then the code is calculated and compared. If the address is blocked, only a code with `code_tries = 1` is still compared.

```sql
UPDATE shinkai_logins SET code_tries = code_tries + 1
WHERE ticket_hash = $1 AND code_at > now() - make_interval(secs => $2) AND code_tries < $3
RETURNING code_salt, code_at, code_tries;
```

**4. A worker ends its message.** If a newer request took the place, nothing changes.

```sql
UPDATE shinkai_otp SET status = 'sent'
WHERE lookup_hash = $1 AND lane = $2 AND ticket_hash = $3 AND requested_at = $4 AND status = 'sending';
```

**5. Note an event for a notice**, in the same transaction as the change. `$8` is `repeat_after`, `$9` is `per_day`.

```sql
INSERT INTO shinkai_notices AS s (lookup_hash, name, account_id, address, key_id, locale, detail,
    events, first_at, status, next_at, day_start)
VALUES ($1, $2, $3, $4, $5, $6, $7, 1, now(), 'waiting', now(), now())
ON CONFLICT (lookup_hash, name) DO UPDATE SET
    account_id = excluded.account_id, address = excluded.address, key_id = excluded.key_id,
    locale = excluded.locale, detail = excluded.detail, events = s.events + 1,
    first_at = CASE WHEN s.events = 0 THEN now() ELSE s.first_at END,
    status = CASE WHEN s.status = 'sending' THEN 'sending' ELSE 'waiting' END,
    send_tries = CASE WHEN s.status IN ('sent', 'failed') THEN 0 ELSE s.send_tries END,
    next_at = CASE WHEN s.status IN ('waiting', 'sending') THEN s.next_at
        WHEN s.day_sends >= $9 AND s.day_start + interval '24h' > now() THEN s.day_start + interval '24h'
        ELSE greatest(now(), s.last_sent_at + $8::interval) END;
```

**6. A worker takes a notice.** `$1` is `lease`. After it, another worker may take over.

```sql
UPDATE shinkai_notices s
SET status = 'sending', next_at = clock_timestamp() + $1::interval, send_tries = send_tries + 1
WHERE (lookup_hash, name) IN (
    SELECT lookup_hash, name FROM shinkai_notices
    WHERE status IN ('waiting', 'sending') AND next_at <= now()
    ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED)
RETURNING lookup_hash, name, address, key_id, locale, detail, events, first_at, next_at;
```

**7. The notice is sent.** `$3` is the number of events in the mail and `$4` the `next_at` from query 6. Events that came meanwhile stay for the next mail. `$5` is `repeat_after`, `$6` is `per_day`.

```sql
UPDATE shinkai_notices s SET
    events = s.events - $3, first_at = now(), last_sent_at = now(), send_tries = 0,
    day_start = CASE WHEN day_start + interval '24h' <= now() THEN now() ELSE day_start END,
    day_sends = CASE WHEN day_start + interval '24h' <= now() THEN 1 ELSE day_sends + 1 END,
    status = CASE WHEN s.events > $3 THEN 'waiting' ELSE 'sent' END,
    next_at = CASE WHEN s.day_sends + 1 >= $6 AND s.day_start + interval '24h' > now()
        THEN greatest(now() + $5::interval, s.day_start + interval '24h') ELSE now() + $5::interval END
WHERE s.lookup_hash = $1 AND s.name = $2 AND s.status = 'sending' AND s.next_at = $4;
```

## Acceptance tests

| # | Test |
|---|---|
| 1 | 2,000 requests for one address at once give one row and one message, for known and unknown addresses alike |
| 2 | A request 69 seconds after the last is refused, one after 70 seconds is accepted |
| 3 | A code works once, only in the login that asked for it, and not after 5 wrong tries or `ttl` |
| 4 | A stranger who asks for codes or uses up the tries of an address can't break a code already sent |
| 5 | The waits a stranger sees are the same whether the owner logs in or not |
| 6 | The database, the logs and the events never contain a code |
| 7 | 30 events at once give one notice that says 30; an event during sending isn't lost |
| 8 | A change that is rolled back sends nothing, and a mail server that is down never undoes a change |
| 9 | Many notices of one kind never delay another kind |
| 10 | Line breaks in any value never add a header or a receiver |
| 11 | Sending without encryption, or a redirect of an API, is refused |

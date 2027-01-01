#!/usr/bin/env bash
# Every login flow against the real service, call by call, with curl. Writes .docs/flows.md and fails if an answer
# isn't the expected one.
#   npm i -g @bitwarden/cli        # once
#   test/flows/run.sh
# Needs: docker, go, curl, jq, openssl, xxd, node, bw (or BW=/path/to/bw).
set -euo pipefail
cd "$(dirname "$0")/../.."
BW=${BW:-bw}
OUT=${OUT:-.docs/flows.md}
T=$(mktemp -d)
export FLOWS_TMP=$T BITWARDENCLI_APPDATA_DIR=$T/bw
API=http://localhost:55488 MAIL=http://127.0.0.1:55426 VAULT=https://localhost:55481
PW='kopi hitam tanpa gula'
SVC='' N=0 STEP=0 NAME='' SUMMARY='' HDR=() STATUS='' HEADERS='' BODY='' TICKET='' CODE='' ITEM=''

compose() { docker compose -f test/flows/compose.yaml "$@"; }
cleanup() {
  code=$?
  [ $code = 0 ] || { echo "FAILED in: $N. $NAME, step $STEP"; tail -5 "$T/serve.log" 2>/dev/null; }
  [ -z "$SVC" ] || kill "$SVC" 2>/dev/null || true
  compose down -v >/dev/null 2>&1 || true
  rm -rf "$T"
}
trap cleanup EXIT
fail() { echo "$*" >&2; exit 1; }
doc() { printf '%s\n' "$*" >>"$T/body.md"; }
# tickets, tokens, keys, signatures and authenticator secrets: the document shows their first 8 characters
short() { sed -E 's/([A-Za-z0-9_-]{8})[A-Za-z0-9_-]{32,}/\1…/g; s/(secret"?[:=] ?"?)([A-Z2-7]{8})[A-Z2-7]{16,}/\1\2…/g'; }

# ---- what a device does: one key pair, and a signature for every call

b64url() { basenc --base64url -w0 | tr -d '='; }
newdevice() { openssl ecparam -name prime256v1 -genkey -noout -out "$T/$1.pem" 2>/dev/null; }
pubkey() { openssl ec -in "$T/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 65 | b64url; } # the point: 0x04, x, y
# openssl writes a signature as DER. The API wants r and s, 32 bytes each.
sign() {
  openssl dgst -sha256 -sign "$T/$1.pem" | openssl asn1parse -inform DER |
    awk -F: '/INTEGER/ { printf "%064s", $4 }' | tr ' ' 0 | xxd -r -p | b64url
}

# ---- calls

call() { # method path [body]
  local method=$1 path=$2 body=${3:-} args shown raw h
  args=(-sS -i -X "$method" "$API$path")
  shown="curl -X $method $API$path"
  for h in "${HDR[@]}"; do
    args+=(-H "$h")
    shown+=" \\"$'\n'"  -H '$h'"
  done
  if [ -n "$body" ]; then
    args+=(-H 'Content-Type: application/json' --data-binary "$body")
    shown+=" \\"$'\n'"  -H 'Content-Type: application/json' \\"$'\n'"  -d '$body'"
  fi
  HDR=()
  raw=$(curl "${args[@]}" | tr -d '\r')
  STATUS=$(head -1 <<<"$raw")
  HEADERS=$(sed '/^$/q' <<<"$raw")
  BODY=$(sed '1,/^$/d' <<<"$raw")
  if jq -e '.ticket? // empty' >/dev/null 2>&1 <<<"$BODY"; then TICKET=$(jq -r .ticket <<<"$BODY"); fi
  {
    echo '```sh'
    short <<<"$shown"
    echo '```'
    echo '```http'
    echo "$STATUS"
    grep -iE '^(set-cookie|retry-after):' <<<"$HEADERS" | short || true
    if [ -n "$BODY" ]; then
      echo
      jq . <<<"$BODY" 2>/dev/null | short || short <<<"$BODY"
    fi
    echo '```'
  } >>"$T/body.md"
}
expect() { [[ $STATUS == *" $1 "* ]] && { [ -z "${2:-}" ] || grep -q "$2" <<<"$BODY"; } || fail "want $*, got $STATUS $BODY"; }

login() { # device type method identifier [more fields as JSON]
  local at body
  at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  body=$(jq -cn --arg m "$3" --arg i "$4" --arg t "$2" --arg k "$(pubkey "$1")" --arg a "$at" --argjson x "${5:-{\}}" \
    '{method: $m} + (if $i == "" then {} else {identifier: $i} end) + $x + {device: {type: $t, key: $k, signed_at: $a}}')
  [ "$2" != web ] || HDR+=("Origin: $API")
  TICKET=''
  signed "$1" shinkai/v1/login "$body"
  call POST /v1/login "$body"
}
with_ticket() { # device call fields-as-JSON
  local body
  body=$(jq -cn --arg t "$TICKET" --argjson x "$3" '{ticket: $t} + $x')
  signed "$1" "shinkai/v1/login/$2" "$body"
  call POST "/v1/login/$2" "$body"
}
# every call of a login: the header Device-Signature covers the name of the call and the hash of the body
signed() { # device name body
  local hash
  hash=$(printf '%s' "$3" | openssl dgst -sha256 -binary | b64url)
  HDR+=("Device-Signature: $(printf '%s\n%s' "$2" "$hash" | sign "$1")")
}
session() { # the access token of the last answer
  HDR+=("Authorization: Bearer $(jq -r .access_token <<<"$BODY")")
  call GET /v1/session
}

# ---- the mailbox (Mailpit) and the authenticator (Vaultwarden with the Bitwarden client)

read_mail() { # address: waits for the mail, shows it, and sets CODE
  local id='' msg
  for _ in $(seq 80); do
    id=$(curl -s "$MAIL/api/v1/search?query=to:$1" | jq -r '.messages[0].ID // empty')
    [ -z "$id" ] || break
    sleep 0.25
  done
  [ -n "$id" ] || fail "no mail for $1"
  msg=$(curl -s "$MAIL/api/v1/message/$id")
  CODE=$(jq -r .Text <<<"$msg" | grep -oE '\b[0-9]{6}\b' | head -1)
  {
    echo '```sh'
    echo "curl $MAIL/api/v1/message/$id      # the mailbox of $1"
    echo '```'
    echo '```text'
    jq -r '"From: \(.From.Address)\nTo: \(.To[0].Address)\nSubject: \(.Subject)\n\n\(.Text)"' <<<"$msg" | sed 's/[[:space:]]*$//' | cat -s
    echo '```'
  } >>"$T/body.md"
  curl -s -X DELETE "$MAIL/api/v1/messages" >/dev/null
}
no_mail() { # address
  sleep 2
  [ "$(curl -s "$MAIL/api/v1/search?query=to:$1" | jq '.messages | length')" = 0 ] || fail "a mail for $1"
}
notices() { # the other mails that arrived: Shinkai tells people about changes
  local list
  sleep 2
  list=$(curl -s "$MAIL/api/v1/messages" | jq -r '.messages | reverse[] | "| \(.To[0].Address) | \(.Subject) | \(.Snippet | .[0:110]) |"')
  curl -s -X DELETE "$MAIL/api/v1/messages" >/dev/null
  [ -n "$list" ] || { [ -z "${1:-}" ] || fail "no notice: $1"; return 0; }
  [ -z "${1:-}" ] || grep -qi "$1" <<<"$list" || fail "no notice $1 in: $list"
  doc ''
  doc 'Meanwhile in the mailbox, from Shinkai to the person:'
  doc ''
  doc '| To | Subject | Text |'
  doc '|---|---|---|'
  doc "$list"
}
vault_add() { # name otpauth-url: what scanning the QR code does
  ITEM=$("$BW" get template item --session "$BWS" | jq --arg n "$1" --arg u "$2" '.name = $n | .login = {username: $n, totp: $u}' |
    "$BW" encode | "$BW" create item --session "$BWS" | jq -r .id)
  {
    echo '```sh'
    echo "bw get template item | jq '.name = \"$1\" | .login.totp = \"$2\"' | bw encode | bw create item" | short
    echo '```'
  } >>"$T/body.md"
}
vault_code() { # wait: "wait" = a code works once, so take the one of the next 30 seconds
  [ "${1:-}" != wait ] || sleep $((31 - $(date +%s) % 30))
  CODE=$("$BW" get totp "$ITEM" --session "$BWS")
  {
    echo '```sh'
    echo "bw get totp $ITEM"
    echo '```'
    echo '```text'
    echo "$CODE"
    echo '```'
  } >>"$T/body.md"
}

# ---- the document

BASE='{"service_name": "Tokoku", "notices": {"help": "https://tokoku.example/help"}, "delivery": {"email": {
  "from": "Tokoku <no-reply@tokoku.example>", "type": "smtp", "host": "localhost", "port": 55425, "tls": "starttls",
  "user_env": "SHINKAI_SMTP_USER", "password_env": "SHINKAI_SMTP_PASSWORD"}}}'
serve() { # title settings
  [ -z "$SVC" ] || { kill "$SVC"; wait "$SVC" 2>/dev/null || true; }
  jq -n --argjson a "$BASE" --argjson b "$2" '$a * $b' >"$T/settings.json"
  SHINKAI_CONFIG=$T/settings.json APP_HOST=127.0.0.1 APP_PORT=55488 LOG_LEVEL=warn "$T/shinkai" serve >>"$T/serve.log" 2>&1 &
  SVC=$!
  for _ in $(seq 100); do curl -sf "$API/readyz" >/dev/null 2>&1 && break || sleep 0.1; done
  kill -0 "$SVC" 2>/dev/null || fail "the service doesn't start"
  doc ''
  doc "## $1"
  doc ''
  doc 'The part of the config that decides the flow:'
  doc ''
  doc '```json'
  jq . <<<"$2" >>"$T/body.md"
  doc '```'
  doc ''
  doc 'What a login page can ask the server:'
  doc ''
  call GET /v1/login/options
  expect 200
}
scenario() { # name text
  N=$((N + 1)) STEP=0 NAME=$1
  doc ''
  doc "### $N. $1"
  doc ''
  doc "$2"
}
step() {
  STEP=$((STEP + 1))
  doc ''
  doc "**Step $STEP. $1**"
  doc ''
}
passed() { SUMMARY+="| [$N. $NAME](#$(tr 'A-Z' 'a-z' <<<"$N-$NAME" | tr ' ' '-' | tr -cd 'a-z0-9-')) | $STEP | $1 |"$'\n'; }
person() { SHINKAI_PASSWORD=$PW "$T/shinkai" account create --data "{\"email\":\"$1\"}" --verified email >/dev/null 2>&1; newdevice "$2"; }

# ---- start everything

echo 'starting PostgreSQL, Mailpit and Vaultwarden'
mkdir -p "$T/certs" "$T/bw"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -keyout "$T/certs/key.pem" -out "$T/certs/cert.pem" 2>/dev/null
chmod 644 "$T/certs/key.pem" # the container reads it; it lives for this run only
go build -trimpath -o "$T/shinkai" . &
compose up -d --wait --quiet-pull >/dev/null 2>&1
wait
export DB_DSN='postgres://postgres:local-only@127.0.0.1:55480/postgres?sslmode=disable'
SHINKAI_MASTER_KEY=$(openssl rand -base64 32)
export SHINKAI_MASTER_KEY SSL_CERT_FILE=$T/certs/cert.pem SHINKAI_SMTP_USER=shinkai SHINKAI_SMTP_PASSWORD=local-only
"$T/shinkai" db up >/dev/null 2>&1
VAULT_PW=$(openssl rand -base64 24)
export VAULT_PW NODE_EXTRA_CA_CERTS=$T/certs/cert.pem
node test/flows/register.mjs "$VAULT" tester@example.com
"$BW" config server "$VAULT" >/dev/null 2>&1
BWS=$("$BW" login tester@example.com --passwordenv VAULT_PW --raw)

# ---- A

serve 'A. Password, or a code by email' '{"login": {"options": [{"steps": ["identifier_password"]}, {"steps": ["email_otp"]}]},
  "methods": {"email_otp": {}}}'
person ana@example.com ana-phone
person budi@example.com budi-phone
newdevice ana-laptop
newdevice stranger

scenario 'Email and password in a mobile app' 'The shortest login: one call.'
step 'Send email and password. The device signs the request with its own key.'
login ana-phone mobile identifier_password ana@example.com "{\"password\": \"$PW\"}"
expect 200
doc ''
doc '200 means signed in. A mobile app gets the tokens in the answer.'
step 'Use the access token.'
session
expect 200
passed 'signed in'

scenario 'Email and password in a browser' 'The same person on a new device. The browser must send `Origin`, and gets cookies instead of tokens.'
step 'Send email and password.'
login ana-laptop web identifier_password ana@example.com "{\"password\": \"$PW\"}"
expect 200
COOKIE=$(grep -i '^set-cookie: __Host-shinkai=' <<<"$HEADERS" | sed 's/^[^:]*: //; s/;.*//')
doc ''
doc 'No token in the answer: scripts on the page can never read it.'
step 'Ask who is signed in. The browser sends the cookie by itself.'
HDR+=("Cookie: $COOKIE")
call GET /v1/session
expect 200
notices 'new device'
passed 'signed in, and a notice about the new device'

scenario 'Wrong password, and an unknown email' 'Both get the same answer, so nobody can find out who has an account.'
step 'A wrong password.'
login ana-phone mobile identifier_password ana@example.com '{"password": "this is not my password"}'
expect 401 LOGIN-INVALID
step 'An email without an account.'
login stranger mobile identifier_password nobody@example.com "{\"password\": \"$PW\"}"
expect 401 LOGIN-INVALID
passed 'both refused with the same answer'

scenario 'Code by email, without a password' 'The first call sends the code.'
step 'Ask for a code.'
login budi-phone mobile email_otp budi@example.com
expect 202
doc ''
doc '202 means: not signed in yet. `next` says what is missing, and `sent` that the code is on its way.'
step 'The person opens the mail.'
read_mail budi@example.com
step 'Too impatient: "send again" before `resend_after` is over.'
with_ticket budi-phone challenge '{"method": "email_otp"}'
expect 202 '"sent":false'
doc ''
doc '`"sent": false`: nothing was sent. The page waits `resend_after` seconds.'
step 'A wrong code.'
with_ticket budi-phone step "{\"method\": \"email_otp\", \"code\": \"$(printf '%06d' $(((10#$CODE + 1) % 1000000)))\"}"
expect 401 LOGIN-CODE-INVALID
doc ''
doc 'The login goes on with the same ticket.'
step 'The right code.'
with_ticket budi-phone step "{\"method\": \"email_otp\", \"code\": \"$CODE\"}"
expect 200
passed 'signed in after one wrong code'

scenario 'Code by email for an unknown address' 'The answer is the same as for a real account, but no mail is sent.'
step 'Ask for a code.'
login stranger mobile email_otp nobody@example.com
expect 202 '"sent":true'
no_mail nobody@example.com
doc ''
doc 'The mailbox stays empty (checked after 2 seconds).'
passed 'same answer, no mail'

# ---- B

serve 'B. Password, then a code by email' '{"login": {"options": [{"steps": ["identifier_password", "email_otp"]}]},
  "methods": {"email_otp": {}}}'
person citra@example.com citra-phone

scenario 'Password, then a code by email' 'Here the app asks for the code after the password was right.'
step 'Send email and password.'
login citra-phone mobile identifier_password citra@example.com "{\"password\": \"$PW\"}"
expect 202 email_otp
doc ''
doc 'No `sent` in the answer: no code is on its way yet.'
step 'Ask for the code.'
with_ticket citra-phone challenge '{"method": "email_otp"}'
expect 202 '"sent":true'
step 'The person opens the mail.'
read_mail citra@example.com
step 'Send the code.'
with_ticket citra-phone step "{\"method\": \"email_otp\", \"code\": \"$CODE\"}"
expect 200
passed 'signed in'

# ---- C

serve 'C. Password, then a PIN' '{"login": {"options": [{"steps": ["identifier_password", "pin"]}]},
  "methods": {"pin": {}, "email_otp": {}}}'
person dewi@example.com dewi-phone

scenario 'First login: choosing a PIN' 'Dewi has no PIN yet. Before she may choose one, she proves that the mailbox is hers: a stolen password alone must not be enough to set the PIN.'
step 'Send email and password.'
login dewi-phone mobile identifier_password dewi@example.com "{\"password\": \"$PW\"}"
expect 202 email_otp
step 'Ask for the code.'
with_ticket dewi-phone challenge '{"method": "email_otp"}'
expect 202 '"sent":true'
step 'The person opens the mail.'
read_mail dewi@example.com
step 'Send the code.'
with_ticket dewi-phone step "{\"method\": \"email_otp\", \"code\": \"$CODE\"}"
expect 202 '"action":"setup"'
doc ''
doc '`"action": "setup"`: something has to be added. The ticket is new: the old one is dead.'
step 'A PIN that is too easy.'
with_ticket dewi-phone step '{"method": "pin", "pin": "123456"}'
expect 400 PIN-VALIDATION
step 'A better PIN.'
with_ticket dewi-phone step '{"method": "pin", "pin": "493027"}'
expect 200
notices 'pin'
passed 'PIN chosen, signed in, and a notice about the new PIN'

scenario 'Later logins: password and PIN' 'Now the PIN exists.'
step 'Send email and password.'
login dewi-phone mobile identifier_password dewi@example.com "{\"password\": \"$PW\"}"
expect 202 '"methods":\["pin"\]'
OLD=$TICKET
step 'A wrong PIN.'
with_ticket dewi-phone step '{"method": "pin", "pin": "111119"}'
expect 401 PIN-INVALID
step 'The right PIN, at once.'
with_ticket dewi-phone step '{"method": "pin", "pin": "493027"}'
if [[ $STATUS == *" 429 "* ]]; then
  doc ''
  doc 'After a wrong PIN there is a short wait. `Retry-After` says how long, already in the answer to the wrong PIN.'
  sleep "$(jq -r '.errors[0].meta.retry_after' <<<"$BODY")"
  step 'The right PIN, after the wait.'
  with_ticket dewi-phone step '{"method": "pin", "pin": "493027"}'
fi
expect 200
passed 'signed in after one wrong PIN'

scenario 'Trying to skip a step' 'Every call that does not fit the state of the login is refused, and the state stays as it was.'
step 'Send email and password.'
login dewi-phone mobile identifier_password dewi@example.com "{\"password\": \"$PW\"}"
expect 202
FIRST=$TICKET
step 'Use the ticket as if it were a session.'
HDR+=("Authorization: Bearer $TICKET")
call GET /v1/session
expect 401 SESSION-INVALID
step 'Skip the PIN: send an authenticator code.'
with_ticket dewi-phone step '{"method": "mfa_authenticator", "code": "123456"}'
expect 400 LOGIN-VALIDATION
step 'Ask for a new PIN although one exists.'
with_ticket dewi-phone setup '{"method": "pin"}'
expect 400 LOGIN-VALIDATION
step 'Ask for a code by email that is not needed.'
with_ticket dewi-phone challenge '{"method": "email_otp"}'
expect 400 LOGIN-VALIDATION
step 'The same ticket on another device.'
with_ticket stranger step '{"method": "pin", "pin": "493027"}'
expect 401 LOGIN-EXPIRED
step 'The ticket of the finished login before.'
TICKET=$OLD
with_ticket dewi-phone step '{"method": "pin", "pin": "493027"}'
expect 401 LOGIN-EXPIRED
step 'After all that, the real login still works.'
TICKET=$FIRST
with_ticket dewi-phone step '{"method": "pin", "pin": "493027"}'
expect 200
passed 'six tries refused, the real login untouched'

# ---- D

serve 'D. Password, and an authenticator app for everybody' '{"login": {"options": [{"steps": ["identifier_password"]}]},
  "methods": {"mfa_authenticator": {}, "recovery_codes": {}, "email_otp": {}},
  "mfa": {"mode": "required", "methods": ["mfa_authenticator"]}}'
person eko@example.com eko-phone

scenario 'First login: adding the authenticator app' 'Eko has no authenticator yet, and the config wants one for everybody.'
step 'Send email and password.'
login eko-phone mobile identifier_password eko@example.com "{\"password\": \"$PW\"}"
expect 202 email_otp
step 'Ask for the code.'
with_ticket eko-phone challenge '{"method": "email_otp"}'
expect 202 '"sent":true'
step 'The person opens the mail.'
read_mail eko@example.com
step 'Send the code.'
with_ticket eko-phone step "{\"method\": \"email_otp\", \"code\": \"$CODE\"}"
expect 202 '"action":"setup"'
step 'Ask for the secret of a new authenticator.'
with_ticket eko-phone setup '{"method": "mfa_authenticator"}'
expect 202 otpauth_url
doc ''
doc 'The page shows `otpauth_url` as a QR code.'
step 'The person scans the QR code. Here: the secret goes into Vaultwarden.'
vault_add 'Tokoku (eko)' "$(jq -r .otpauth_url <<<"$BODY")"
step 'The authenticator shows a code.'
vault_code
step 'Send the code.'
with_ticket eko-phone step "{\"method\": \"mfa_authenticator\", \"code\": \"$CODE\"}"
expect 200 recovery_codes
RECOVERY=$(jq -r '.recovery_codes[0]' <<<"$BODY")
doc ''
doc '`recovery_codes` come only this once: the page shows them now.'
notices 'authenticator'
passed 'authenticator added, signed in, and a notice about it'

scenario 'Later logins: password and authenticator code' 'A code works once, so the script waits for the next one.'
step 'Send email and password.'
login eko-phone mobile identifier_password eko@example.com "{\"password\": \"$PW\"}"
expect 202 mfa_authenticator
step 'The authenticator shows a code.'
vault_code wait
step 'Send the code.'
with_ticket eko-phone step "{\"method\": \"mfa_authenticator\", \"code\": \"$CODE\"}"
expect 200 '"aal":2'
doc ''
doc '`"aal": 2`: this session was proven with two things.'
step 'The same code again, in a new login.'
login eko-phone mobile identifier_password eko@example.com "{\"password\": \"$PW\"}"
with_ticket eko-phone step "{\"method\": \"mfa_authenticator\", \"code\": \"$CODE\"}"
expect 401 MFA-INVALID
passed 'signed in; the used code is refused the second time'

scenario 'The phone is lost: a recovery code' 'One of the codes from the first login replaces the authenticator.'
step 'Send email and password.'
login eko-phone mobile identifier_password eko@example.com "{\"password\": \"$PW\"}"
expect 202 recovery_code
step 'Send a recovery code.'
with_ticket eko-phone step "{\"method\": \"recovery_code\", \"code\": \"$RECOVERY\"}"
expect 200
notices 'recovery'
step 'The same recovery code in the next login.'
login eko-phone mobile identifier_password eko@example.com "{\"password\": \"$PW\"}"
with_ticket eko-phone step "{\"method\": \"recovery_code\", \"code\": \"$RECOVERY\"}"
expect 401 MFA-INVALID
passed 'signed in, a notice was sent, and the code is used up'

# ---- E

serve 'E. Everything: password, PIN and authenticator' '{"login": {"options": [{"steps": ["identifier_password", "pin"]}]},
  "methods": {"pin": {}, "mfa_authenticator": {}, "recovery_codes": {}, "email_otp": {}},
  "mfa": {"mode": "required", "methods": ["mfa_authenticator"]}}'
person fitri@example.com fitri-phone

scenario 'The longest first login' 'Fitri has neither a PIN nor an authenticator.'
step 'Send email and password.'
login fitri-phone mobile identifier_password fitri@example.com "{\"password\": \"$PW\"}"
expect 202 email_otp
step 'Ask for the code.'
with_ticket fitri-phone challenge '{"method": "email_otp"}'
expect 202 '"sent":true'
step 'The person opens the mail.'
read_mail fitri@example.com
step 'Send the code.'
with_ticket fitri-phone step "{\"method\": \"email_otp\", \"code\": \"$CODE\"}"
expect 202 '"methods":\["pin"\]'
step 'Choose a PIN.'
with_ticket fitri-phone step '{"method": "pin", "pin": "580316"}'
expect 202 mfa_authenticator
step 'Ask for the secret of a new authenticator.'
with_ticket fitri-phone setup '{"method": "mfa_authenticator"}'
expect 202 otpauth_url
step 'The secret goes into Vaultwarden.'
vault_add 'Tokoku (fitri)' "$(jq -r .otpauth_url <<<"$BODY")"
step 'The authenticator shows a code.'
vault_code
step 'Send the code.'
with_ticket fitri-phone step "{\"method\": \"mfa_authenticator\", \"code\": \"$CODE\"}"
expect 200 recovery_codes
notices
passed 'PIN and authenticator added, signed in'

scenario 'The longest later login' 'Password, PIN, authenticator: three calls.'
step 'Send email and password.'
login fitri-phone mobile identifier_password fitri@example.com "{\"password\": \"$PW\"}"
expect 202 '"methods":\["pin"\]'
step 'Send the PIN.'
with_ticket fitri-phone step '{"method": "pin", "pin": "580316"}'
expect 202 mfa_authenticator
step 'The authenticator shows a code.'
vault_code wait
step 'Send the code.'
with_ticket fitri-phone step "{\"method\": \"mfa_authenticator\", \"code\": \"$CODE\"}"
expect 200 '"aal":2'
step 'Use the access token.'
session
expect 200
passed 'signed in'

# ---- write the document

{
  cat <<EOF
# Recorded login flows

Every call on this page really happened. \`test/flows/run.sh\` started the service, sent each request with \`curl\`, and
wrote down the request and the answer. If an answer isn't the expected one, the script fails.

| | |
|---|---|
| Recorded | $(date -u +%Y-%m-%d) (UTC), commit \`$(git rev-parse --short HEAD)\`$(git diff --quiet HEAD -- pkg cmd config main.go || echo ' with changes') |
| Service | \`shinkai serve\` on PostgreSQL 18, one config for each part A to E |
| Mail | [Mailpit](https://mailpit.axllent.org) 1.35.1: Shinkai sends by SMTP with STARTTLS, the script reads the mailbox |
| Authenticator | [Vaultwarden](https://github.com/dani-garcia/vaultwarden) 1.38.0 with the Bitwarden client \`bw\` $("$BW" --version): it keeps the secret and makes the codes |
| People | made up: \`ana\`, \`budi\`, \`citra\`, \`dewi\`, \`eko\`, \`fitri\`, all with the password \`$PW\` |

Tickets, tokens, keys, signatures and authenticator secrets are shown with their first 8 characters and \`…\`.

**Not recorded:** codes by SMS and WhatsApp (they need a provider), and what isn't built yet: refresh, logout, passkeys,
login with Google.

## The scenarios

| Scenario | Steps | Result |
|---|---|---|
$SUMMARY
## How a call is signed

Each device has one key pair. With \`openssl\`, as the script does it:

\`\`\`sh
$(sed -n '/^b64url()/,/^}/p' test/flows/run.sh | sed "s|\"\$T/\$1.pem\"|\"\$1.pem\"|g")

# every call of a login: the header Device-Signature covers the name of the call and the hash of the body
hash=\$(printf '%s' "\$body" | openssl dgst -sha256 -binary | b64url)
printf '%s\n%s' shinkai/v1/login "\$hash" | sign phone        # the first step
printf '%s\n%s' shinkai/v1/login/step "\$hash" | sign phone   # every later call: /step, /challenge, /setup
\`\`\`

In a browser, [shinkai.js](https://github.com/moeghifar/shinkai-web/blob/main/web/shared/shinkai.js) does the same.
EOF
  cat "$T/body.md"
} >"$OUT"
echo "wrote $OUT: $N scenarios"

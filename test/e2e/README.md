# End-to-end test

Builds the real program, starts it as a process on a fresh database, and talks HTTP to it like a browser and a phone. Mails go to a small SMTP server with STARTTLS, SMS and WhatsApp messages to a small https API; the codes are read from the messages that arrive.

```sh
export SHINKAI_TEST_DSN='postgres://postgres:dev@127.0.0.1:5432/postgres' # PostgreSQL 18, may create databases
SHINKAI_E2E_REPORT=/tmp/report.md go test ./test/e2e                     # about 100 seconds; the report is optional
go test ./test/e2e -run 'TestE2E/all/3_PIN'                               # one group
```

- Without `SHINKAI_TEST_DSN` it is skipped. It needs up to 90 database connections and removes its databases at the end.
- Every answer is checked against [openapi.yaml](../../.docs/openapi.yaml). At the end, all logs and tables are searched for the passwords, PINs, codes, tokens and addresses of the run.
- SQL is used for proofs, and to arrange what has no call yet: a suspension, a new password, an old account.
- The list of acceptance tests, and where each one is tested, is in `e2e_test.go`.

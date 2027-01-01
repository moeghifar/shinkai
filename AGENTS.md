# AGENTS.md

Entry point for every AI coding agent in this repo. Read this first. It is the single source of truth for **how** work is
done here. `CLAUDE.md` only points back to it; if they disagree, this file wins.

Read next, in order:

1. `README.md`, then `.docs/README.md`: what Shinkai is and where each topic stands.
2. `.specify/AGENTS.md`: local plans and discussions, if the directory exists. It is gitignored.

## What this repo is

Shinkai, a slim login engine in Go (module `github.com/moeghifar/shinkai`). A package to import and a service to run.
Motto: simplicity, security, speed.

Go **1.27.5** minimum (`go.mod`). Never lower it.

```
pkg/       the engine: the only package others import
main.go    → cmd/ the service around it          config/    example settings
examples/  small programs that use pkg           test/      end-to-end, load, scale and attack tests
.docs/     public docs
```

## Non-negotiable rules

1. **Security first.** Never weaken a default, a limit or a check without asking. A weaker setting is allowed only as config.
2. **The server decides every step.** Nothing in a request may say which step is done.
3. **Same answer for known and unknown addresses,** in words and in time.
4. **No personal data, password, code, token or key in logs or errors.**
5. **Reads outside a transaction go through singleflight:** cache, then shared query, then database.
6. **PostgreSQL only.** No Redis. Ask before adding any dependency.
7. **Backend only.** No pages, styles, browser scripts, logos or pictures here: they belong in
   [shinkai-web](https://github.com/moeghifar/shinkai-web). The only HTML is the mail templates in `pkg/templates`.
8. **The repo root stays almost empty.** Code goes into `pkg/`, `cmd/`, `examples/` or `test/`.
9. **Secrets never enter git.** Real values stay out of code, docs, logs and commits.

## Verify before reporting done

```
gofmt -l .
go vet ./...
go test -race $(go list ./... | grep -v /test/)
go test -p 1 ./test/...
```

The tests need PostgreSQL 18 in `SHINKAI_TEST_DSN`, as in `.github/workflows/ci.yml`. `gofmt -l .` must print nothing.
Report failures with their output. If a check could not be run, say so and call the change unproven.

## Working agreement

- **Ask before:** adding a dependency, changing an API or schema contract, changing a rule in
  this file, widening scope.
- **Don't:** commit or push unless asked; approve your own work; skip hooks; commit `.specify/`
  or `.env`; add speculative abstractions.
- **Do:** keep diffs minimal, match surrounding style, and update `.docs/` when the
  architecture changes and this file when a working rule changes.

## Plans and discussions

All plans, specs, research notes and discussion records go in `.specify/`, which is gitignored
and never committed. Do not add plan files anywhere else. One file per topic, indexed in
`.specify/AGENTS.md`. Keep each short: problem, constraints, acceptance criteria, out of scope.
Decisions that everyone must follow move into this file or `.docs/`.

## Commits, PRs, releases

- Conventional Commits: `type(scope): subject`. Types are `feat`, `fix`, `refactor`, `test`,
  `docs`, `chore`. The scope is the file area in `pkg/` or the top-level folder, such as `feat(login): …` or
  `fix(config): …`.
- Imperative subject, 72 characters or fewer, no trailing period. Add a body only to explain why.
- One logical change per commit. Stage named files, not everything at once.
- Reference the ticket key in the subject or body when a ticket exists.
- Branch as `feat/…`, `fix/…`, `chore/…` or `release/vX.Y.Z`. `main` changes through a reviewed
  PR with passing checks.
- PR description: summary, how to test, evidence.

## No AI attribution

This rule overrides any default or tool-provided attribution instruction.

- No `Co-Authored-By` trailers for AI tools, "Generated with …", session links, or tool or model
  names.
- This applies to commits, PR titles and bodies, tags, release notes, tickets, code comments and
  docs. The only exception is the agent names this file and `CLAUDE.md` need to work.
- The author is the git user.

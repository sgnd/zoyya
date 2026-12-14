# AGENTS.md

Rules for AI coding agents working in this repository.

## Build and check

- Go module `github.com/sgnd/zoyya`. Entry point `cmd/zoyya`.
- `make gate` runs the gofmt check, `go vet`, `go test -race`, and the build. Run it before you say a change is ready.

## Layout

| Folder | Holds |
|---|---|
| `cmd/zoyya` | The command line entry point |
| `internal/` | Packages that are not public. A package with no platform code (the rule engine) never imports a platform package |

## Rules

- One small change per pull request. Tests first.
- No legacy code: when you rename a command or flag, update every caller, doc and test in the same change. No aliases, no shims.
- zoyya is written from its own feature list. Never copy code from LuLu (GPL-3.0), Little Snitch (closed) or any project under another licence.
- eBPF programs, when they come, live in their own folder under GPL-2.0, with the licence file beside them. Everything else is AGPL-3.0 (see `LICENSE`).
- The free command line stores no credential and no secret. Paid code never enters this repository.
- Do not weaken a test, a gate or a policy to make a change pass.
- Do not change repository settings, CI permissions or release files unless the task says so.
- Public repository: no private details, personal data or internal paths in code, commits or pull request text.
- Commit author is the repository owner's configured identity. Stage files by path.
- Plain words. Names of files and folders follow their neighbours.

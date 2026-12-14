# AGENTS.md

Rules for AI coding agents working in this repository.

## Build and check

- Go module `github.com/sgnd/zoyya`. Entry point `cmd/zoyya`.
- `make gate` runs the gofmt check, `go vet`, `go test -race`, the build, and the notices and licence check. Run it before you say a change is ready.

## Layout

| Folder | Holds |
|---|---|
| `cmd/zoyya` | The command line entry point |
| `cmd/zoyyad` | The daemon entry point: service wiring only |
| `internal/cli` | The command table, flags, help, word resolution, the built-in `version` and `schema`, and the commands that ask the daemon over the socket (`status`, `doctor`, `config show`, `config get`, `config set`) |
| `internal/tier` | The tier of each command and the cases that need more, keyed by noun, area and verb. It imports no `internal/cli` and no platform package, so the daemon can use it |
| `internal/caller` | Who runs a command: a person, an AI agent or a script. A terminal alone never makes a person |
| `internal/out` | The JSON envelope, the exit codes and the error code catalog |
| `internal/` | Packages that are not public. A package with no platform code (the rule engine) never imports a platform package |
| `internal/rules` | The rule engine: `rules.toml` parse and write, validation, matching, precedence, expiry. No platform code, no cgo |
| `internal/config` | The config store of the daemon: `rules.toml` and `config.toml`, the trust check (owner, mode, no link, size), the atomic write, reload into whole generations, last good copies, hand edits that loosen held until `zoyya import`, and the seam of the managed tier. Platform code only in build-tagged files; other systems answer `PLATFORM_UNSUPPORTED` |
| `internal/store` | The SQLite log of the daemon (`modernc.org/sqlite`, pure Go, no cgo): connections, waiting questions and the audit. The audit is append-only with a hash chain that `Check` walks; a change is recorded before it is applied and refused when it cannot be recorded. Files `0600` in a `0700` folder; connection rows go through a bounded queue that drops and counts, audit rows are never dropped; retention never prunes the audit under one year or for size |
| `internal/daemon` | The daemon core: caller identity, tier checks and the handlers. Identity comes from the kernel, never from a request; a handler above read tier is a change command with an evaluator, and a call that loosens needs the person check |
| `internal/daemon/api` | The socket's wire format: one JSON request per line, answered by the `internal/out` envelope plus the request id. No platform code |
| `internal/daemon/transport` | The local socket and the peer's identity from the kernel, per system (build tags). Other systems answer `PLATFORM_UNSUPPORTED` |

## Commands

- The command table is `internal/cli/table.go`; the tier of each command is `internal/tier/rows.go`; the flags are in `internal/cli/flags.go`. Add a command by adding its row, its tier and its flags in the same change: a test fails for a command without a tier, a flag outside the dictionary, or an example that does not parse.
- Use only the verbs the table has (a closed list of 26). A new top name needs the owner's yes.
- Error codes are in `internal/out/codes.go`: one code, one meaning, one exit code.
- The docs test fails when a Markdown file names a command that is not in the table, or names a synonym instead of the official word.

## Rules

- One small change per pull request. Tests first.
- No legacy code: when you rename a command or flag, update every caller, doc and test in the same change. No aliases, no shims.
- zoyya is written from its own feature list. Never copy code from LuLu (GPL-3.0), Little Snitch (closed) or any project under another licence.
- Only code under a licence on the allow list in `tools/notices/allow.go` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC) may be linked as a library.
- A change that adds or updates a module runs `make notices` and commits `THIRD_PARTY_NOTICES` in the same change. Never edit that file or the allow list to make the check pass.
- eBPF programs, when they come, live in their own folder under GPL-2.0, with the licence file beside them. Everything else is AGPL-3.0 (see `LICENSE`).
- The free command line stores no credential and no secret. Paid code never enters this repository.
- Do not weaken a test, a gate or a policy to make a change pass.
- Do not change repository settings, CI permissions or release files unless the task says so.
- Public repository: no private details, personal data or internal paths in code, commits or pull request text.
- Commit author is the repository owner's configured identity. Stage files by path.
- Plain words. Names of files and folders follow their neighbours.

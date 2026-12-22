# AGENTS.md

Rules for AI coding agents working in this repository.

## Build and check

- Go module `github.com/sgnd/zoyya`. Entry points `cmd/zoyya` (the command line) and `cmd/zoyyad` (the daemon).
- `make gate` runs the gofmt check, `go vet`, `go test -race`, the build, and the notices and licence check. Run it before you say a change is ready.
- `make ebpf` builds the eBPF objects from `bpf/` with the pinned clang. The objects are committed, so the gate needs no clang; CI builds them again and fails on any difference. The privileged sensor tests run in CI only, with `-v` so a skip shows: on the runner's kernel (`go test -tags privileged -exec sudo`), where the tests of the kernel features listed in `ZOYYA_REQUIRE_FEATURES` must run, not skip, and on each kernel of the matrix in a VM that vimto boots (job `kernel-matrix`, setup in `.vimto.toml`). Both are thrown away after the job, so there a test may attach to the root cgroup (`ZOYYA_SENSOR_TEST_ROOT_CGROUP`); every other test attaches only to a cgroup made for it, and none attaches to the root cgroup of a machine that is kept.

## Layout

| Folder | Holds |
|---|---|
| `cmd/zoyya` | The command line entry point |
| `cmd/zoyyad` | The daemon entry point: service wiring only |
| `internal/cli` | The command table, flags, help, word resolution, the built-in `version` and `schema`, and the commands that ask the daemon over the socket (`status`, `doctor`, `config show`, `config get`, `config set`) |
| `internal/tier` | The tier of each command, the cases that need more, the person rows and the admin need, keyed by noun, area and verb. It imports no package of zoyya and no platform package, so the daemon can use it |
| `internal/caller` | Who runs a command: a person, an AI agent, a script, or unknown when the look at the processes above did not finish. A terminal alone never makes a person, and neither does unknown |
| `internal/out` | The JSON envelope, the exit codes and the error code catalog |
| `internal/` | Packages that are not public. A package with no platform code (the rule engine) never imports a platform package |
| `internal/rules` | The rule engine: `rules.toml` parse and write, validation, matching, precedence, expiry. No platform code, no cgo |
| `internal/config` | The config store of the daemon: `rules.toml` and `config.toml`, the trust check (owner, mode, no link, size, the guard of the rule engine), the atomic write, reload into whole generations, last good copies, hand edits that loosen held until `zoyya import`, the audit row of each change no command makes (hand edit, block-all rollback, managed policy) written before it applies, the plan of one `config set`, and the seam of the managed tier. A change not known to tighten is held: a new setting key, rule action or mode waits for the person until its direction is stated. Platform code only in build-tagged files; other systems answer `PLATFORM_UNSUPPORTED` |
| `internal/store` | The SQLite log of the daemon (`modernc.org/sqlite`, pure Go, no cgo): connections, waiting questions and the audit. The audit is append-only with a hash chain that `Check` walks; `Change` records a change before it is applied and refuses it when it cannot be recorded. The folder `0700` and the files `0600`, made through an open descriptor; the folders above follow `internal/trust`. Connection rows go through a bounded queue that drops and counts; audit rows are never dropped; retention never prunes the audit under one year or for size. Platform code only in build-tagged files; other systems answer `PLATFORM_UNSUPPORTED` |
| `internal/trust` | The one rule for a folder above a path only root may change: every check of such a folder uses it. No platform code |
| `internal/daemon` | The daemon core: caller identity, tier checks, the handlers, and the observer that writes each connection's row with its host name, whose rows wait for a confirming lookup in a table it settles off the sensor's path. The account comes from the kernel, never from a request; the caller kind comes from `internal/caller`, and an unknown caller is stopped like an agent. A plain handler is read tier; a command above read tier is a change command with an evaluator, whose tier for each call must be one its row in `internal/tier` names, and a call that loosens needs the person check |
| `internal/daemon/api` | The socket's wire format: one JSON request per line, answered by the `internal/out` envelope plus the request id. No platform code |
| `internal/daemon/transport` | The local socket, its folder and the peer's identity from the kernel, per system (build tags). Modes are set as a file is made or through an open descriptor, never by path. Other systems answer `PLATFORM_UNSUPPORTED` |
| `internal/sensor` | The seam to the platform sensor: the `Sensor` and `Sink` interfaces, the event of one connect or send with the host names DNS answers gave for its address, what the kernel holds of one socket (`Socket`), the proof of a program's path (the kernel's exec record, PID with its start time, the file the kernel ran, the path looked up again in pid 1's mount namespace, and the cache of paths kept for a file replaced while it runs, keyed by device, inode, size and birth time), the lineage of who started whom (keyed by PID and start time, bounded, `ParentsKnown`), and a fake. No platform code |
| `internal/sensor/linux` | The Linux sensor: loads the eBPF objects (embedded from `objects/`), probes the kernel per program type, hook and helper, attaches the connect, send, socket and DNS programs to the cgroup tree as cgroup links only (never the old attach, whose programs outlive the process) and the process programs to the scheduler's raw tracepoints, writes the exec map for the processes already running and sweeps it every hour, reads the ring and counts the records a full ring lost, reads the sock map (each socket's namespace and last connect, with the check for an exec since that connect), runs the UDP socket iterator (loaded on its own, after the other programs) for the kernel's sockets no hook saw, loads the DNS programs on their own too (a kernel that refuses them leaves the sensor running without host names), reads the DNS ring before each connect and when the connect ring is idle, with the host network namespace and the configured resolvers, into `internal/names`, and hashes proven executables off the decision path, within the bounds of file system, size and time. This step only observes: every program on the cgroup tree returns 1 (allow) |
| `internal/names` | Host names from DNS answers only: the parser (`golang.org/x/net/dns/dnsmessage`, capped and fuzzed), the queries that wait for their answer, the evidence checks (host network namespace, configured resolver, matching query on the same socket), the two maps (each process's own name, eight names per address machine-wide), the pool of lookups that confirm a name (8 at once, 4 per process per second, one per name, failures kept 60 s or 5 s), and `Decide`, by which a name tightens at once but allows only once confirmed. No platform code |
| `bpf` | The eBPF C sources, GPL-2.0-only, with the licence file and an SPDX line in each file. Written from the kernel's documented interfaces; no kernel header, no copied code |
| `tools/notices` | The licence check and `THIRD_PARTY_NOTICES`: the modules linked into `zoyya` and `zoyyad` per system, their licence texts, the allow list. A development tool, not part of zoyya; it reads the module cache and starts no process but `go list` |

## Commands

- The command table is `internal/cli/table.go`; the tier of each command is `internal/tier/rows.go`; the flags are in `internal/cli/flags.go`. The fields of a rule, which `rule create` and `rule edit` take as flags, are in `internal/tier/rows.go`, because the person row of `rule edit` is built from them. Add a command by adding its row, its tier and its flags in the same change: a test fails for a command without a tier, a flag outside the dictionary, or an example that does not parse.
- Use only the verbs the table has (a closed list of 26). A new top name needs the owner's yes.
- Error codes are in `internal/out/codes.go`: one code, one meaning, one exit code.
- The docs test fails when a Markdown file names a command that is not in the table, or names a synonym instead of the official word.

## Rules

- One small change per pull request. Tests first.
- No legacy code: when you rename a command or flag, update every caller, doc and test in the same change. No aliases, no shims.
- zoyya is written from its own feature list. Never copy code from LuLu (GPL-3.0), Little Snitch (closed) or any project under another licence.
- Only code under a licence on the allow list in `tools/notices/allow.go` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, and public domain for the SQLite source) may be linked as a library.
- A change that adds or updates a module runs `make notices` and commits `THIRD_PARTY_NOTICES` in the same change. Never edit that file or the allow list to make the check pass.
- eBPF programs live in `bpf/` under GPL-2.0-only, with the licence file beside them and an SPDX line in each file. Every program has one exit, as the last instruction: no early return, also in an inlined function, since clang may lay one out after the exit. Until the sensor enforces rules, a program on the cgroup tree returns 1 (allow), and a process program and the iterator return 0, which the kernel ignores. A kernel type that may be missing (btrfs's, MPTCP's) is read only behind a CO-RE existence check, so the object loads without it. Everything else is AGPL-3.0 (see `LICENSE`).
- The free command line stores no credential and no secret. Paid code never enters this repository.
- Do not weaken a test, a gate or a policy to make a change pass.
- Do not change repository settings, CI permissions or release files unless the task says so.
- Public repository: no private details, personal data or internal paths in code, commits or pull request text.
- Commit author is the repository owner's configured identity. Stage files by path.
- Plain words. Names of files and folders follow their neighbours.

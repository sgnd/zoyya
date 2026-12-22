# zoyya

A per-program firewall and network monitor from the command line. Open source, for your own Mac, Linux or Windows machine, for people and AI agents.

> **Status: design stage.** The command table and the first part of the daemon are in place, and no firewall command is built yet. The planned work is in the [issues](https://github.com/sgnd/zoyya/issues).

## What it will do

zoyya shows which program talks to which host, and lets you allow, deny or ask for each one. It is for a person's own devices, not for a fleet.

- Rules per program, host, port and protocol, in one `rules.toml` file.
- Every connection is visible; unknown ones wait for your answer.
- The same commands for a person and for an AI agent, with a stable JSON output.

## Commands

A command is `zoyya NOUN [AREA] VERB [NAME] [flags]`, and a built-in is `zoyya VERB`, apart from the settings, which take a verb after `config` (`zoyya config get mode`). The command table has 66 commands under 18 top names. Only `zoyya version`, `zoyya schema`, `zoyya status`, `zoyya doctor`, `zoyya config show`, `zoyya config get` and `zoyya config set` run today; the last five talk to `zoyyad` over its local socket and answer `SERVICE_UNREACHABLE` (exit 4) when it does not answer. Every other command answers `NOT_BUILT` (exit 1) until its work lands. `zoyya schema` lists every command with its flags, safety tier, admin need and release.

| Group | Names |
|---|---|
| Built-in | `status` `config` `run` `export` `import` `update` `version` `schema` |
| zoyya's own | `service` `connection` `request` `rule` `profile` `hostlist` `dns` |
| About zoyya | `agent` `audit` `doctor` |

- Ask any level for its next words with `--help`, for example `zoyya rule --help`. `zoyya --help` starts with five commands in order of first use.
- The output is plain text at a terminal and one JSON envelope when piped. `-o json` or `-o text` decides either way.
- Plain synonyms: `ls` for `list`, `rm` for `remove`, and the plurals of five nouns: `rules`, `profiles`, `connections`, `requests`, `hostlists`.
- The tier table marks what an AI agent may do: read, and tighten (create a deny rule). It marks every command that loosens as person-only: no flag opens it for an agent. The command line checks no tier itself: `zoyya config set` goes to `zoyyad`, which checks the tier of each call, and every other command above read tier answers `NOT_BUILT` until it does the same.
- `zoyya status` says the mode and what happens to connections when `zoyyad` stops, the profile, the rules in force, what `zoyyad` made of each config file (parts held, with the command that applies them, and problems), the state of the log with its last row, and who `zoyyad` takes the caller for. `zoyya doctor` checks the socket folder, the daemon, the state folder, both config files, the audit chain and the last good copies, gives a fix for each fault and lists what the sensor found on Linux (on macOS, that the platform sensor is not installed yet); when `zoyyad` does not answer it says so and gives the checks it could make alone. `zoyya config set KEY` with no value prints the values the setting takes.

## Daemon

`zoyyad` is the one process that will decide, enforce and record. Today it opens its log, loads its config store, listens on a local socket (`/run/zoyya/zoyyad.sock` on Linux, `/var/run/zoyya/zoyyad.sock` on macOS) and answers `status`, `doctor`, `config show`, `config get`, `config set`, `audit list` and `audit check`. On other systems it stops with `PLATFORM_UNSUPPORTED`.

On Linux `zoyyad` also runs the sensor: eBPF programs on the cgroup tree see each outgoing connect over TCP and UDP, IPv4 and IPv6, and each UDP send with an address on a socket that is not connected (DNS, for one), and `zoyyad` writes a log row with the account, the program, its parents, the address, the port and the protocol. A send on a connected UDP socket runs no hook in the kernel, so it has no row of its own: the kernel keeps, for each TCP and UDP socket from its creation to its close, its network namespace and the last connect made on it, with no time limit, and the program of that connect stays the socket's owner while that process runs it. A process that ran exec after it connected the socket makes the owner `unknown, ran exec since it connected (<name>)`, as in `bash -c 'x 3<>/dev/udp/host/port'`, where the program after the exec sends on a socket the shell connected. That table holds 65,536 sockets and drops the one used least recently. It blocks nothing yet: every program on the cgroup tree returns "allow", and stopping `zoyyad` changes nothing on the network. A program's path is shown as proven only when the file the kernel ran is the file at that path on the host; otherwise the row says `not on the host: <path>` or `unknown (<name>)`. The row of a proven program also has the SHA-256 of its file, hashed by two workers off the path of the decision and kept in a cache of 65,536 files, keyed by the file and its size, modification and change times. The first rows of a program have no hash until its file is hashed, and some files never get one: a file on a file system other than ext4, xfs, btrfs, f2fs, squashfs, overlayfs or tmpfs (FUSE and network file systems can give a reader other bytes than the kernel ran) and a file over 256 MiB. A file whose reading takes over 10 seconds gets no hash for 10 minutes, then is read again. Programs on the scheduler's tracepoints record, for each process, the file it ran at its last exec, and a fork hands that record to the child. A process whose executable is no longer that file shows as `unknown, executable changed (<name>)`: `prctl(PR_SET_MM_MAP)` with `exe_fd` lets a process point its executable at another file without an exec. A process with no record shows as `unknown, no exec record (<name>)`. The record table holds 131,072 processes and one user ID at most a quarter of it; `zoyya doctor` counts the processes left without a record and names the last user ID past its share. The share is per user ID on the host, so an account with a range of subordinate user IDs (as rootless containers use) can still fill the table, and every new process is then unknown until those processes end. At start `zoyyad` writes a record for each running process from `/proc`, which proves only what the process ran at that moment, and every hour it removes the records of processes that ended. A process whose executable is on btrfs or overlayfs gets no record at start, because `stat` may name another file there than the kernel does, and neither does a child that a running process forks while `zoyyad` writes those records: both show as `unknown, no exec record (<name>)` until they run exec. The parents come from the same records: each parent is proven like the program, from the file it ran at its exec, so a fake parent shown from another mount namespace has no path. The row lists the parents, the nearest first, and ends in `unknown` when the chain is not whole: a process that ran before `zoyyad` started, or one the sensor's table of 65,536 processes dropped. When an exec or fork record was lost, every parent held then shows as unknown until its next exec, since any of them may have run the exec whose record was lost. The sensor needs Linux 5.9 or later (the hook at a socket's close came in 5.9) with kernel BTF, cgroup v2 and cgroup links (`bpf_link`), and `zoyya doctor` names what is missing, down to each hook, program type and helper; without cgroup links it attaches nothing, because programs attached the old way would outlive `zoyyad`. It is tested on Linux 5.15, 6.1, 6.6, 6.12 and 6.18. When connects and sends come faster than `zoyyad` reads them, the kernel's ring fills and the ones past its room get no log row; the connect or send itself goes on, and `zoyya doctor` shows how many were lost since `zoyyad` started, and how many exec and fork records. A send gets a row only while the ring is at most half full: the other half is kept for connects, execs and forks, so a server that answers each datagram with an address cannot push out the records the parents are proven from. `zoyya doctor` shows how many sends were left out that way, as information, not a fault: it is the guard at work, and a busy UDP server would otherwise never look healthy. On btrfs no program is proven yet, so every program there shows as `unknown (<name>)`; `zoyya doctor` shows that line as `not installed`, a part that comes later, not a fault, and a later release fixes it.

- The socket's folder belongs to root and only root may write it: `zoyyad` makes it with mode `0755`, or uses a folder already there when it has mode `0755`. It refuses a folder already there with any other mode, one of another account and one other accounts can write, and changes none of them. Every folder above it belongs to root and is not writable by other accounts, unless it is sticky (as `/tmp` is). Write by its group is accepted only when the folder is sticky or has a system group: `wheel` or `daemon` on macOS (macOS ships `/var/run` as `root:daemon`, mode `0775`), `root` on Linux. On a stock system root is the only member of those groups; on macOS the account `daemon` has the group `daemon` as its primary group. Otherwise `zoyyad` does not start and `zoyya` does not connect.
- It reads the caller's account and process from the kernel, never from the request. A request can mark its caller as an AI agent; it cannot say it is a person or an admin.
- It checks the tier of each request itself, from the caller it reads and the tier table. It runs read-tier commands and `config set`, and refuses every other request above read tier. `config set` is change tier and needs admin rights; a change not known to tighten is person tier. A person-tier request stops at once when `zoyyad` cannot rule out an AI agent as the caller, which today is every caller, because the look at the caller's processes is not wired yet; with no person check built either, such a change answers `NEEDS_PERSON` with the command a person runs. `mode block-all` answers `NOT_BUILT`: its 60-second rollback runs only for a hand edit. `--dry-run` says what the change would do and what it would need, and changes nothing.
- A change is judged again right before it is written, and refused with `RULE_CHANGED` when the file or the managed policy moved since a person confirmed it, or when it now needs more than it was given. Its audit row is written and on disk first; a change that cannot be recorded is refused and nothing is written.
- The config store holds `rules.toml` and `config.toml` in `/etc/zoyya`, and a last good copy of each in the folder `last-good` of its state folder, `/var/lib/zoyya/last-good` on Linux or `/var/db/zoyya/last-good` on macOS, readable by root only. It reads a file only when root owns it and its folders and no other account can write them, with the folders above held to the same rule as the socket's. It reads the files again when they change and on `SIGHUP`.
- A hand edit applies only the parts known to tighten, for example a deny rule added, an allow rule removed, a stricter mode, an `allow-*` switch turned off or a longer retention. Every other part is held for a person, who applies it with `zoyya import` once that command is built. An edit that fails its checks changes nothing. At a start the edit is judged against the last good copy; when that copy is there and cannot be used, against the strictest settings: mode `silent-deny`, no allow rule, every `allow-*`, `agent-read` and `show-other-users` switch off. A missing copy counts as one that cannot be used once the log shows that `zoyyad` ran before; only a first start, with no copy and no log yet, applies the file as it is.
- A change of what is in force that no command makes gets its audit row before it applies: a hand edit (`who` is `file`), the rollback of an unconfirmed `block-all` and a managed policy (`who` is `daemon`). When the row cannot be written, a change that tightens applies anyway and its file shows "in force without its audit row" in `status` and `config show`; one that loosens does not apply, and its file says why. The rollback and a managed policy are tried again at the next look; of a hand edit, the parts that tighten apply and the rest are held for `zoyya import`.
- The log is a SQLite database, `zoyya.db` in the state folder, readable by root only. Its audit is a hash chain: `audit check` names the first row that was changed, removed or moved, put in the middle, or cut off the end, a row with a value its field cannot hold, and rows removed from the start that no prune row names; `zoyyad` runs the same check at start, and `audit list` shows the newest rows, to root every account's and to any other account its own. The chain has no key. It finds a careless edit of the file or a damaged disk; an account that may write the database, which only root may, can add rows with correct hashes, cut the last rows or rewrite the whole file without `audit check` seeing it. A copy of the chain's end outside the database, which would show that, is not wired yet. A log that does not open, or whose last rows were cut off, does not stop `zoyyad`: `status` and `doctor` say why, the two audit commands answer `AUDIT_INVALID` or `LOG_FAILED`, and `config set` changes nothing.
- It is not installed as a service yet. The command line connects to its socket only when the socket and its folder belong to root and no other account can write the folder, and the process at the other end runs as root.

## Build

```
make gate
```

Needs Go (see `go.mod`). `make gate` builds the command line; `go build ./cmd/zoyyad` builds the daemon.

## License

zoyya is free and open source under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You can use it
for any purpose, at home or at work. If you change zoyya and give it to
others, or let them use it over a network, you must share the source code
of your version under the same license.

Want to build zoyya into a closed-source product, or does your company
not allow AGPL software? A [commercial license](COMMERCIAL_LICENSE.md) is
available. Contributors sign a short
[Contributor License Agreement](CLA.md) once.

The kernel (eBPF) programs in `bpf/` are under the GPL-2.0-only, with the
licence file beside them and a [permission](bpf/LINKING.md) to ship them
inside zoyya.

© Sugeng Agung Suganda

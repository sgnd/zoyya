# zoyya

A per-program firewall and network monitor from the command line. Open source, for your own Mac, Linux or Windows machine, for people and AI agents.

> **Status: design stage.** The command table and the first part of the daemon are in place, and no firewall command is built yet. The planned work is in the [issues](https://github.com/sgnd/zoyya/issues).

## What it will do

zoyya shows which program talks to which host, and lets you allow, deny or ask for each one. It is for a person's own devices, not for a fleet.

- Rules per program, host, port and protocol, in one `rules.toml` file.
- Every connection is visible; unknown ones wait for your answer.
- The same commands for a person and for an AI agent, with a stable JSON output.

## Commands

A command is `zoyya NOUN [AREA] VERB [NAME] [flags]`, and a built-in is `zoyya VERB`, apart from the settings, which take a verb after `config` (`zoyya config get mode`). The command table has 66 commands under 18 top names. Only `zoyya version` and `zoyya schema` run today. Every other command answers `NOT_BUILT` (exit 1) until its work lands. `zoyya schema` lists every command with its flags, safety tier, admin need and release.

| Group | Names |
|---|---|
| Built-in | `status` `config` `run` `export` `import` `update` `version` `schema` |
| zoyya's own | `service` `connection` `request` `rule` `profile` `hostlist` `dns` |
| About zoyya | `agent` `audit` `doctor` |

- Ask any level for its next words with `--help`, for example `zoyya rule --help`. `zoyya --help` starts with five commands in order of first use.
- The output is plain text at a terminal and one JSON envelope when piped. `-o json` or `-o text` decides either way.
- Plain synonyms: `ls` for `list`, `rm` for `remove`, and the plurals of five nouns: `rules`, `profiles`, `connections`, `requests`, `hostlists`.
- The tier table marks what an AI agent may do: read, and tighten (create a deny rule). It marks every command that loosens as person-only: no flag opens it for an agent. The command line does not check a tier yet, so until that check lands every command above read tier answers `NOT_BUILT` there.

## Daemon

`zoyyad` is the one process that will decide, enforce and record. Today it opens its log, loads its config store, listens on a local socket (`/run/zoyya/zoyyad.sock` on Linux, `/var/run/zoyya/zoyyad.sock` on macOS) and answers `status`, `config show`, `audit list` and `audit check`. On other systems it stops with `PLATFORM_UNSUPPORTED`.

- The socket's folder belongs to root and only root may write it: `zoyyad` makes it with mode `0755`, or uses a folder already there when it has mode `0755`. It refuses a folder already there with any other mode, one of another account and one other accounts can write, and changes none of them. Every folder above it belongs to root and is not writable by other accounts, unless it is sticky (as `/tmp` is). Write by its group is accepted only when the folder is sticky or has a system group: `wheel` or `daemon` on macOS (macOS ships `/var/run` as `root:daemon`, mode `0775`), `root` on Linux. On a stock system root is the only member of those groups; on macOS the account `daemon` has the group `daemon` as its primary group. Otherwise `zoyyad` does not start and `zoyya` does not connect.
- It reads the caller's account and process from the kernel, never from the request. A request can mark its caller as an AI agent; it cannot say it is a person or an admin.
- It checks the tier of each request itself and runs read-tier commands only. It refuses every request above read tier, and stops a person-tier request at once when it cannot rule out an AI agent as the caller.
- The config store holds `rules.toml` and `config.toml` in `/etc/zoyya`, and a last good copy of each in the folder `last-good` of its state folder, `/var/lib/zoyya/last-good` on Linux or `/var/db/zoyya/last-good` on macOS, readable by root only. It reads a file only when root owns it and its folders and no other account can write them, with the folders above held to the same rule as the socket's. It reads the files again when they change and on `SIGHUP`.
- A hand edit applies only the parts known to tighten, for example a deny rule added, an allow rule removed, a stricter mode, an `allow-*` switch turned off or a longer retention. Every other part is held for a person, who applies it with `zoyya import` once that command is built. An edit that fails its checks changes nothing. At a start the edit is judged against the last good copy; when that copy is there and cannot be used, against the strictest settings: mode `silent-deny`, no allow rule, every `allow-*`, `agent-read` and `show-other-users` switch off. A missing copy counts as one that cannot be used once the log shows that `zoyyad` ran before; only a first start, with no copy and no log yet, applies the file as it is.
- A change of what is in force that no command makes gets its audit row before it applies: a hand edit (`who` is `file`), the rollback of an unconfirmed `block-all` and a managed policy (`who` is `daemon`). When the row cannot be written, a change that tightens applies anyway and its file shows "in force without its audit row" in `config show`; one that loosens does not apply, and its file says why. The rollback and a managed policy are tried again at the next look; of a hand edit, the parts that tighten apply and the rest are held for `zoyya import`.
- The log is a SQLite database, `zoyya.db` in the state folder, readable by root only. Its audit is a hash chain: `audit check` names the first row that was changed, removed or moved, put in the middle, or cut off the end, a row with a value its field cannot hold, and rows removed from the start that no prune row names; `zoyyad` runs the same check at start, and `audit list` shows the newest rows, to root every account's and to any other account its own. The chain has no key. It finds a careless edit of the file or a damaged disk; an account that may write the database, which only root may, can add rows with correct hashes, cut the last rows or rewrite the whole file without `audit check` seeing it. A copy of the chain's end outside the database, which would show that, is not wired yet. A log that does not open, or whose last rows were cut off, does not stop `zoyyad`: `status` says why, and the two audit commands answer `AUDIT_INVALID` or `LOG_FAILED`. No command changes anything through `zoyyad` yet; when one does, its audit row is written before the change applies, and a change that cannot be recorded is refused.
- It is not installed as a service yet, and the command line does not call it yet.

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

Kernel (eBPF) programs, when they come, will be GPL-2.0 in their own folder.

© Sugeng Agung Suganda

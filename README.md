# zoyya

A per-program firewall and network monitor from the command line. Open source, for your own Mac, Linux or Windows machine, for people and AI agents.

> **Status: design stage.** The command table is in place and no firewall command is built yet. The planned work is in the [issues](https://github.com/sgnd/zoyya/issues).

## What it will do

zoyya shows which program talks to which host, and lets you allow, deny or ask for each one. It is for a person's own devices, not for a fleet.

- Rules per program, host, port and protocol, in one `rules.toml` file.
- Every connection is visible; unknown ones wait for your answer.
- The same commands for a person and for an AI agent, with a stable JSON output.

## Commands

A command is `zoyya NOUN [AREA] VERB [NAME] [flags]`, and a built-in is `zoyya VERB`. The command table has 66 commands under 18 top names. Only `zoyya version`, `zoyya schema`, `zoyya status`, `zoyya doctor`, `zoyya config show`, `zoyya config get` and `zoyya config set` run today; the last five talk to `zoyyad` over its local socket and answer `SERVICE_UNREACHABLE` (exit 4) when it does not answer. Every other command answers `NOT_BUILT` (exit 1) until its work lands. `zoyya schema` lists every command with its flags, safety tier, admin need and release.

| Group | Names |
|---|---|
| Built-in | `status` `config` `run` `export` `import` `update` `version` `schema` |
| zoyya's own | `service` `connection` `request` `rule` `profile` `hostlist` `dns` |
| About zoyya | `agent` `audit` `doctor` |

- Ask any level for its next words with `--help`, for example `zoyya rule --help`. `zoyya --help` starts with five commands in order of first use.
- The output is plain text at a terminal and one JSON envelope when piped. `-o json` or `-o text` decides either way.
- Plain synonyms: `ls` for `list`, `rm` for `remove`, and the plural of a noun such as `rules`.
- An agent may read and may tighten (create a deny rule). A command that loosens is for a person: an agent gets `NEEDS_PERSON` and the command to run.

## Build

```
make gate
```

Needs Go (see `go.mod`).

## Licence

AGPL-3.0, see `LICENSE`. A commercial licence is available from PT Efolusi Dunia Teknologi, see `COMMERCIAL-LICENSE.md`. Kernel (eBPF) programs, when they come, will be GPL-2.0 in their own folder.

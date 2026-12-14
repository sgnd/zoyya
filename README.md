# zoyya

A per-program firewall and network monitor from the command line. Open source, for your own Mac, Linux or Windows machine, for people and AI agents.

> **Status: design stage.** The repository has a Go module and a gate, and no working command yet. The planned work is in the [issues](https://github.com/sgnd/zoyya/issues).

## What it will do

zoyya shows which program talks to which host, and lets you allow, deny or ask for each one. It is for a person's own devices, not for a fleet.

- Rules per program, host, port and protocol, in one `rules.toml` file.
- Every connection is visible; unknown ones wait for your answer.
- The same commands for a person and for an AI agent, with a stable JSON output.

## Build

```
make gate
```

Needs Go (see `go.mod`).

## Licence

AGPL-3.0, see `LICENSE`. A commercial licence is available from PT Efolusi Dunia Teknologi, see `COMMERCIAL-LICENSE.md`. Kernel (eBPF) programs, when they come, will be GPL-2.0 in their own folder.

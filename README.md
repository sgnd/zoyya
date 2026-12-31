# Zoyya

A per-program firewall and network monitor from the command line, for people and AI agents, on your own computer. Open source. Linux today; macOS and Windows: the command line only, their sensor Coming soon.

Site: [zoyya.efolusi.com](https://zoyya.efolusi.com) · Docs: [zoyya.efolusi.com/docs](https://zoyya.efolusi.com/docs) · [Changelog](CHANGELOG.md) · [Issues](https://github.com/sgnd/zoyya/issues) · Licence: [AGPL-3.0](#license)

> **Linux.** `zoyyad` sees and records each outgoing connection with the program that made it, and blocks it by your rules and the mode: `silent-allow`, `silent-deny` or `block-all`. The mode that asks and the sensor on macOS and Windows are Coming soon.

## Quick start

On Debian or Ubuntu, amd64 (other systems and checks: [Install on Linux](#install-on-linux)):

```
gh release download --repo sgnd/zoyya --pattern '*_amd64.deb' --pattern SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./zoyya_*_amd64.deb
sudo zoyya service install
zoyya connection list --group program
```

`gh release download` with no tag fetches the newest release. The last line counts the connections `zoyyad` has recorded, per program, the largest first.

## What it does

Zoyya shows which program talks to which host. It is for a person's own devices, not for a fleet.

- Records each outgoing TCP and UDP connection with the account, the program, its parents and the SHA-256 of its file, and the host name from DNS.
- Lists, filters, groups and follows connections with `zoyya connection list`.
- Keeps rules per program, host, port and protocol in one `rules.toml` file, made and changed with `sudo zoyya rule create`, `rule edit` and `rule remove`; a connection a rule denied names that rule and the command that undoes it.
- Blocks what no rule allows in the strict modes, `silent-deny` and `block-all`, and keeps them closed while `zoyyad` is gone (see [Modes](#modes)).
- Exports the rules to a file and imports them again, also from Little Snitch and LuLu files, with `zoyya export` and `zoyya import`.
- Keeps a hash-chained record of every change, read with `zoyya audit list` and checked with `zoyya audit check`.
- Prunes its log by the `retention` setting and a 1 GiB cap.
- Asks for a person's yes, through polkit or a typed code, before a change that loosens or stops it.
- Gives a person and an AI agent the same commands, with a stable JSON output, and an agent skill, [`skills/zoyya/SKILL.md`](skills/zoyya/SKILL.md), that tells an agent what it may do; `zoyya agent skill install` puts it in your agent's skill folder (see [The agent skill](#the-agent-skill)).

Coming soon: the mode that asks, questions for unknown connections, `zoyya run`, the macOS sensor and the Windows sensor.

## Platforms

| System | What runs | How to get it |
|---|---|---|
| Linux, amd64 and arm64 | Everything on this page: the sensor, blocking, the `service` commands | Release packages and archives ([Install on Linux](#install-on-linux)), also [with mise](#with-mise) |
| macOS, Apple silicon and Intel | The command line only: `zoyya` and `zoyyad` build, and their tests run on macOS in CI (the config, the rules, the record of changes, the socket and its caller check). `zoyyad` has no service yet: it is started by hand, as root, since its folders are `/etc/zoyya` and `/var/db/zoyya`. The sensor is Coming soon, so `zoyyad` sees, records and blocks no connection there, `zoyya doctor` says so, and `zoyya service install` answers `PLATFORM_UNSUPPORTED` | Build from source ([Build](#build)); no release archive yet |
| Windows, amd64 and arm64 | The command line only: `zoyya` builds for amd64 and arm64 in CI. The sensor is Coming soon: `zoyya doctor` says so | Build from source ([Build](#build)); no release archive yet |

## Commands

A command is `zoyya NOUN [AREA] VERB [NAME] [flags]`, and a built-in is `zoyya VERB`, apart from the settings, which take a verb after `config` (`zoyya config get mode`).

Only `zoyya version`, `zoyya schema`, `zoyya status`, `zoyya doctor`, `zoyya config show`, `zoyya config get`, `zoyya config set`, `zoyya service install`, `zoyya service uninstall`, `zoyya service start`, `zoyya service stop`, `zoyya service read`, `zoyya service management add`, `zoyya service management remove`, `zoyya service management show`, `zoyya service management status`, `zoyya service management update`, `zoyya service management check`, `zoyya connection list`, `zoyya connection show`, `zoyya connection traffic list`, `zoyya audit list`, `zoyya audit check`, `zoyya rule create`, `zoyya rule edit`, `zoyya rule list`, `zoyya rule show`, `zoyya rule remove`, `zoyya rule check`, `zoyya export`, `zoyya import`, `zoyya agent skill install` and `zoyya agent skill uninstall` run today; `status`, `doctor`, `config show`, `config get`, `config set`, `service stop`, `service uninstall`, the `service management` commands, `connection list`, `connection show`, `connection traffic list`, `audit list`, `audit check`, the `rule` commands, `export` and `import` talk to `zoyyad` over its local socket and answer `SERVICE_UNREACHABLE` (exit 4) when it does not answer.

Every other command answers `NOT_BUILT` (exit 1) until its work lands. One that only a person may run, such as `zoyya request allow`, answers `NEEDS_PERSON` (exit 6) first to an AI agent, and to a caller Zoyya cannot tell from one.

`zoyya schema -o json` is the catalogue of the command line: every command with its usage, help, flags, examples, safety tier, admin need and release, the global flags, the JSON envelope, and every exit and error code. It is made from the code, and the site docs are made from it.

| Group | Names |
|---|---|
| Built-in | `status` `config` `run` `export` `import` `update` `version` `schema` |
| Zoyya's own | `service` `connection` `request` `rule` `profile` `hostlist` `dns` |
| About Zoyya | `agent` `audit` `doctor` |

- `zoyya` alone, typed by a person at a terminal, opens a short menu in plain words: the state of Zoyya, the install, the connections, the checks and every command. Each choice shows the command under it, prints it again in full and then runs it, so the next time you can type it yourself. Pick with the arrow keys or a number, then Enter; q, Esc or Ctrl-C leave without running anything. The first choice only looks (`zoyya status`), and the install is marked as needing admin rights. Keys typed or pasted before the menu shows are dropped, so a pasted line cannot pick a choice. An AI agent, a pipe or `-o` gets `zoyya status` instead; a terminal where Zoyya cannot tell a person from a script gets `zoyya --help`. A terminal that refuses single keys gets the menu with a number and Enter instead.
- Ask any level for its next words with `--help`, for example `zoyya rule --help`. The help of a command says what it does, what its words mean, its safety tier, its flags and examples. A flag is given once: a flag that takes a list takes its values with commas between them, such as `--admin-key main.pub,backup.pub`. `zoyya --help` starts with five commands in order of first use, each of them built, with `sudo` in front of the one that needs admin rights.
- The output is plain text at a terminal and one JSON envelope when piped. `-o json` or `-o text` decides either way.
- Plain synonyms: `ls` for `list`, `rm` for `remove`, and the plurals of five nouns: `rules`, `profiles`, `connections`, `requests`, `hostlists`.
- The tier table marks what an AI agent may do: read, and tighten (create a deny rule). It marks every command that loosens as person-only: no flag opens it for an agent. The command line checks no tier itself: `zoyya config set`, `zoyya rule create`, `zoyya rule edit`, `zoyya rule remove` and `zoyya import` go to `zoyyad`, which checks the tier of each call, and so do `zoyya service stop`, `zoyya service uninstall` and the `service management` commands that change something. `zoyya service install` and `zoyya service start` need admin rights only, which the system checks. `zoyya agent skill install` and `zoyya agent skill uninstall` change only Zoyya's own skill files in your home folder, so they need neither. The other commands above read tier are not built yet.
- `zoyyad` takes 20 calls a second from one account, in bursts of up to 40, over at most 8 open connections; a call past that answers `SERVICE_DENIED` and changes nothing. `zoyya schema` states these numbers in `request_limit`, so an app or an agent can pace its calls.
- A command that needs admin rights and was run without them answers `ADMIN_REQUIRED` with the whole command line again, `sudo` in front and each word quoted for a shell, ready to paste.
- `zoyya status` says whether `zoyyad` runs (`degraded` while its queue ended in a strict mode and the network is held closed until it runs again), the mode in force and what happens to connections when `zoyyad` stops (see [Modes](#modes); a mode the config files name that is not built yet, `ask`, is shown on its own line as Coming soon, and `silent-allow` is in force meanwhile), the profile, the rules in force, what `zoyyad` made of each config file (parts held, with the command that applies them, and problems), the state of the log with its last row, how many accounts may lack host names after a DNS loss, and why, and who `zoyyad` takes the caller for.

  `zoyya doctor` checks the socket folder, the daemon, the state folder, both config files, the audit chain, the last good copies and the temporary files an interrupted write left, gives a fix for each fault, lists what the sensor found on Linux and says whether the country database is installed; when `zoyyad` does not answer it says so and gives the checks it could make alone. `zoyya config set KEY` with no value prints the values the setting takes. A new install runs the mode `silent-allow`: it records every connection and blocks only what a deny or ask rule names.

### The agent skill

The skill teaches an AI agent which commands exist, what it may do and when to stop and ask you. It is the file [`skills/zoyya/SKILL.md`](skills/zoyya/SKILL.md), in the open [Agent Skills format](https://agentskills.io/specification), and it is inside the `zoyya` program too.

```
zoyya agent skill install
zoyya agent skill install claude --dry-run
zoyya agent skill uninstall
```

- Install writes `~/.claude/skills/zoyya/SKILL.md` for Claude Code (`claude`) and `~/.agents/skills/zoyya/SKILL.md` for Codex, Cursor and Gemini CLI (`codex`, `cursor`, `gemini`, one shared file). With no name it writes both. Restart the agent afterwards, and run it again after an update of Zoyya.
- Run it as yourself, without `sudo`: it uses your own home folder and refuses one of another account. An AI agent may run it too.
- It ends the file with a line that holds a hash of the text. A file without that line, or changed since, is not Zoyya's: install answers `SKILL_EXISTS` and writes nothing, in the other folder too, and uninstall leaves the file and names it.
- It follows no link. When a folder on the way is one, install answers `SKILL_FAILED`; copy the file there yourself.
- Uninstall removes the file, and its folder `zoyya` when nothing else is in it. The folders above stay.

To install the skill from this repository instead, without the `zoyya` program, use the GitHub command line (its `skill` commands are a preview):

```
gh skill install sgnd/zoyya zoyya@main --agent claude-code --scope user
```

`--agent` also takes `codex`, `cursor`, `gemini-cli` and others. Without `@main` it takes the newest full release, which has to hold the folder `skills/zoyya`. `gh` adds its own lines to the file, so Zoyya leaves such a copy alone; update it with `gh skill update zoyya`. You can also copy `skills/zoyya` into your agent's skill folder by hand.

## Rules

The rules are in `/etc/zoyya/rules.toml`. A rule names a program (`--program`, a name or an absolute path), a destination (`--host`, `--ip` or `--net`), a port, a protocol and an action: `allow`, `deny`, `ask` (it holds a flow back as a deny; asking is Coming soon), `hide` or `notify`.

A rule is named by its number in the file, or by its `id`; a number moves when a rule above it is removed, an id does not. Every rule has an id: `rule create` and `import` give each new rule one (`r-` and 16 hex digits from the system's secure random source, so an id does not come back after its rule is removed), and when `zoyyad` reads a file with a rule that has none (a file from before ids, or a rule added by hand) it gives that rule one and writes it into the file, unless parts of the edit wait for a person. A hand edit that leaves out the id of a rule it keeps does not change the id: the rule keeps the one it had.

A file in which two rules share an id is refused whole, and the rules before it stay in force. You may write your own id, of letters, digits, `-`, `_` and `.`. A hand edit should not give a rule an id another rule had, or swap two ids: an earlier undo line names the id, and would then change the other rule. The commands that change a rule, their undo lines and the hints they print name it by its id.

| Command | What it does | Who |
|---|---|---|
| `sudo zoyya rule create --program /usr/bin/curl --host tracker.example --action deny` | Adds a rule at the end of the file, and prints the command that removes it again, by the rule's id. `--expires 5m` (or `2h`, `1d12h`, or an end time) makes it temporary: the file holds its end time, and it no longer applies after it | root, also an AI agent for a rule that tightens; a person for an allow rule, and for a deny or ask rule for every program whose destination is not narrow (see below) |
| `sudo zoyya rule edit 3 --port 443` | Changes the fields named, or switches the rule off (`--off`) or on (`--off=false`), and prints the command that puts it back | root, also an AI agent for `--note` and `--protected`; a person for every other field and for `--off` |
| `sudo zoyya rule remove 3` | Removes one rule or more, and prints the commands that create them again; such a rule comes back at the end of the file, which changes only the order of rules that tie, since the order in which rules win comes from what they match | root, also an AI agent for a rule that allows, hides or notifies; a person for a deny or an ask rule |
| `zoyya rule list` | Lists the rules in the order in which they win, each with its fields as flags; `--kind user` shows only the rules of this computer, `--find` only those whose fields hold the text | anyone |
| `zoyya rule show 3` | Shows one rule, why it is on or off, and what `rule check` says about it | anyone |
| `zoyya rule check` | Says what can be tidied in the rules in force: a rule whose end time passed, a deny or ask rule by program (it also stops every flow whose program `zoyyad` cannot prove), a rule pinned to a signer (it matches nothing on Linux) and an allow for the program `kernel`. `zoyya rule check FILE` checks a file of rules without `zoyyad` | anyone |

A narrow destination is one host, a domain below a public suffix (`example.com`, not `com`; `bbc.co.uk`, not `co.uk`; `me.github.io`, not `github.io`), a glob whose plain labels name such a domain (`*.example.com`, not `*.co.uk`), or an address range of at most 256 IPv4 addresses (a /24) or an IPv6 /64. Any host (`*`), a top-level domain or another public suffix (from the public suffix list), a regular expression, a network class (`--net dns`, `local` and the rest), a wider range or no destination at all is wide: a deny or ask rule for every program with such a destination could stop most connections, so a person makes it. With at most 20,000 rules, narrow IPv4 rules cover at most about 0.1% of the IPv4 space.

A change of a rule marked `--protected` needs `--yes`, and so does a removal of more than three rules at once, also when a person makes it and confirms it at the person check: without `--yes` the answer is `PROTECTED_TARGET` or `CONFIRM_REQUIRED` before any person is asked, and nothing is changed. These changes also need the person check, whoever asks: a person at a terminal runs the command with `--yes` and confirms it there; a caller with no terminal, or one that may be an AI agent, gets `NEEDS_PERSON` and the command a person runs.

A script makes a planned change by editing `rules.toml` as root: `zoyyad` applies the parts that tighten, such as an allow rule removed, at once with an audit row, and holds the rest for a person. The person check shows the whole change, without the text of a note: `rule create` leads with the action, `rule edit` with the rule as it is, `rule remove` with how many rules go and how many of them deny, ask or are protected, then each rule by its fields. When one rule is too long to show whole, its long values are shortened, the host last, each with the number of bytes left out. A host pattern (`--match glob` or `regex`) is never shortened, except in a removal: one that does not fit whole is refused, so shorten it or split it over two rules. Many rules that do not fit are refused before anyone is asked; remove them in smaller batches. `--dry-run` says what the change would do and what it would need. `--profile`, `--group`, `--direction incoming`, `--expires quit`, `logout` or `restart`, `rule create --connection`, `rule list --usage` and the other kinds of `rule list` answer `NOT_BUILT`: Coming soon.

### Export and import

| Command | What it does | Who |
|---|---|---|
| `zoyya export rules-backup.toml` | Writes the rules of this computer to a new file, as `rules.toml`, in the order of the file, with their ids and whether each is on. It never writes over a file. `--only rules` and `--kind user` say the same as leaving them out | anyone |
| `sudo zoyya import rules-backup.toml` | Reads a file of rules and adds each at the end of `rules.toml` with a new id, also when the file has ids: an id is unique on the computer that gave it, not across computers. A rule like a rule already there is left out and counted. It prints the one command that removes the added rules again | a person, whatever the rules are: a file may allow, or deny every connection |

`--format` names the format of the file: `zoyya` (the default, what `export` writes), `lsrules` (a Little Snitch rule group file) or `lulu` (a LuLu export). The command line reads the file, at most 4 MiB and 20,000 rules, and `zoyyad` checks each rule again as it checks `rule create`. A rule of another format that Zoyya cannot hold as it was meant (an unknown key or value, an incoming rule, a LuLu rule that ends at a time or has a scope) is skipped and named in a warning, never widened into a rule that matches more. A file that gives no rule Zoyya can take is refused. `--dry-run` shows the rules that would be added and what the import would need. `--only settings` and the other kinds of `--kind` answer `NOT_BUILT`: Coming soon. Import of any other file adds rules only: the mode of a file is skipped.

`sudo zoyya import /etc/zoyya/rules.toml`, and the same for `config.toml`, applies a hand edit whose parts are held for a person (see [Requests, files and the log](#requests-files-and-the-log)): `zoyya status` prints the command while parts are held. `zoyyad` reads that file itself and puts it in force as it is, the mode and the rules taken out included. The person check names the mode, every rule added or taken out and every setting that loosens; an edit too large to show whole is refused, so apply it in parts. An edit of one long rule is shown with its long values shortened. A setting that tightens or is Coming soon is counted when there is no room for it. An edit that sets a strict mode gets the check and the warnings of `config set mode` (see [Modes](#modes)), judged with the rules of the file. A mode or a rule field that is Coming soon is refused with `NOT_BUILT`, and a file that moved since `zoyyad` read it with `RULE_CHANGED`. The answer prints the commands that undo it, and names what no command brings back, such as a rule that was switched off.

`zoyya connection list` marks a row a rule denied with `[denied by rule N]`, and `zoyya connection show` names that rule with the commands to check and remove it. The number is the rule's place when the row was written: check it with `zoyya rule show N` first.

## Modes

The mode decides what happens to a connection no rule decides. Set it with `sudo zoyya config set mode MODE`; `zoyya status` shows the mode in force and its fail action.

| Mode | A connection no rule decides | A rule that allows | While `zoyyad` is gone |
|---|---|---|---|
| `silent-allow` (the default) | passes and is logged | passes | open: everything passes |
| `silent-deny` | is blocked and logged | passes | closed: only DNS and localhost pass (below) |
| `block-all` | is blocked | is blocked too | closed: only DNS and localhost pass |
| `ask` | Coming soon | | |

Two switches let their traffic through in every mode, before any rule, and are all that passes while a strict mode is closed:

- `allow-dns` (on by default) lets any TCP or UDP traffic of any program to port 53 of the resolvers `/etc/resolv.conf` names (and the upstream servers systemd-resolved lists) pass. On a network that hands out its resolver (DHCP), the network chooses that address. Traffic over port 53 is not checked to be DNS.
- `allow-localhost` (on by default) lets any connection of any program to a loopback address (127.0.0.0/8, ::1) pass. A local program that an allow rule lets out, a proxy for one, can then carry traffic for a program that is denied.

Every mode change, and turning either switch on or off, needs a person: a strict mode or a switch turned off stops traffic for every program, as a deny rule for every program does.

`block-all` does not stay by itself: `sudo zoyya config set mode block-all` turns it on, and unless the same command runs again within 60 seconds to confirm it, the mode before comes back and the audit gets a row by `daemon` (`ROLLBACK_TIMEOUT` in `status`). A hand edit of `rules.toml` to `block-all` waits the same way. `sudo zoyya config set mode silent-allow` (or any other mode) at the console ends it at once; it talks to `zoyyad` over its local socket, so it works with the network cut.

Before `silent-deny` or `block-all` takes effect, `zoyya config set mode` says what the mode cuts (new outgoing connections; in `silent-deny`, those no allow rule matches) and what stays (connections already open, incoming connections, and the switches that are on), and looks at how your own session reaches the machine. A strict mode does not touch an SSH session over the network. It can cut a tunnel the machine keeps by its own outgoing connections: a WireGuard interface, a tun device a program holds (Tailscale, wireguard-go, OpenVPN), or a program that relays the session to `sshd` over loopback (cloudflared, a reverse SSH). The tunnel's open connections go on; its next reconnect is a new outgoing connection.

- `silent-deny` from a session over such a tunnel is refused with `LOCKOUT_DENIED` (exit 5) until an allow rule lets the tunnel's program reach its peers. The hint names each rule to add, such as `sudo zoyya rule create --program /usr/sbin/tailscaled --ip 203.0.113.9 --port 443 --protocol tcp --action allow`. The kernel's WireGuard sends from no program, so its rule names the endpoint only, and an endpoint on loopback passes by `allow-localhost`. A tunnel with a program whose peers `zoyyad` could not all read (UDP sent without a fixed peer, or a read that stopped at its bound) needs a rule for its program alone. Where `zoyyad` cannot read the endpoints of a WireGuard interface (`wg`, from wireguard-tools, is not installed) or the program that holds a tun device in its own network namespace, `silent-deny` goes ahead with a warning. A move from `block-all` to `silent-deny` is never refused, only warned about, and neither is a tunnel that an allow rule by host name could cover (one that names its program; for the kernel's WireGuard, one for any program), which `zoyyad` cannot check here.
- `block-all` lets no rule through. Setting it from such a session goes ahead with a warning, since it goes back by itself after 60 seconds; its confirmation from that session, or from one whose way in `zoyyad` could not read, is refused with `LOCKOUT_DENIED`. Confirm it at the console.
- A login that needs the network (LDAP or Kerberos through sssd, SSH keys from a cloud metadata service, a second factor checked online) fails while its new connections are cut. This is a warning line, not a check.
- When `zoyyad` cannot tell how the session comes in, it warns and goes ahead, except for the confirmation of `block-all`. A hand edit of `rules.toml` is not checked.

`zoyyad` reads the session from `SSH_CONNECTION` in the environment of the processes above the caller, the interface that holds its address from `/sys`, the program of a tun device or of a loopback relay and its connections from `/proc`, and the endpoints of a WireGuard interface with `wg show`. The variable is the caller's own word: the check is a safety net for the person, not a lock. `--dry-run` gives the same answer, or the same refusal, and changes nothing; `-o json` puts the answer under `data.strict` (`cuts`, `stays`, `session`, `warnings`).

What happens when `zoyyad` is gone:

- It crashes, hangs or is stopped: 3 seconds after its last heartbeat the kernel applies the fail action of the mode: `silent-deny` and `block-all` let only the switches above through; `silent-allow` lets everything through. While `block-all` waits for its confirmation, the fail action is the one of the mode that comes back. systemd starts `zoyyad` again; a `block-all` that was not confirmed starts its 60 seconds again and then rolls back.
- It cannot start again (a crash loop): a strict mode stays closed. The way out at the console, as root: `sudo rm -r /sys/fs/bpf/zoyya` detaches every program of `zoyyad` and opens the network (if `zoyyad` stopped in a strict mode left its table, also `sudo nft delete table inet zoyya`); or reboot, which opens it until `zoyyad` runs again. Then fix `/etc/zoyya/rules.toml` or remove Zoyya.
- At boot the network is open until `zoyyad` runs; a `zoyyad` that fails to start at boot leaves it open.

`zoyya doctor` names each limit of the fail state on Linux in a line `sensor: fail state: …`. They are known limits, not faults:

| Line | What it says |
|---|---|
| `strict modes` | `silent-deny` and `block-all` fail closed 3 seconds after the last heartbeat; only DNS and localhost pass, as `allow-dns` and `allow-localhost` say |
| `way out` | the way to open a closed network at the console without `zoyyad`: `sudo rm -r /sys/fs/bpf/zoyya`, and `sudo nft delete table inet zoyya` when `zoyyad` stopped in a strict mode left its table, or a reboot |
| `queue full` | a connection the kernel cannot queue, or `zoyyad` cannot hold, is dropped in the strict modes, also loopback and DNS; it passes in `silent-allow`; a change into a strict mode sets the queue before the mode is in force, and a change out of one reaches it within half a second; a queue that ends in a strict mode holds the fail state at once and keeps its table, which drops new flows but the allow list, is started again up to 3 times, and otherwise stops the heartbeat so systemd restarts `zoyyad` |
| `boot` | the network is open until `zoyyad` runs |
| `failed start` | a `zoyyad` that fails to start at boot leaves the network open in every mode; a crash loop after it ran keeps a strict mode closed |
| `crash` | connections waiting for a decision when `zoyyad` ends are dropped, also in a mode that fails open; the program's own retry then passes |
| `hang` | a hung `zoyyad` holds waiting connections until the systemd watchdog restarts it |
| `containers` | connections of a container with its own network namespace are not held for a decision |

## Install on Linux

Each release has a deb and an rpm package for amd64 and arm64, an archive of the two programs, and the SHA-256 sums of all of them. The packages are attested, not yet signed with a package key. Check a download in two ways: its sum against `SHA256SUMS`, and its build provenance, which shows it was built by this repository's release workflow:

```
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify FILE --repo sgnd/zoyya --signer-workflow sgnd/zoyya/.github/workflows/release.yml
```

```
sudo apt install ./zoyya_0.4.3_amd64.deb          # Debian, Ubuntu
sudo dnf install ./zoyya-0.4.3-1.x86_64.rpm       # Fedora, RHEL and the like
sudo zoyya service install
```

The package puts `zoyya` in `/usr/bin`, `zoyyad` in `/usr/libexec/zoyya` and its systemd unit in `/usr/lib/systemd/system`, and starts nothing. `sudo zoyya service install` enables `zoyyad` at boot and starts it; `zoyya status` and `zoyya doctor` then say how it runs.

From the archive, unpack it and run `sudo ./zoyya service install` in its folder: it copies `zoyya` to `/usr/local/bin` and `zoyyad` to `/usr/local/libexec/zoyya`, writes the unit to `/etc/systemd/system`, and does the same. It refuses an archive whose folder, or a folder above it, another account could change, and it writes only into folders that no account but root can change (`/usr/local/bin`, `/usr/local/libexec`, `/etc/systemd/system`, `/usr/local/share/polkit-1/actions` and those above them).

The package puts the polkit action of the person check in `/usr/share/polkit-1/actions`; the archive install puts it in `/usr/local/share/polkit-1/actions`, which polkit reads from version 126. Run again from a newer archive, it replaces the two programs and restarts `zoyyad` on them; `sudo zoyya service install` after a package was installed takes the archive's files away and keeps the data. An upgrade of the package restarts a running `zoyyad` on the new files.

| Command | What it does | Who |
|---|---|---|
| `zoyya service install` | Installs the service, enables it at boot and starts it. A second run changes nothing | root, also an AI agent |
| `zoyya service start` | Starts `zoyyad` | root, also an AI agent |
| `zoyya service stop` | `zoyyad` records the stop and stops itself; its pinned eBPF programs stay attached and apply the mode's fail action: everything passes in `silent-allow`, and only DNS and localhost pass in a strict mode. It starts again with `service start` and at the next boot | a person, confirmed by the person check |
| `zoyya service uninstall` | `zoyyad` records it; then the service stops, leaves the boot, its eBPF programs are detached (also with `--keep-data`) and, without `--keep-data`, its rules, settings and log are deleted. A package's files stay: the answer names the package manager's command | a person, confirmed by the person check |
| `zoyya service read` | Shows the log of `zoyyad` itself (daemon events, never connections), at most the newest 10,000 lines; `--since` and `--until` take `30m`, `7d`, `today`, `yesterday`, a date or a time; `--follow` prints new lines until Ctrl-C. The log is for root and the groups `systemd-journal` and `adm` | anyone |

Every command takes `--dry-run` where it changes something, and says what it would do and need. Root can also stop and remove `zoyya` the way root removes any service: `sudo systemctl stop zoyyad` (in a strict mode the network stays held after it, but for DNS and localhost, until `zoyyad` starts again; `sudo systemctl disable --now zoyyad` is the way out that opens it, also for a strict mode), and `sudo apt purge zoyya` (which also deletes the rules, settings and log) or `sudo dnf remove zoyya` (which keeps them in `/etc/zoyya` and `/var/lib/zoyya`).

An install from an archive has no package: `sudo systemctl disable --now zoyyad`, then remove `/etc/systemd/system/zoyyad.service`, `/usr/local/bin/zoyya`, `/usr/local/libexec/zoyya` and `/usr/local/share/polkit-1/actions/io.github.sgnd.zoyya.confirm.policy`, and, to delete the data, `/etc/zoyya`, `/var/lib/zoyya` and `/sys/fs/bpf/zoyya`. Where `sudo` does not search `/usr/local/bin` (Fedora), run the installed archive's command as `sudo /usr/local/bin/zoyya`.

### With go install

With Go 1.21 or newer (it fetches the Go release Zoyya needs), build the newest release from source, then install it as from an archive:

```
go install github.com/sgnd/zoyya/cmd/zoyya@latest github.com/sgnd/zoyya/cmd/zoyyad@latest
sudo install -D -t /root/zoyya "$(go env GOPATH)/bin/zoyya" "$(go env GOPATH)/bin/zoyyad"
sudo /root/zoyya/zoyya service install
```

The second line copies the two programs to a folder only root can change, since `service install` refuses a folder your group can write, as `~/go/bin` may be. The eBPF programs of the sensor are part of the source, so no clang is needed. With `GOBIN` set, `go install` puts the two programs there: name that folder in the second line. To upgrade, run the three lines again.

`@latest` is the newest release that is not a candidate. Such a build differs from a release package: `zoyya version` says `dev`, not the release; the country database is not there; and it has no build provenance to verify, only Go's own checksum database.

Two things depend on the release you get. In v0.4.3 `zoyya connection list --group country` answers Coming soon; from the next release on it runs, and without the database every country is `unknown`. v0.4.3 was tested on Linux only; from the next release on the first line also builds the command line on macOS and Windows (see [Platforms](#platforms)).

### With mise

[mise](https://mise.jdx.dev) installs the newest release from its archive on Linux, amd64 and arm64, with no plugin. Then install the service from it, as from an archive:

```
mise use -g github:sgnd/zoyya
sudo install -D -t /root/zoyya "$(mise which zoyya)" "$(mise which zoyyad)"
sudo /root/zoyya/zoyya service install
```

mise checks the archive's SHA-256 sum and, by default, its build provenance. The first line alone gives you the command line; nothing is recorded or blocked until the service runs. The second line copies the two programs to a folder only root can change, for the reason given under [With go install](#with-go-install).

`mise upgrade` replaces only mise's own copy: run the last two lines again after it, and `zoyyad` restarts on the new files. Release candidates are left out. There is no archive for macOS or Windows, so mise installs nothing there.

asdf installs a tool only through a plugin, and Zoyya has none.

### In a container

An image of the command line, `ghcr.io/sgnd/zoyya`, for amd64 and arm64: built and tested, its publication is Coming soon. It holds `zoyya` only. `zoyyad` is not in it, because it is a service of the host: it runs under systemd and attaches to the host's kernel. So the image records and blocks nothing by itself; alone it answers only `version`, `schema` and `--help`, and every command that asks `zoyyad` answers `SERVICE_UNREACHABLE`.

On a Linux host where `zoyyad` runs, give it the socket's folder and your account, and it reads what your account may read:

```
docker run --rm --network none --user "$(id -u):$(id -g)" --mount type=bind,src=/run/zoyya,dst=/run/zoyya,readonly ghcr.io/sgnd/zoyya status -o text
```

Use it to read: `status`, `doctor`, `connection list`, `rule list`. Make changes with the `zoyya` installed on the host; the `service` commands need the host's systemd and do not work in the image. Times are in UTC. Without `--user` it runs as account 65532, which has no connections of its own to show. With Docker in rootless mode, or with user namespaces, root of the host is another account inside the container, so `zoyya` does not trust the socket and does not connect.

### The person check

A person-tier command (`service stop`, `service uninstall`, a `config set` that loosens), and a change that needs `--yes` (a protected rule, more than three rules removed at once), runs only after a person's yes, which `zoyyad` asks the system for: nothing in a request can carry it, an approval flag included. On Linux, run the command with `sudo` at a terminal.

- With polkit 125 or newer, `zoyyad` asks polkit about the calling process, with an admin's password each time (the action `io.github.sgnd.zoyya.confirm`, `auth_admin` in every session; no answer is kept for a later change). A desktop's polkit agent shows the prompt; at a plain terminal `zoyya` starts polkit's `pkttyagent` for itself, which asks on that terminal. A wrong password, a cancel, 60 seconds without an answer, or no polkit agent for the caller gives `NEEDS_PERSON`, and nothing changes: where polkit can ask, it is the only check. An older polkit is not used: it says yes to root without asking.
- With no polkit, an older one, or a polkit that does not know Zoyya's action, `zoyyad` asks for a typed code instead: `zoyya` prints the change and a six-letter code, and `zoyyad` reads the code from the caller's terminal device itself (a pseudo-terminal or a virtual console), never from standard input, and only after dropping what was typed before. This is weaker than a password: a program that can type into that terminal can answer it. `zoyya status` and `zoyya doctor` name the kind of check the machine has, what it stops and what it cannot.
- An AI agent among the processes above the caller, and a caller whose processes could not all be looked at, get `NEEDS_PERSON` before any check runs. `sudo` does not clear that: the agent stays above it. A caller with no terminal gets `NEEDS_PERSON` when polkit cannot ask.
- A yes holds for one request only: its id and the digest of its command and arguments, for 60 seconds, once. A request id never reaches the check twice. Every yes is an audit row with the kind of check; so is every refusal of a caller with admin rights, with the kind of check asked and why, and repeats of one kind within a minute share one row with a count. A refusal of an account without admin rights writes no row.

The unit (`packaging/zoyyad.service`) runs `zoyyad` as root with five capabilities and no others: `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN`, `CAP_SYS_PTRACE` and `CAP_DAC_READ_SEARCH`. The file system is read-only to it but for `/etc/zoyya`, `/var/lib/zoyya` and `/run/zoyya`, which systemd makes, root's, at each start, and `/sys`, where `zoyyad` keeps `/sys/fs/bpf/zoyya` for its eBPF pins: it makes that folder with mode `0700` and does not start when the folder is there with another owner or a wider mode. Home folders are read-only to it.

It starts before the network is set up (`network-pre.target`): it reads the mode from the rules file, with the file's trust check, before anything else, and tells systemd it is ready (`Type=notify`) once its socket answers and the kernel holds the fail state of that mode, so at boot no interface comes up before the fail state is in force (it waits at most 30 seconds for the sensor, then is ready without it; `TimeoutStartSec=60s` covers that wait, as the watchdog runs only once the start completed). It pings the watchdog from its decision loop, at least every half second; a crash, a kill or 10 seconds without a ping restarts it, and a clean exit, after `service stop` or `SIGTERM`, does not.

The sensor's programs, and its tables of running processes and open sockets, are pinned there, so they stay attached and keep their entries while `zoyyad` restarts or is upgraded; nothing holds a connection before `zoyyad` runs. The same decision loop writes a heartbeat into a pinned fail map, and 3 seconds after the last one the kernel applies the mode's fail action on its own. `silent-allow` fails open; `silent-deny` and `block-all` fail closed, with only DNS and localhost let through (see [Modes](#modes), with the lines of `zoyya doctor`). `sudo zoyya service uninstall` detaches the programs and opens the network; `sudo zoyya service stop` keeps the fail action of the mode.

## Connections

| Command | What it does | Who |
|---|---|---|
| `zoyya connection list` | Lists the connections `zoyyad` recorded, in the order it recorded them, with a number for each: the newest 100, or the newest `--limit N` (`0`: all). `--since` and `--until` take `30m`, `7d`, `today`, `yesterday`, a date or a time. `--direction` takes `outgoing`, `incoming` or `any`. `--find TEXT` keeps the rows whose program, host or address holds the text, in any case. `--focus NAME` keeps one program (its path, or the last part of it: `curl`), one host or domain (`example.com` also takes `www.example.com`) or one address. A program started through a link is listed under the file it runs: `python3` shows as `/usr/bin/python3.12` on Ubuntu 24.04, so `--focus python3` finds nothing there and says so, and `--find python3` finds it. `--hide-self`, on unless `--hide-self=false`, leaves out the connections of `zoyyad` itself, such as the lookups that confirm host names. `--group program`, `domain`, `server` or `country` counts the rows per group instead, the largest first, each with the verdict of its last row and what gave it (`last_verdict` and `last_decided_by` in JSON: `deny` by `rule`, for example); a domain is the host's registered domain, from the public suffix list built into `zoyyad`. A country is the ISO code of the country where the address is registered or routed, not where a person is, from the DB-IP country database the deb and rpm install (no lookup over the network); an address it does not hold, a private one, or every address when the database is missing, is `unknown`. The country view ends with the credit IP Geolocation by DB-IP. `--follow` then prints each new row within about a second, until Ctrl-C, which ends it with exit 0; in JSON each row is an envelope of its own. The same connection again within a minute is counted on its row and not printed again: `--group` counts those repeats. `--denied` answers `NOT_BUILT`: it is Coming soon. On Linux a row is marked `[address check]` (`address_check: true` in JSON) when each of its connects was a UDP connect whose socket closed with nothing sent: glibc connects a socket to each address of a name to sort them, and sends nothing. The byte counts prove it; a row is never marked while byte counting is off, after the counts were close to full, when a socket stayed open about 30 seconds, or when that socket's own entry in the socket table was dropped before its close (`doctor` counts those on its `dropped sockets` line), and JSON then leaves the key out. The link from a socket to its row lives in memory only: a row whose socket closed after a restart of `zoyyad` stays unmarked | anyone, for the connections they may read (below) |
| `zoyya connection show NAME` | Shows one connection by its number, or one program by its path or the last part of it: the address and port, the host and where the name came from (`dns`: confirmed by `zoyyad`'s own lookup; `unconfirmed`: from a DNS answer only), the proof of the program's path or why there is none, its parents, the SHA-256 of its file, whether it was an address check that sent nothing (as in `connection list`), and its counts: connections, first and last seen, and the servers it reached most. A name of digits only is a connection's number: a program whose file name is all digits is named by its path. A name that several programs have answers `PROGRAM_INVALID` with their paths. It reads the log only and sends nothing anywhere | the same |
| `zoyya connection traffic list` | Lists the bytes the programs sent and received, counted on Linux from the IP header on, per time unit the oldest first: per minute for a range in the last 3 hours, per hour in the last week, per day before. Without `--since` it reads the last day. `--since` and `--until` take what `connection list` takes. `--group program` sums the range per program instead, the most bytes first. The newest 100 rows, or `--limit N` (`0`: all). Bytes of a socket count for the program of its last connect or send that `zoyyad` saw; a socket another host connected to, or one that connected before `zoyyad` ran, counts under an unknown program. `zoyyad` reads the counts every 15 seconds and keeps minutes a day, hours a week and days for `retention`; the counts of the last 15 seconds before a stop are read at the stop, and a crash loses them | the same |

Root reads every account's connections; any other account reads only its own, and another account's connection answers `CONNECTION_NOT_FOUND`, as one that is not there does. `show-other-users` on lets a person or a script read every account's. An AI agent reads only while `agent-read` is on (the default), and only its own account's unless it runs as root. On Linux `zoyyad` looks at the processes above each caller, up to the first process of the system, for an AI agent; a caller whose processes it could not all read counts as one that may be an agent. On macOS, where the sensor is Coming soon and no connection is recorded yet, `zoyyad` does not look at those processes, so there it takes every caller for one that may be an agent: `show-other-users` changes nothing, and `agent-read` off stops every caller, root too. The same holds for the bytes of `connection traffic list`. `connection list`, `connection show` and `connection traffic list` answer `SERVICE_UNREACHABLE` when `zoyyad` does not answer, and `LOG_FAILED` when its log did not open.

## The record of changes

| Command | What it does | Who |
|---|---|---|
| `zoyya audit list` | Lists the rows of the audit, in the order `zoyyad` wrote them, with the number of each: the newest 100, or the newest `--limit N` (`0`: all). A row is a change and, in a second row, its outcome; an answer of the person check, yes or no; a refusal of a change asked by an account with admin rights; a read by an AI agent (below); or a change no command made (`who` is `file` for a hand edit, `daemon` for zoyyad's own: the rollback of an unconfirmed `block-all`, a managed policy, the outcome of a change that was interrupted, the counts of reads by AI agents at a clean stop). `--who` keeps one kind of author: `person`, `agent`, `management`, `break-glass`, `daemon` or `file`. `--since` and `--until` take `30m`, `7d`, `today`, `yesterday`, a date or a time. Text from outside (a program path, an agent's name, an argument) is escaped when it is written, and shown with each control character as `?`; the JSON form keeps the stored text | anyone, for the rows they may read (below) |
| `zoyya audit check` | Walks the hash chain of the audit from the last pruned row to its end, 5,000 rows per read, and says how many rows it holds and the hash of the last; a chain that does not check answers `AUDIT_INVALID` (exit 2) with the first row that does not | anyone |

Root reads every account's rows; any other account reads only its own (`show-other-users` is for connections only). An AI agent, and a caller that may be one, reads them only while `agent-read` is on, and only its own account's unless it runs as root. `audit check` shows no row, so it answers every caller, as `doctor` does. The two commands answer `SERVICE_UNREACHABLE` when `zoyyad` does not answer, and `AUDIT_INVALID` or `LOG_FAILED` when its log did not open or a row cannot be read.

Each read of the connections or of the audit (`connection list`, `connection show`, `connection traffic list`, `audit list`) by a caller that may be an AI agent is a row of the audit: `who` `agent` with the agent's name, the account and process, the command, and whose rows it read (`accounts`: `own` or `all`), never what it read or what it searched for. An answer of `connection show` that finds no such connection or program, or names several programs, is a read too.

The first such read of one account, command and scope in ten minutes gets the row, up to 3 rows in ten minutes for one account and 20 accounts in ten minutes, root always among them: at most 60 rows in ten minutes, however many accounts read. Every other read is counted for its own account, and the count goes into that account's next read row (`folded`, with `since`, the time of the first of them), never into another account's.

When more than 1,024 accounts wait for a row, the counts of the others wait together for root's next read row (`other-accounts`). A read whose row cannot be written is refused with `LOG_FAILED`, and nothing of it is sent; so is a read of the same key that waited for that row. A clean stop of `zoyyad` writes the counts that still wait (command `agent reads`, one row per account); a crash loses them.

## Managed devices

A company can manage a device with a policy file its admin signs. `sudo zoyya service management add --enrol FILE` links the device with the enrol file the admin gives, or `--policy FILE|URL --admin-key main.pub,backup.pub` with the place and at least two admin public keys; `--ownership personal` marks a device the person owns. It is person-only and needs admin rights. `zoyyad` fetches the policy, checks its signatures against those keys and holds it in its own state (`/var/lib/zoyya/managed.json`, root's, mode 600); a policy that does not check links nothing. The managed rules and settings then win over the person's own: a local rule can only tighten them. A policy place is a file directly in `/etc/zoyya/managed/`, a folder only root may change, or an `https` URL. The URL may name any host the admin chooses, also one on a private network.

- `zoyya service management show` says who manages the device, what is locked, what is reported (nothing, in this release) and what happens while `zoyyad` is stopped, and prints the limit below.
- The first `add` makes the device key: a signing key of this device (Ed25519 and ML-DSA-65 together), kept in `/var/lib/zoyya/device.key`, root's, mode 600. It never leaves the device and is kept when management ends, so a later link uses the same key. `show` and `status` print its fingerprint; `-o json` adds its public text (`device_key_public`). In this release the key signs nothing yet: it is the base of the device check a later release adds.
- `zoyya service management status` shows the held policy, its age and the last fetch. `zoyya service management check` fails (`MANAGED_UNREACHABLE`, exit 4) when no policy that checks reached the device for 7 days, or the held one is past its `policy-max-age`.
- `zoyyad` pulls the policy once a day, and at its start when a day has passed; `sudo zoyya service management update` pulls now. A newer version signed by the pinned keys applies. When the place is down, or gives a file that does not check, is older, or is not signed by a pinned key, the held policy stays in force and the status says why: the device never fails open because its source is down.
- On a managed device `service stop`, `service uninstall`, a second `service management add` and a local change to a managed rule or setting answer `MANAGED_LOCKED` (exit 6). `sudo zoyya service management remove` (person-only) ends management; with every admin key lost it is the only way out.

With a standard user account, the person cannot loosen the company rules. With an admin account, the rules are a strong default, not a lock: the person can stop zoyya, and this release does not report that to the company.

What that means on each system, in this release:

| System | Standard account | Admin account | While `zoyyad` is stopped |
|---|---|---|---|
| Linux | Cannot loosen a managed rule, mode or setting (`MANAGED_LOCKED`), and cannot run `service stop`, `service uninstall` or `service management remove`: they need admin rights. The held policy is root's, mode 600 | `zoyya service stop` and `service uninstall` answer `MANAGED_LOCKED`, but `sudo zoyya service management remove` ends management, and root can stop the unit or remove the package | The rules fail open, unless the mode is `silent-deny` or `block-all`: then the network stays closed but for DNS and localhost (see [Daemon](#daemon)) |
| macOS | `zoyyad` holds the policy and refuses the same changes, but it has no sensor and no firewall yet, so the rules block nothing | `zoyyad` cannot yet tell a person from a program here, so it refuses every person-only command (`NEEDS_PERSON`), `service management remove` too; root can still stop `zoyyad` or delete its files | Nothing changes: nothing was blocked |
| Windows | Not built: `zoyyad` does not start (`PLATFORM_UNSUPPORTED`) | Not built | Not built |

This release sends no report to the admin. While `zoyyad` is stopped, `zoyya service management check` fails with `SERVICE_UNREACHABLE` (exit 4), and that is how the admin's own checks see a stopped device. `service management show` prints this line under the limit, and on macOS adds that the rules block nothing yet. A lock an admin account cannot undo needs the system's own management channel (Apple's or Microsoft's), which Zoyya does not use yet.

### What Zoyya sends or fetches

| What | When | Where to |
|---|---|---|
| A DNS lookup of a host name a connection showed | to confirm the name before an allow rule matches it | the machine's own resolvers |
| A `GET` of the managed policy | only on a device linked with `service management add`: once a day, at the start when a day has passed, and on `service management update` | the `https` URL the admin named; `https` only, also after a redirect, at most 3 redirects, TLS 1.2 or newer, no proxy, 30 seconds for the daily pull and 10 for a command, at most 1 MiB read. The signatures are checked before anything of it is used. The request carries no data about the device; the server sees its address and `Go-http-client` as the program |

Nothing else leaves the machine. An unmanaged device makes no policy fetch.

## Daemon

`zoyyad` is the one process that records, decides and enforces. It opens its log, loads its config store, listens on a local socket (`/run/zoyya/zoyyad.sock`) and answers `status`, `doctor`, `config show`, `config get`, `config set`, `audit list`, `audit check`, `connection list`, `connection show` and `connection traffic list`. On other systems it stops with `PLATFORM_UNSUPPORTED`.

### The sensor

On Linux `zoyyad` also runs the sensor: eBPF programs on the cgroup tree see each outgoing connect over TCP and UDP, IPv4 and IPv6, and each UDP send with an address on a socket that is not connected (DNS, for one), and `zoyyad` writes a log row with the account, the program, its parents, the address, the port and the protocol.

A send on a connected UDP socket runs no hook in the kernel, so it has no row of its own: the kernel keeps, for each TCP and UDP socket from its creation to its close, its network namespace and the last connect made on it, with no time limit, and the program of that connect stays the socket's owner while that process runs it. A process that ran exec after it connected the socket makes the owner `unknown, ran exec since it connected (<name>)`, as in `bash -c 'x 3<>/dev/udp/host/port'`, where the program after the exec sends on a socket the shell connected. That table holds 65,536 sockets and drops the one used least recently.

### Blocking

While `zoyyad` runs, the programs on the cgroup tree block nothing; once it is gone they apply the mode's fail action. Blocking is in the nft table `inet zoyya`: it sends each new outgoing TCP, UDP and ICMP flow of the host to `zoyyad`, which finds the socket and the program that sent it and decides it by the rules. A flow that a deny or ask rule matches is dropped (the mode that asks is Coming soon, so an ask rule holds back as deny), one an allow rule matches passes, and the mode decides the rest (see [Modes](#modes)).

A program `zoyyad` cannot prove is unknown, so every deny rule that names a program matches it, and a flow whose host names may be incomplete has an unknown host: a deny by host matches it, an allow by host does not. A flow not decided within 500 ms gets the mode's fail action: it passes in `silent-allow` and is dropped in a strict mode.

### The queue under a flood

Before the queue, the table drops the new flows of one unit past 500 a second, after a burst of 1,000, so one unit cannot fill the queue for the others. When the kernel's queue is full, as while `zoyyad` cannot keep up, a new flow gets the mode's fail action: it passes in `silent-allow` and is dropped in a strict mode, also loopback and DNS. A unit is the socket's cgroup two levels below the root: under systemd one service (`system.slice/sshd.service`), one container or machine, or one person (`user.slice/user-1000.slice`, which holds every session of that login and the processes it runs under its subordinate user IDs). Only root makes cgroups at that level, so a person cannot spread a flood over units of their own; root's services each have their own limit. A socket in a cgroup that is not that deep (the root cgroup, `init.scope`) is limited by its user ID instead.

Inside the queue each person has their own lane of at most 64 flows (a user ID in a range of `/etc/subuid` counts as the login that owns the range, read again every 10 seconds; root's services share root's lane), and the lanes are served in turn: a flow past its lane's share is dropped, and so is a late flow that waited behind its own account's flows. Another account's flows are still decided by the rules while one account floods.

A process whose flows were dropped 64 times in 10 seconds has its further new flows of those 10 seconds to a destination (address, port and protocol) it was already denied dropped at once, in every mode, without a decision, so a program the rules hold back cannot keep the queue busy for other processes. Its flows to any other destination are still decided: an allowed host stays reachable, and a strict mode still drops what no rule allows. The queue counts up to 4,096 processes and 16,384 denied destinations in that time.

### When zoyyad stops

`zoyyad`'s own sockets skip the table. In `silent-allow` the queue's rules have the bypass flag: when `zoyyad` stops it removes the table, and a table a crash left passes every flow, until `zoyyad` starts again or `service uninstall` removes it. In a strict mode only the allow list (loopback with `allow-localhost`, port 53 of the resolvers with `allow-dns`) has the bypass flag, and the table stays when `zoyyad` stops while its unit is enabled, as for a restart or an upgrade, and after a crash; with no `zoyyad` to read the queue it drops every other new flow, until `zoyyad` starts again. A strict mode writes the table at start, before anything else. Removing the package or `service uninstall` takes the table away. In every case the programs on the cgroup tree also apply the mode's fail action.

### Rows of dropped flows

A flow the queue drops gets its own log row with the verdict `deny` and what decided it: the rule as it stood when the queue decided, the mode, or `fail` for the fail action, with the program as the queue proved it. So the connect's row, which names the program the connect proved, can show allow while a second row shows the deny the flow got.

Flows dropped as they come, past their account's share or with the queue full, are never joined: every 10 seconds each account gets one row per cause, `deny` by `fail`, with the program `unknown, dropped over its queue share` or `unknown, dropped with the queue full`, and flows dropped past their process's 64 drops get `a process of this account, dropped past its drops in the window` (each such flow was denied by a rule or the mode earlier in the window; the summary names neither that rule nor the destination), no destination, and the count from the first to the last, so a flood writes a few rows, not one per packet. `zoyya doctor` counts the flows decided, dropped and late, and each unknown program by its cause.

### Pinned programs

The programs are pinned in `/sys/fs/bpf/zoyya`, so they keep running, and keep the tables of processes and sockets, while `zoyyad` is stopped or restarts; with no one reading, their records of that time are lost and counted. Each start attaches its own programs before it detaches those of the start before, also across an upgrade, so the hooks are never left without a program; for that moment both run, and both allow. Where no bpf file system is mounted at `/sys/fs/bpf`, the programs end with `zoyyad` and `zoyya doctor` says so. Removing the package, or a reboot, removes the pins.

### How a program is proven

A program's path is shown as proven only when the file the kernel ran is the file at that path on the host; otherwise the row says `not on the host: <path>`, or `unknown` with the cause and the name the process gave itself: `unknown, file or process changed (<name>)` for a process that runs another file than the kernel recorded, or whose number another process has now, and `unknown (<name>)` for one that had ended. A process that ended, or whose number another process has now, is still named when the kernel's record of the file it ran names a file `zoyyad` proved at a host path before the process started, and that path holds the same file now (same device, inode, size and birth time); such a row has no hash.

One exception: a program whose file is replaced while it runs, as a package upgrade replaces it, keeps the path it was proven at. `zoyyad` remembers up to four host paths for each of 65,536 files it proved, keyed by the file's device, inode, size and birth time. This needs a file system that keeps birth times (ext4 with 256-byte inodes, xfs v5, btrfs, tmpfs) and a file `zoyyad` proved before the upgrade; otherwise the program shows as `not on the host: <path> (deleted)` until it restarts, and `zoyya doctor` counts how often.

### The hash of a program

The row of a proven program also has the SHA-256 of its file, hashed by two workers off the path of the decision and kept in a cache of 65,536 files, keyed by the file and its size, modification and change times. The first rows of a program have no hash until its file is hashed, and some files never get one: a file on a file system other than ext4, xfs, btrfs, f2fs, squashfs, overlayfs or tmpfs (FUSE and network file systems can give a reader other bytes than the kernel ran) and a file over 256 MiB. A file whose reading takes over 10 seconds gets no hash for 10 minutes, then is read again.

### Exec records and parents

Programs on the scheduler's tracepoints record, for each process, the file it ran at its last exec, and a fork hands that record to the child. A process whose executable is no longer that file shows as `unknown, executable changed (<name>)`: `prctl(PR_SET_MM_MAP)` with `exe_fd` lets a process point its executable at another file without an exec. A process with no record shows as `unknown, no exec record (<name>)`. The record table holds 131,072 processes and one user ID at most a quarter of it; `zoyya doctor` counts the processes left without a record and names the last user ID past its share. The share is per user ID on the host, so an account with a range of subordinate user IDs (as rootless containers use) can still fill the table, and every new process is then unknown until those processes end.

At start `zoyyad` writes a record from `/proc` for each running process the table lacks, which proves only what the process ran at that moment; a record the programs wrote stays as it is, also across a restart or an upgrade, so a process that swapped its executable while `zoyyad` was stopped is still caught. Only a process that started before the programs were first loaded after boot, or before an upgrade that changed the table's layout, gets its record from `/proc`, and every hour it removes the records of processes that ended. A process whose executable is on overlayfs, or on btrfs where the kernel does not describe btrfs's types, gets no record at start, because `stat` may name another file there than the kernel does, and neither does a child that a running process forks while `zoyyad` writes those records: both show as `unknown, no exec record (<name>)` until they run exec.

The parents come from the same records: each parent is proven like the program, from the file it ran at its exec, so a fake parent shown from another mount namespace has no path. The row lists the parents, the nearest first, and ends in `unknown` when the chain is not whole: a process that ran before `zoyyad` started, or one the sensor's table of 65,536 processes dropped. When an exec or fork record was lost, every parent held then shows as `unknown, exec record lost (<name>)` until its next exec, since any of them may have run the exec whose record was lost.

### What the kernel needs

The sensor needs Linux 5.9 or later (the hook at a socket's close came in 5.9) with kernel BTF, cgroup v2 and cgroup links (`bpf_link`), and `zoyya doctor` names what is missing, down to each hook, program type and helper; without cgroup links it attaches nothing, because programs attached the old way would outlive `zoyyad`. It is tested on Linux 5.15, 6.1, 6.6, 6.12 and 6.18.

### Records lost under load

When connects and sends come faster than `zoyyad` reads them, the kernel's ring fills and the ones past its room get no log row; the connect or send itself goes on, and `zoyya doctor` shows how many were lost since `zoyyad` started, and how many exec and fork records. A send gets a row only while the ring is at most half full: the other half is kept for connects, execs and forks, so a server that answers each datagram with an address cannot push out the records the parents are proven from. `zoyya doctor` shows how many sends were left out that way, as information, not a fault: it is the guard at work, and a busy UDP server would otherwise never look healthy.

### btrfs and the kernel's own sockets

On btrfs the programs record a file's device as `stat` gives it, the device of its subvolume, so a program there is proven, and a file of another subvolume with the same inode number is not. They read btrfs's types from the kernel's BTF, or from the btrfs module's; on a kernel that does not describe them no program on btrfs is proven, and `zoyya doctor` shows that line as a fault with its fix.

Each record also says whether the kernel made the socket for itself, whether a kernel thread ran the hook, and, for an MPTCP subflow, the socket cookie of the MPTCP socket the program opened. The hooks mark each socket of the kernel they see, and an iterator lists the kernel's UDP sockets that no hook saw, such as a WireGuard or VXLAN tunnel's, leaving out rxrpc's; nothing uses that list yet. On a kernel whose connect hooks lack socket-local storage, or whose UDP iterator does not load, the sensor runs without the list, and `zoyya doctor` says so.

### Host names

Host names come from DNS answers only. Programs on the cgroup tree copy each DNS query a socket sends to port 53 and each answer it receives from there, over UDP or in the first TCP segment, onto a ring of their own, so a flood of DNS packets cannot push out a connect record. They load apart from the other programs: on a kernel that refuses them the sensor runs on, no connection gets a host name, and `zoyya doctor` says why.

`zoyyad` reads the messages with `golang.org/x/net/dns/dnsmessage`, at most 1,232 bytes and 64 answer records each. An answer counts only when its socket lives in the host network namespace (the sensor saw the socket made, and `zoyyad` itself runs in pid 1's namespace), it comes from a resolver the machine is configured to use (`/etc/resolv.conf` and systemd-resolved's upstream list, read again every 30 seconds) and it answers a query that went out on the same socket to that resolver, with the same id and question. Each address of the answer, also through CNAME records, maps to the name that was asked: for the process that asked, and machine-wide, up to eight names per address, the newest first, for the answer's TTL plus an hour, at most a day, and at most 65,536 addresses. A CNAME target is never a name of its own.

### Confirming a name

A name is a claim, not proof: a remote party can forge the resolver's answer, and a program can answer its own query in a network namespace of its own. So a name may make a deny or ask rule match at once, and it makes an allow rule match only after `zoyyad` looked the name up itself, through the machine's resolvers, and found the connection's address. Those lookups run beside the path that writes rows and never hold it up: at most 8 at once, 4 per process per second, one per name; a confirmation is kept for the answer's TTL, at least a minute and at most an hour; a failed one 60 seconds when the resolver answered without the address, 5 seconds after a timeout or an error. A row that waits for a lookup waits at most 500 ms. The row shows the name with the source `dns` when `zoyyad` confirmed it and `unconfirmed` when not; only a confirmed name makes an allow rule match.

### Names asked of systemd-resolved

A program that asks systemd-resolved through nss-resolve sends no DNS packet of its own: a program on the kernel's `unix_stream_sendmsg` copies each request to the resolver's varlink socket and the resolver's reply on the same stream, so the name the program asked for is its own, for each address of the reply, for an hour. The resolver's accounts are those of `systemd-resolve`, `unbound`, `dnsmasq`, `named` and `bind` that exist, never root. A reply that is cut, lost or past the budget marks only the account of the program that asked. Lookups over D-Bus (`org.freedesktop.resolve1`, as `resolvectl` makes) and through nscd are not traced: their names are names of others, a loss of them is not charged to the program that asked, and `zoyya doctor` says so.

### Where no name comes from

DNS over HTTPS or TLS, a program's own resolver, and containers with their own DNS give no name.

The programs drop DNS packets that do not come from a configured resolver, and hold each account (the owner of the socket; a uid of a range in `/etc/subuid` counts as the range's owner) to 256 DNS records a second, 2,048 for root and a local resolver's account. When a record of an account is dropped past that, lost on a full ring, its query finds no place to wait, or a reply of the local resolver to it cannot be read whole, that account's connects read "name unknown" for a day: a deny or ask rule by host still matches them, an allow by host does not. Other accounts keep their names. When the subuid ranges are too many for the kernel's map, every uid from the first range to the last counts as one shared account. `zoyya doctor` says where names come from, how many answers gave names and how many DNS packets gave none and why, how many DNS records were lost, and what the lookups did.

### Requests, files and the log

- The socket's folder belongs to root and only root may write it: `zoyyad` makes it with mode `0755`, or uses a folder already there when it has mode `0755`. It refuses a folder already there with any other mode, one of another account and one other accounts can write, and changes none of them. Every folder above it belongs to root and is not writable by other accounts, unless it is sticky (as `/tmp` is). Write by its group is accepted only when the folder is sticky or has the group `root`. On a stock system root is the only member of that group. Otherwise `zoyyad` does not start and `zoyya` does not connect.
- It reads the caller's account and process from the kernel, never from the request. A request can mark its caller as an AI agent; it cannot say it is a person or an admin.
- It checks the tier of each request itself, from the caller it reads and the tier table. It runs read-tier commands, `config set`, `rule create`, `rule edit`, `rule remove`, `import`, `service stop` and `service uninstall`, and refuses every other request above read tier. A `rule` change that needs a person's `--yes` (a protected rule, more than three removals) is refused without it, also when the rules moved while the person decided and the change needs `--yes` only now. `service stop` and `service uninstall` are person tier: an AI agent never gets them, and a person's is written to the audit before it takes effect. `config set` is change tier and needs admin rights; a change not known to tighten is person tier.

  A person-tier request stops at once with `NEEDS_PERSON` and the command a person runs when `zoyyad` cannot rule out an AI agent as the caller; otherwise it waits for the person check above. `config set mode ask` answers `NOT_BUILT`, also with `--dry-run`: the mode that asks is Coming soon. `config set` of `ask-scope`, `allow-platform`, `allow-installed`, `allow-simulators`, `make-rules`, `unknown-network` and `dns.*` answers `NOT_BUILT` the same way: nothing in this release reads them (Coming soon). A hand edit that sets one is kept, and `config show`, `config get`, `status` and `doctor` mark it "stored, not in force: Coming soon". `--dry-run` says what the change would do and what it would need, and changes nothing.
- A change is judged again right before it is written, and refused with `RULE_CHANGED` when the file or the managed policy moved since a person confirmed it, or when it now needs more than it was given. Its audit row is written and on disk first; a change that cannot be recorded is refused and nothing is written.
- The config store holds `rules.toml` and `config.toml` in `/etc/zoyya`, and a last good copy of each in the folder `last-good` of its state folder, `/var/lib/zoyya/last-good`, readable by root only. It reads a file only when root owns it and its folders and no other account can write them, with the folders above held to the same rule as the socket's. It reads the files again when they change and on `SIGHUP`.
- A write that a crash interrupts can leave its temporary file (`.rules.toml.tmp-` and 16 hex digits, or the same for `config.toml`) in either folder. `zoyyad` never reads one and removes it at its next start. A link, a folder or a file of another account with such a name stays where it is. `zoyya doctor` names what is left in its line `temporary files`.
- A hand edit applies only the parts known to tighten, for example a deny rule added, an allow rule removed, a stricter mode, an `allow-*` switch turned off or a longer retention. Every other part is held for a person, who applies it with `sudo zoyya import` and the path of the file. An edit that fails its checks changes nothing. At a start the edit is judged against the last good copy; when that copy is there and cannot be used, against the strictest settings: mode `silent-deny`, no allow rule, every `allow-*`, `agent-read` and `show-other-users` switch off. A missing copy counts as one that cannot be used once the log shows that `zoyyad` ran before; only a first start, with no copy and no log yet, applies the file as it is.
- A change of what is in force that no command makes gets its audit row before it applies: a hand edit (`who` is `file`) and a managed policy (`who` is `daemon`). When the row cannot be written, a change that tightens applies anyway and its file shows "in force without its audit row" in `status` and `config show`; one that loosens does not apply, and its file says why. A managed policy is tried again at the next look; of a hand edit, the parts that tighten apply and the rest are held for `zoyya import`.
- The log is a SQLite database, `zoyya.db` in the state folder, readable by root only. Before a schema migration `zoyyad` copies it beside itself (`zoyya.db-v<old version>`, readable by root only) and removes it at each start once the log is at the new version and its audit checks; a migration that fails leaves the copy as the way back. A copy that cannot be removed does not stop `zoyyad`: `doctor` fails its `log copies` line, and the next start tries again.

  Its audit is a hash chain: `audit check` names the first row that was changed, removed or moved, put in the middle, or cut off the end, a row with a value its field cannot hold, and rows removed from the start that no prune row names; `zoyyad` runs the same check at start, and `audit list` shows the rows (see [The record of changes](#the-record-of-changes)). The chain has no key. It finds a careless edit of the file or a damaged disk; an account that may write the database, which only root may, can add rows with correct hashes, cut the last rows or rewrite the whole file without `audit check` seeing it. A copy of the chain's end outside the database, which would show that, is not wired yet.

  A log that does not open, or whose last rows were cut off, does not stop `zoyyad`: `status` and `doctor` say why, the two audit commands answer `AUDIT_INVALID` or `LOG_FAILED`, and `config set` changes nothing.
- `zoyyad` prunes the log at start and every 5 minutes: connections and answered questions older than the `retention` setting (default `30d`, read again before each prune) go, and while the log is over 1 GiB the oldest connections go first, also inside the retention. The audit is kept at least a year, up to 200,000 rows: past that a prune removes the oldest audit rows down to 180,000, also when the clock looks wrong, but never a change inside the year; only reads by AI agents and changes older than a year go for size. Its prune row says `reason` `size` and names the rows it removed, so `audit check` still checks, and `doctor` shows when the audit was last pruned for size. When only changes inside the year are left over the limit, the audit is full, and `doctor` fails its `log prune` line until there is room.

  Each account then has a share of a twentieth of the limit for its read rows: an account past its share gets one read row a day for each command and scope, which carries how many reads it folded (`folded`) and when the first of them was (`since`); every other account keeps its usual rows, so one account's flood never takes another's.

  Below the limit the year is measured from the newest audit row, so a clock set ahead when a change is recorded moves it, and the newest 1,000 audit rows are always kept; when the clock looks wrong (a row stamped more than a day ahead of it, or a jump of more than a day while `zoyyad` runs) the prune removes nothing by time and `doctor` shows `log prune: skipped, clock looks wrong`. A clock that is already wrong when `zoyyad` starts, with no row ahead of it, is not seen: the prune can then delete connection rows early. It does not delete audit rows early, because the audit year is measured from the newest audit row; once a change is recorded under that clock, the newest 1,000 audit rows still stay; a prune that finds the clock behind that row leaves the audit whole and `doctor` says so.

  The same connection again within a minute (same program, account, address, port, verdict and the rest) is counted on its row instead of a row of its own. `doctor` shows the last prune and the connection rows the log did not keep since `zoyyad` started; any such row is a fault.
- It runs under systemd as the service above. The command line connects to its socket only when the socket and its folder belong to root and no other account can write the folder, and the process at the other end runs as root.

## Build

```
make gate
```

Needs Go, the release named on the `toolchain` line of `go.mod`. `make gate` builds the command line; `make security` checks the code for known vulnerabilities it reaches (govulncheck, over the network); `go build ./cmd/zoyyad` builds the daemon. `packaging/build.sh VERSION OUT` builds the archives, the deb and rpm packages and `SHA256SUMS` on Linux (with GNU tar, `dpkg-deb`, `rpmbuild` and `curl`); it downloads the DB-IP country database of the month `packaging/country.lock` pins and checks its SHA-256 (`packaging/country.sh pin` moves the pin to the newest month at least 14 days old); `packaging/rehearse.sh` installs, runs, upgrades and removes them on a machine that is thrown away after, as CI does. `packaging/image.sh VERSION OUT IMAGE.tar` makes the container image from those archives (with `buildah` and `skopeo`). A tag `vX.Y.Z` builds the packages into a draft release.

**Minimum release age: 14 days.** Go modules have no minimum release age setting, so every dependency bump is checked by hand to be at least 14 days old; a security fix that needs a younger version is decided case by case.

## License

Zoyya is free and open source under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You can use it
for any purpose, at home or at work. If you change Zoyya and give it to
others, or let them use it over a network, you must share the source code
of your version under the same license.

Want to build Zoyya into a closed-source product, or does your company
not allow AGPL software? A [commercial license](COMMERCIAL_LICENSE.md) is
available. Contributors sign a short
[Contributor License Agreement](CLA.md) once.

The kernel (eBPF) programs in `bpf/` are under the GPL-2.0-only, with the
licence file beside them and a [permission](bpf/LINKING.md) to ship them
inside Zoyya.

The deb and rpm carry DB-IP's IP to Country Lite database under the
[CC BY 4.0](third_party/db-ip/LICENSE):
[IP Geolocation by DB-IP](https://db-ip.com). See
[the attribution](third_party/db-ip/ATTRIBUTION.md) and
`THIRD_PARTY_NOTICES`.

© Sugeng Agung Suganda

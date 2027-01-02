# Changelog

All notable changes to Zoyya are listed here.

## v0.5.0-rc.2

The second release candidate of v0.5.0: a check before a strict mode cuts your own way in, a held hand edit applied with one command, one command that installs the agent skill, long help for every command, and a person's yes at the person check for every change that needs `--yes`. A release candidate is a prerelease for testing; v0.5.0 follows when it has run without a medium or high finding.

### ✨ New

- **A check before a strict mode:** before `silent-deny` or `block-all` takes effect, `zoyyad` looks at how your own session reaches the machine, and the person check names what the mode cuts and what stays. A strict mode does not cut an SSH session over the network. It can cut the next reconnect of a tunnel this machine dials out: WireGuard, a tun device such as Tailscale's, or a relay such as cloudflared or a reverse SSH.
  - `silent-deny` from a session over such a tunnel is refused until an allow rule lets the tunnel reconnect, and the hint names the rules to add. Where `zoyyad` cannot read enough of the tunnel to check it, or an allow rule by host may cover it, the change goes ahead with a warning; so does a move from `block-all` to `silent-deny`.
  - Setting `block-all` from such a session goes ahead with a warning, since it goes back by itself after 60 seconds. Its confirmation from that session, or from one whose way in `zoyyad` could not read, is refused: confirm it at the console.
  - The refusals answer the new error code `LOCKOUT_DENIED` (exit 5). A refusal comes before anything changes. In a real run the lines `your session` and `warning` print after the change; `--dry-run` shows them before. A hand edit of `rules.toml` that applies by itself is not checked.
- **A held hand edit applies with `zoyya import`:** `sudo zoyya import /etc/zoyya/rules.toml`, and the same for `config.toml`, puts a hand edit whose parts are held for a person in force whole. `zoyya status` already named this command, and it was refused.
  - The person check names the mode, every rule added or taken out and every setting that loosens. An edit too large to show whole is refused, with the hint to apply it in parts.
  - A strict mode in the edit gets the check above, judged with the rules of the file.
  - The answer prints the commands that undo the edit and names what no command brings back. JSON has `held`, `no_undo`, `strict` and `waits`.
- **One command for the agent skill:** `zoyya agent skill install` writes the skill that teaches an AI agent to use Zoyya: for Claude Code in `~/.claude/skills`, for Codex, Cursor and Gemini CLI in `~/.agents/skills`. Name one agent, or leave the name out for both folders. `zoyya agent skill uninstall` removes it. `--dry-run` names each file first.
  - Run it without `sudo`, and again after an update of Zoyya. An AI agent may run it too.
  - A file that Zoyya did not write, or that was changed since, is never overwritten or removed: install answers the new error code `SKILL_EXISTS` (exit 8) and writes nothing. The new code `SKILL_FAILED` (exit 5) says that a folder cannot be used, for example because it is a link or belongs to another account.
- **Install with `go install`:** the README has the three lines that build Zoyya from source and install it, and says what such a build lacks. `@latest` gives the newest full release, not this candidate.
- **Long help for every command:** `--help` says what a command does and returns and what its usage words mean, and says Coming soon for a command that is not built. `zoyya schema -o json` has the same text in the new field `long` of each command.
- **Address checks are marked:** on Linux, `zoyya connection list` ends a row with `[address check]` when each of its connects was a UDP connect that sent nothing, as glibc does to sort the addresses of a name. `zoyya connection show` says the same on a line `sent`, and JSON has `address_check: true`. A row without the mark says nothing about its cause.
- **The last verdict of each group:** `zoyya connection list --group` shows, in a new column `LAST VERDICT`, the verdict of each group's newest row and what gave it. JSON has `last_verdict` and `last_decided_by`.
- **The request limit in the schema:** `zoyya schema -o json` states in `request_limit` how many calls `zoyyad` takes from one account: 20 a second, bursts of 40, 8 open connections. The limits themselves are unchanged.

### 🔒 Security

- **Approval flags:** how approval flags are handled was tightened.
- **A security fix in the sensor:** how `zoyyad` decides new connections was tightened. Details follow once people have had time to update.

### 🔧 Changed

- **Changes that need `--yes` also need the person check:** a change of a protected rule, and a removal of more than three rules at once, now ask a person at a terminal to confirm with an admin's password or a typed code, after `--yes`. A caller with no terminal, such as a script, and an AI agent get `NEEDS_PERSON` (exit 6), and the hint names the command a person runs. A script that makes such a change edits `rules.toml` as root instead: `zoyyad` applies the parts that tighten at once and holds the rest for a person. `--dry-run` lists the person's yes among what the change needs.
- **The text you confirm shows the whole change:** the person check leads with the action of a rule, and `zoyya rule edit` also names the rule it changes. `zoyya rule remove` says first how many rules go, how many of them deny or ask, and how many are protected. The text of a note is left out, and the text says so. In one long rule the long values are shortened, each with the number of bytes left out.
  - A host pattern (`--match glob` or `regex`) is not shortened, since its middle can decide what it matches. When a person has to confirm a rule and its pattern does not fit whole in the 512 bytes of the person check, `zoyya rule create`, `zoyya rule edit` and `zoyya import` answer `USAGE` before anyone is asked: shorten the pattern, or split it over two rules. A removal of one rule is never refused for this.
  - A removal of several rules that does not fit is refused the same way: remove them in smaller batches. An import of many rules still runs; its text leads with the counts and ends with `[cut: there is more]` when it is cut.
- **Help says what a flag does:** the help of `--yes` says that the person check confirms the change, never the flag alone. The help of `--allow-dangerous` and `--reveal` says that nothing asks for them yet. The safety lines of `--help`, the text of exit code 6 in `zoyya schema`, the hints of `PROTECTED_TARGET` and `CONFIRM_REQUIRED`, and the agent skill say the same. The skill tells an agent to hand such a command to the person, not to add `--yes`.
- **`--group` has the type `word`:** help and `zoyya schema` called it a `list`, and it always took one value. A program that reads flag types from the schema sees the new type.
- **Lists in one flag:** `--kind` of `zoyya rule list` and `zoyya export` takes values with commas, as its help says. A list flag given twice is still refused, and the message now shows the comma form.
- **Person-only commands that are not built:** to an AI agent, and to a caller Zoyya cannot tell from one, they answer `NEEDS_PERSON` (exit 6) in place of `NOT_BUILT` (exit 1). A person, a script and a `--dry-run` still get `NOT_BUILT`.
- **More lines from `config set mode`:** the answer to a change into `silent-deny` or `block-all`, and to its `--dry-run`, has the lines `cuts`, `stays`, `your session` and `warning`, and JSON has them under `data.strict`.
- **The log moves to version 4:** each connection row gets a count for the address check mark; every row is kept. `zoyyad` copies the log to `zoyya.db-v3` (from v0.5.0-rc.1) or `zoyya.db-v2` (from v0.4.x) before it moves it, and removes that copy at the same start once the moved log checks. An older `zoyyad`, v0.5.0-rc.1 included, refuses a log of version 4. To keep a way back, before you upgrade stop `zoyyad`, copy `zoyya.db`, and start `zoyyad` again: a copy made while it runs can miss the newest rows. To go back, stop `zoyyad`, put that copy in place and install the release you had, which loses what was logged since the copy.
- **`block-all` before it is confirmed:** in the 60 seconds it waits, a running `zoyyad` drops a connection it could not decide in time, as it does once the mode is confirmed. The line `queue full` of `zoyya doctor` says what the kernel does in that time.
- **Two new doctor lines:** `zoyya doctor` shows `dropped sockets`, how many watched UDP sockets could not be judged for the address check mark, as information. Its line `temporary files` fails while a file of an interrupted write is there, and says what to do.

### 🐛 Fixed

- **The undo of a protected rule runs as printed:** the undo commands of `zoyya import`, `zoyya rule create` and `zoyya rule edit` carry `--yes` when the rule they change is protected.
- **Temporary files are cleaned up:** `zoyyad` removes at its start the temporary files that an interrupted write left beside its config files and their last good copies. A link, a folder or a file of another account under such a name stays.
- **Ready after the network is set:** when the sensor fails to load, `zoyyad` first sets its network table to the mode in force, then reports ready.

### 📝 Docs

- The long paragraphs of the README are split under headings.
- Each change of Zoyya now also installs, runs and removes the arm64 packages and archive on an arm64 machine.

## v0.5.0-rc.1

The first release candidate of v0.5.0: managed devices, bytes per program, connections by country, and the command line built on macOS and Windows. A release candidate is a prerelease for testing; v0.5.0 follows when it has run without a medium or high finding.

### ✨ New

- **Managed devices:** `zoyya service management add` links a device to a policy file a company admin signs, with an enrol file (`--enrol FILE`) or a place and at least two admin public keys (`--policy FILE|URL --admin-key main.pub,backup.pub`), and `--ownership company|personal`. It is person-only. `show`, `status`, `update`, `check` and `remove` complete the area. `zoyyad` pulls the policy daily; when its place is down the held policy stays in force. On a managed device `service stop`, `service uninstall` and a second `add` answer the new code `MANAGED_LOCKED` (exit 6), which also replaces `SERVICE_DENIED` for a local change to a managed rule or setting; a check that finds no fresh policy answers the new code `MANAGED_UNREACHABLE` (exit 4). A policy that does not parse, whose signature does not check or whose key is not pinned answers `MANAGED_INVALID`, and one that is not newer than the held policy answers `MANAGED_OUTDATED`; in both cases the held policy stays. The policy fetch is a new network call, listed in the README under "What Zoyya sends or fetches". `show` prints the limit of management and, under it, what this release does not do yet: it sends no report, and on macOS the rules block nothing. The README has a table of what a standard and an admin account can change on each system.
- **Device key:** the first `zoyya service management add` makes a signing key of the device (Ed25519 and ML-DSA-65 together), root's and mode 600 in zoyya's state folder. It never leaves the device and is kept when management ends. `zoyya service management show` and `status` print its fingerprint, and `-o json` adds its public text. It signs nothing yet.
- **The command line on macOS and Windows:** CI builds and tests `zoyya` on macOS and Windows. It can be built from source there; no package is published, and the sensor does not run there yet, which `zoyya doctor` says.
- **The agent skill:** `skills/zoyya/SKILL.md` tells an AI agent how to use Zoyya, in the form of the Komando and Cops skills, true to the commands built.
- **Bytes per program:** `zoyya connection traffic list` lists the bytes your programs sent and received, per minute, hour or day, and `--group program` sums them per program. On Linux the sensor counts each socket's bytes in the kernel and `zoyyad` writes them every 15 seconds. You read your own account's bytes, as with `zoyya connection list`; root reads every account's.
- **Connections by country:** `zoyya connection list --group country` counts the connections per country of their address, the largest first. The country is where the address is registered or routed, not where a person is. It comes from DB-IP's IP to Country Lite database, which the deb and rpm now install under `/usr/share/zoyya/`; Zoyya looks nothing up over the network. Without the database every address is `unknown`, and `zoyya doctor` says the database is missing. IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.
- **At most 64 drops per process:** a process whose flows were dropped 64 times in 10 seconds has its further new flows of those 10 seconds to a destination it was already denied dropped at once, without a decision, so one program the rules hold back cannot keep the queue busy for others. Its flows to other destinations are still decided, so an allowed host stays reachable. These drops are counted in one row per account every 10 seconds.

### 🔒 Security

- **A security fix in the sensor:** a change into `silent-deny` or `block-all` sets the queue before the mode is in force, and `zoyya status` says `degraded` while a strict mode is not in force on the queue. The v0.4.0 known issue of the first half second after such a change is gone. This fix shipped in v0.4.1.

### 🔧 Changed

- **Release candidates:** a tag `vX.Y.Z-rc.N` publishes a prerelease that is never Latest. Its packages carry the version `X.Y.Z~rcN`, so a later `X.Y.Z` installs over it, and its files are named `X.Y.Z-rc.N`.
- **The log moves to version 3:** the traffic table gets an account column, so each account's bytes are kept apart. `zoyyad` copies the log to `zoyya.db-v2` before it moves it and removes that copy once the moved log checks, at the same start. A `zoyyad` of an older release refuses a log of version 3, so to keep a way back, copy `zoyya.db` before you upgrade; to go back, stop `zoyyad`, put that copy in place and install the older release, which loses what was logged since.
- **Every rule has a stable id:** `zoyyad` gives each rule without an id one (`r-` and 16 hex digits) and writes it into `rules.toml`, once, also for a file from before ids. `rule edit`, `rule remove`, their undo lines and their hints name a rule by its id, so removing a rule above it never moves them onto another rule. A hand edit that leaves out a kept rule's id keeps it. New ids are 16 hex digits in place of 8.

### 🐛 Fixed

- **The sensor's state is reported as it is:** when the sensor does not run, `zoyya status` says `degraded` in every mode, not `running`, and `zoyya doctor` fails its `sensor: programs` line. When zoyyad may not load the sensor, `zoyya doctor` gives one line that names the capabilities its service needs, in place of a line per kernel feature that said the kernel was too old. This fix shipped in v0.4.2.
- **A rule's program is checked when the rule is made:** on Linux, `zoyya rule create`, `zoyya rule edit` and `zoyya import` refuse a program or `--via` that is not a full path (a name alone, a relative path, a path that ends in a slash) or that is a link, and say how to find the full path. `zoyya doctor` names each rule stored that way, local or managed, since such a rule matches no program. This fix shipped in v0.4.2.
- **One `sensor: programs` line:** after the sensor stops following a good start, `zoyya doctor` shows only the failed line, not the passing one before it. This fix shipped in v0.4.2.
- **Removing the package reopens the network:** removing the package now reopens the network without a reboot, also on a machine without the `nft` command. This fix shipped in v0.4.3.
- **A hand edit of the strict mode waits for its confirmation:** setting `block-all` by editing `rules.toml` now goes through the same 60-second confirmation as `zoyya config set mode block-all`.
- **The copy from before a migration is removed:** `zoyyad` removes the copy of the log it makes before a schema migration at each start once the log is at the new version and checks, so its connection rows no longer outlive the `retention` setting.
- **The audit row limit is described as it works:** the code comment now says, as the README does, that a prune for size never removes a change from the last year.

## v0.4.3

Removing the package now reopens the network without a reboot. Everyone on v0.4.2 should update.

### 🐛 Fixed

- **Removing the package reopens the network:** removing the package now reopens the network without a reboot, also on a machine without the `nft` command.

## v0.4.2

A rule's program is checked when the rule is made, and status tells you when the sensor is down. Everyone on v0.4.1 should update.

### 🐛 Fixed

- **The sensor's state is reported as it is:** when the sensor does not run, `zoyya status` says `degraded` in every mode, not `running`, and `zoyya doctor` fails its `sensor: programs` line. When zoyyad may not load the sensor, `zoyya doctor` gives one line that names the capabilities its service needs, in place of a line per kernel feature that said the kernel was too old.
- **A rule's program is checked when the rule is made:** on Linux, `zoyya rule create`, `zoyya rule edit` and `zoyya import` refuse a program or `--via` that is not a full path (a name alone, a relative path, a path that ends in a slash) or that is a link, and say how to find the full path. `zoyya doctor` names each rule stored that way, local or managed, since such a rule matches no program.
- **One `sensor: programs` line:** after the sensor stops following a good start, `zoyya doctor` shows only the failed line, not the passing one before it.

## v0.4.1

A security fix for strict mode. Everyone on v0.4.0 should update.

Semver level: PATCH.

### 🔒 Security

- **A security fix in the sensor:** a change into `silent-deny` or `block-all` sets the queue before the mode is in force, and `zoyya status` says `degraded` while a strict mode is not in force on the queue. The v0.4.0 known issue of the first half second after such a change is gone.

### Known issues

- When `zoyyad` fails to start at boot, the network comes up open in every mode until `zoyyad` runs, as in v0.4.0.
- Removing the package on a machine without the `nft` command leaves the queue's table in place until the next reboot, as in v0.4.0.

## v0.4.0

A security update of the Linux program, with one breaking change to `zoyya schema`. Everyone on v0.3.x should update.

Semver level: MINOR under 0.y.z, because the JSON of `zoyya schema` changed shape (below).

### ⚠️ Breaking

- **Breaking: `zoyya schema` is the full catalogue:** its JSON now holds `name`, `version`, `contract`, `global_flags`, `envelope`, `exit_codes` and `error_codes`, and each command has `path`, `usage`, `short`, `example` and `runnable`. Each flag is an object with `name`, `shorthand`, `type` and `usage`. The `command` field of a command is now `path` and starts with `zoyya`, and `global_flags` holds objects in place of names: a program that reads the old fields must change. This is the shape Komando's `schema` has, so one docs generator reads both. A test fails when a command, flag or error code is in the code and not in the catalogue, or the other way round.

### 🔒 Security

- **A security fix in the sensor:** a strict mode keeps the network closed across more stops of the daemon. Details follow once people have had time to update.

### 🔧 Changed

- **`zoyya schema` names v0.5.0** for `update`, `connection traffic list`, the `request` commands, `agent skill install` and `uninstall`, `audit show`, `run` and the mode `ask`.
- **The way out:** `sudo systemctl disable --now zoyyad` opens the network, also in a strict mode. A plain `systemctl stop` keeps a strict mode held but for DNS and localhost.

### 🐛 Fixed

- **A public suffix is a wide host:** a deny rule on a public suffix such as `co.uk` or `github.io` counts as wide and needs a person, like a rule on every host. A change that a person confirms is checked again when it is written, and asks for `--yes` again.
- **A regular expression host ranks by what it names:** it ranks as a regular expression only when it is fixed text or ends with a fixed domain (`.+\.example\.com`). Any other one, also one that matches nearly every host such as `[a-z0-9.-]{2,}`, ranks as any host, so a deny on an address range beats it.
- **The log shows each flow the queue drops:** a flow held back by a rule, the mode or the fail action gets a row with `deny` and what decided it, also when the row of its connect showed allow. Flows dropped in a flood or with the queue full are counted in one row per account and cause every 10 seconds.

### 📝 Docs

- The README has a quick start, links to the site and the docs, and issue and pull request templates. Texts a person reads name the product Zoyya with a capital; commands stay `zoyya`.

### Known issues

- A mode change reaches the queue within half a second. For that long after a change into a strict mode, a connection the full queue cannot hold still passes. Nothing to do by hand: the mode holds after that half second.
- When `zoyyad` fails to start at boot, the network comes up open in every mode until `zoyyad` runs. This is on purpose, so that a failed start cannot lock the machine out. `zoyya status` and `systemctl status zoyyad` show it; fix the cause and run `sudo systemctl restart zoyyad` to close it again.
- Removing the package on a machine without the `nft` command leaves the queue's table in place until the next reboot. It keeps a strict mode closed, but for DNS and localhost. To open the network before the reboot, install `nftables` and run `sudo nft delete table inet zoyya`, or reboot.

## v0.3.1

A security update of the Linux program. Everyone on v0.3.0 should update.

### 🔒 Security

- **Strict modes keep their promise in more situations:** `silent-deny` and `block-all` now keep the network closed around more moments of the daemon's life cycle. Details follow once people have had time to update.

### 🐛 Fixed

- **A full queue in a strict mode drops:** in `silent-deny` and `block-all` a connection the kernel cannot queue is dropped; `silent-allow` still lets it pass.
- **Health says when enforcement is off:** `zoyya status` says `degraded`, and `zoyya doctor` fails its queue line, while a strict mode runs without its queue. The journal says why.
- **Fair limits:** each service and each person has its own limit of new connections a second, so one cannot crowd out the others.
- **Socket lookups:** a failed lookup no longer leaves its socket open.
- **Audit log size:** the audit log is bounded by rows, and `zoyya audit check` reads it in pages.

### Changed

- With `zoyyad` stopped in a strict mode, the way out at the console is `sudo rm -r /sys/fs/bpf/zoyya` and `sudo nft delete table inet zoyya`, or a reboot. Removing the package, or `sudo zoyya service uninstall`, removes the table.

## v0.3.0

**Zoyya blocks: rules decide each connection, and two strict modes hold what no rule allows**

v0.3.0 is a minor release of the Linux program. Each new outgoing connection now waits for a decision by your rules and the mode, and the rule commands, `export` and `import` are built.

Semver level: MINOR, because commands and modes that answered `NOT_BUILT` now work. No command was removed and the JSON keeps its shape.

### ✨ New

- **Each connection is decided:** `zoyyad` holds each new outgoing TCP, UDP, ICMP and ICMPv6 flow until the rules decide it. A flow that a deny or ask rule matches is dropped. A flow nothing decides in 500 ms gets the fail action of the mode.
- **Modes `silent-deny` and `block-all`:** `silent-deny` blocks what no rule allows; `block-all` blocks everything but DNS and localhost, also what a rule allows. `block-all` goes back to the mode before unless the same command confirms it within 60 seconds, also across a crash or a restart.
- **`allow-dns` and `allow-localhost` are in force:** in every mode they let DNS to your resolvers and loopback traffic pass before any rule.
- **The network stays closed in a strict mode while `zoyyad` is gone:** 3 seconds after its last heartbeat the kernel lets only DNS and localhost through. `silent-allow` stays open. At the console, `sudo rm -r /sys/fs/bpf/zoyya` or a reboot opens a closed network. `zoyya doctor` names each limit of this in eight lines `sensor: fail state: …`.
- **Rule commands:** `rule create`, `rule edit`, `rule remove`, `rule list`, `rule show` and `rule check`. Each change gives the command that undoes it. A denied connection names the rule that denied it and that command.
- **`zoyya export` and `zoyya import`:** export writes your rules to a new file; import adds the rules of a zoyya, Little Snitch (`.lsrules`) or LuLu file. A rule zoyya cannot hold as it was meant is skipped and named, never widened.
- **Names from the local resolver:** a program that resolves through systemd-resolved over varlink now gets its own host names.
- **Programs that exit quickly are named** from the file the kernel recorded, when that file was proved before the process started.

### 🔧 Changed

- **Unknown facts read strictly:** when the account, direction, port, host or locality of a connection is not known, a rule limited by it no longer allows; a deny or ask rule decides as deny.
- **Host patterns:** a `*` matches exactly one label (`example.*` matches `example.com`, not `example.foo.net`), and a pattern that matches every name ranks as any host.
- **Nix and Homebrew paths:** a rule for a program in the Nix store or a Homebrew Cellar keeps matching after an upgrade; only the hash and the version are ignored.
- **`hide` and `notify` never pass or deny** a connection; they change only what is shown or told.
- **DNS answers come only from your resolvers,** and each program has a share of queries, so one program cannot crowd out the names of others. `doctor` gains `sensor: complete host names`; `status` gains a `names` line.
- **The eBPF programs stay attached while `zoyyad` restarts,** and an upgrade attaches the new programs before the old ones leave.
- **`zoyyad` is ready only once the fail state of the mode is in force,** at most 30 seconds after it starts.
- **`zoyya schema` names v0.4.0** for `update`, `connection traffic list`, the `request` commands, `agent skill install` and `uninstall`, `audit show`, `run` and the mode `ask`.

New dependencies, each at a release at least 14 days old: `github.com/florianl/go-nfqueue/v2` v2.1.0 (MIT) and `github.com/google/nftables` v0.3.0 (Apache-2.0).

### Known issues

- While `zoyyad` runs but cannot keep up, a packet the kernel cannot queue passes, also in a strict mode. `zoyya doctor` says so in the line `queue full`.
- Host names a program gets through nscd or over D-Bus are not traced: its connections show the address, and a host rule reads the host as not known.
- Connections of a container with its own network namespace are not held for a decision.
- At boot the network is open until `zoyyad` runs, and a `zoyyad` that fails to start at boot leaves it open.
- The mode `ask` and questions for unknown connections are Coming soon. An `ask` rule holds back as deny.
- The packages are attested, not yet signed with a package key.
- The arm64 packages are built and not yet walked on an arm64 machine.
- `connection list --group country` and `--denied` answer `NOT_BUILT`.

### Install

```
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify zoyya_0.3.0_amd64.deb --repo sgnd/zoyya --signer-workflow sgnd/zoyya/.github/workflows/release.yml
sudo apt install ./zoyya_0.3.0_amd64.deb          # Debian, Ubuntu
sudo dnf install ./zoyya-0.3.0-1.x86_64.rpm       # Fedora, RHEL and the like
sudo zoyya service install
```

### Rollback

Rollback: set `sudo zoyya config set mode silent-allow`, install the v0.2.0 package (`sudo apt install --allow-downgrades ./zoyya_0.2.0_amd64.deb` or `sudo dnf downgrade ./zoyya-0.2.0-1.x86_64.rpm`), then remove the programs v0.3.0 left attached with `sudo rm -r /sys/fs/bpf/zoyya` and run `sudo systemctl restart zoyyad`.

## v0.2.0

**Settings that do nothing yet are refused, not stored**

v0.2.0 is a minor release of the Linux program: `zoyya` now says plainly which parts are Coming soon, and no longer accepts a setting that nothing reads yet.

Semver level: MINOR, because `config set` newly refuses settings, JSON gains a `not_in_force` field and `doctor` gains a line.

### ✨ New

- **`settings in force` in `zoyya doctor`:** it says when a settings file sets a key that is not in force yet. That is shown as not installed, not as a fault.

### 🔧 Changed

- **`config set` refuses settings that are not built:** `ask-scope`, `allow-platform`, `allow-installed`, `allow-dns`, `allow-localhost`, `allow-simulators`, `make-rules`, `unknown-network`, `dns.resolver`, `dns.fallback` and `dns.except` now answer `NOT_BUILT` with `KEY: Coming soon`. Nothing is written, also with `--dry-run`. Before, they were stored and did nothing. The keys in force are `profile`, `retention`, `agent-read` and `show-other-users`.
- **Stored settings that are not in force are marked:** `config show`, `config get` and `status` mark such a mode or key "stored, not in force: Coming soon". JSON adds `"not_in_force"`. A key set by hand in the file is kept and marked.
- **Root always keeps a place on the local socket:** other accounts can no longer take every place.
- **"Coming soon" in place of release numbers:** help, `status` and every `NOT_BUILT` message say "Coming soon" for parts not built, and `zoyya schema` in text no longer prints a release column. The JSON `release` field of `zoyya schema` and the `NOT_BUILT` code and exit status stay the same.
- **`zoyya schema` names v0.3.0 for every part not built:** the JSON `release` field keeps its shape; its value for `rule`, `export`, `import`, `update`, `connection traffic list`, `agent skill`, `audit show`, `silent-deny` and `block-all` is now v0.3.0, so it never names a release that lacks the part.

The release workflow and CI also gained evidence, comparison and overhead measurements; they do not change the program.

### Known issues

- Only the mode `silent-allow` is built: nothing is blocked yet. `zoyya config set mode` answers `NOT_BUILT` for every other mode: Coming soon.
- The packages are attested, not yet signed with a package key. Check the file you downloaded against `SHA256SUMS` and with `gh attestation verify`.
- The arm64 packages are built and not yet walked on an arm64 machine.
- A program that ended before `zoyyad` read it shows as `unknown (NAME)`, with the name the kernel gave.
- When connections come faster than `zoyyad` reads them, those past the kernel's buffer get no row; `zoyya doctor` counts them.
- The typed code is weaker than a password: a program that can type into your terminal can answer it. `zoyya status` names the check your machine has.
- `connection list --group country` and `--denied` answer `NOT_BUILT`.

### Install

```
sha256sum --check --ignore-missing SHA256SUMS
gh attestation verify zoyya_0.2.0_amd64.deb --repo sgnd/zoyya --signer-workflow sgnd/zoyya/.github/workflows/release.yml
sudo apt install ./zoyya_0.2.0_amd64.deb          # Debian, Ubuntu
sudo dnf install ./zoyya-0.2.0-1.x86_64.rpm       # Fedora, RHEL and the like
sudo zoyya service install
```

### Rollback

Rollback: install the v0.1.2 package: `sudo apt install ./zoyya_0.1.2_amd64.deb` or `sudo dnf downgrade ./zoyya-0.1.2-1.x86_64.rpm`.

## v0.1.2

**The same program, attested in a job of its own**

v0.1.2 carries the same program as v0.1.1. The release workflow now attests the packages in a job of its own, which only receives the finished files and checks them against `SHA256SUMS` first; the job that builds them no longer holds the signing permission.

### Install

```
sudo apt install ./zoyya_0.1.2_amd64.deb          # Debian, Ubuntu
sudo dnf install ./zoyya-0.1.2-1.x86_64.rpm       # Fedora, RHEL and the like
sudo zoyya service install
```

### Rollback

Install the v0.1.1 package: `sudo apt install ./zoyya_0.1.1_amd64.deb` or `sudo dnf downgrade ./zoyya-0.1.1-1.x86_64.rpm`.

## v0.1.1

**The same program, now with build provenance**

v0.1.1 replaces v0.1.0 with the same program. Its packages, archives and `SHA256SUMS` now carry a build provenance attestation, so you can check that a download was built by this repository's release workflow.

### ✨ New

- **Build provenance:** each deb, rpm, archive and `SHA256SUMS` of a release is attested by the release workflow, after the workflow checked the files against `SHA256SUMS`.

### Known issues

- Only the mode `silent-allow` is built: nothing is blocked yet. `zoyya config set mode` answers `NOT_BUILT` for every other mode, with the release that brings it.
- The packages are attested, not yet signed with a package key. Check the file you downloaded against `SHA256SUMS` and with `gh attestation verify FILE --repo sgnd/zoyya --signer-workflow sgnd/zoyya/.github/workflows/release.yml`.
- The arm64 packages are built and not yet walked on an arm64 machine.
- A program that ended before `zoyyad` read it shows as `unknown (NAME)`, with the name the kernel gave.
- When connections come faster than `zoyyad` reads them, those past the kernel's buffer get no row; `zoyya doctor` counts them.
- The typed code is weaker than a password: a program that can type into your terminal can answer it. `zoyya status` names the check your machine has.
- `connection list --group country` and `--denied` answer `NOT_BUILT`.

### Install

```
sudo apt install ./zoyya_0.1.1_amd64.deb          # Debian, Ubuntu
sudo dnf install ./zoyya-0.1.1-1.x86_64.rpm       # Fedora, RHEL and the like
sudo zoyya service install
```

### Rollback

v0.1.1 is the first published release. To take it off: `sudo zoyya service uninstall`, then `sudo apt remove zoyya` or `sudo dnf remove zoyya`.

## v0.1.0

Tagged, not published on its own: v0.1.1 carries the same program with build provenance.

**See which program on your Linux machine talks to which host**

The first release of zoyya. Its daemon, `zoyyad`, records each outgoing connection on Linux with the program that made it, and `zoyya` lists and explains them, for a person at a terminal and for an AI agent in JSON. It blocks nothing yet: rules, questions, macOS and Windows come in later releases.

### ✨ New

- **Linux packages:** a deb and an rpm for amd64 and arm64, an archive of `zoyya` and `zoyyad`, and `SHA256SUMS`. `sudo zoyya service install` runs `zoyyad` under systemd, as root with five capabilities and a read-only file system outside its own folders.
- **Connection log:** each outgoing TCP or UDP connect over IPv4 and IPv6, and each UDP send with an address, with the account, the program, its parents and the SHA-256 of its file. Needs Linux 5.9 or later with kernel BTF and cgroup v2; tested on 5.15, 6.1, 6.6, 6.12 and 6.18.
- **Host names:** taken from DNS answers, and marked `dns` once `zoyyad` confirmed the name with a lookup of its own, `unconfirmed` until then.
- **`connection list` and `connection show`:** filter by time, text, program, host or direction, group by program, domain or server, and follow new connections until Ctrl-C. Root sees every account; any other account sees its own.
- **The record of changes:** `audit list` and `audit check` read a hash-chained audit of every change, every answer of the person check, and the reads by AI agents, with repeats within a minute counted into one row.
- **Log upkeep:** `zoyyad` prunes the log at start and every 5 minutes by the `retention` setting (default 30 days) and a 1 GiB cap, keeps the audit at least a year and its newest 1,000 rows always, skips the prune when the clock looks wrong, and counts the same connection again within a minute on one row. `doctor` shows the last prune.
- **Per-account limits:** the places on the local socket are shared per person, with a few kept for root.
- **The person check:** `service stop`, `service uninstall` and a setting that loosens need a person's yes, through polkit with an admin's password, or a code typed at the terminal where polkit cannot ask. A caller with an AI agent above it is refused.
- **First use:** `zoyya` alone opens a short menu for a person. `status`, `doctor`, `config show`, `config get` and `config set`, `service install`, `start`, `stop`, `uninstall` and `read`, `version` and `schema` are built.

### Coming soon

- Blocking: rules, the modes that hold back or ask, questions, profiles, host lists and encrypted DNS.
- macOS and Windows.
- `update`, `agent skill install`, `connection traffic list`, `audit show`, `export` and `import`.

### Known issues

- Only the mode `silent-allow` is built: nothing is blocked yet. `zoyya config set mode` answers `NOT_BUILT` for every other mode, with the release that brings it.
- The packages are not signed. Check the file you downloaded against `SHA256SUMS`.
- The arm64 packages are built and not yet walked on an arm64 machine.
- A program that ended before `zoyyad` read it shows as `unknown (NAME)`, with the name the kernel gave.
- When connections come faster than `zoyyad` reads them, those past the kernel's buffer get no row; `zoyya doctor` counts them.
- The typed code is weaker than a password: a program that can type into your terminal can answer it. `zoyya status` names the check your machine has.
- `connection list --group country` and `--denied` answer `NOT_BUILT`.

### Install

```
sudo apt install ./zoyya_0.1.0_amd64.deb          # Debian, Ubuntu
sudo dnf install ./zoyya-0.1.0-1.x86_64.rpm       # Fedora, RHEL and the like
sudo zoyya service install
```

### Rollback

Rollback: `sudo apt purge zoyya` on Debian and Ubuntu, or `sudo dnf remove zoyya` then `sudo rm -rf /etc/zoyya /var/lib/zoyya /sys/fs/bpf/zoyya` on Fedora; from an archive, `sudo zoyya service uninstall` at a terminal. This is the first release, so there is no earlier version to go back to; each of these stops `zoyyad`, removes it from the boot and deletes its rules, settings and log, and nothing outside zoyya's own files changes.

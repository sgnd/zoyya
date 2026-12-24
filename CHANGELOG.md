# Changelog

All notable changes to zoyya are listed here.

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

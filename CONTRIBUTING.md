# Contributing

Thank you for helping. Keep changes small: one change, one pull request.

## Licence of contributions

Zoyya is open source under the [AGPL-3.0](LICENSE), and is also sold under a
[commercial license](COMMERCIAL_LICENSE.md) that pays for its work. Please sign
the [Contributor License Agreement](CLA.md) in your pull request: type its
sentence in the description. Every other author of a commit writes it in a
comment of their own. The check `CLA signed` looks for both. You keep the
copyright of what you wrote.

## What happens to your pull request

The maintainers never merge a pull request from another account. They read it
as a proposal. When they want the change, they make it again in a pull request
of their own, which credits you in a `Co-authored-by:` line and links yours.

## Before you open a pull request

```
make gate
```

The gate runs gofmt, `go vet`, the tests with the race detector, the build, and the notices and licence check. CI runs the same target.

CI also runs `make security`: govulncheck, which fails when the code reaches a known vulnerability in the standard library or a module. It needs the network. When it fails on the standard library, move the `toolchain` line of `go.mod` to the Go release that fixes it.

## Rules

- Write the test first. A change without a test that fails before it and passes after it will be asked for one.
- No code from a project under another licence. Zoyya is written from its own feature list.
- No real secrets, tokens or personal data in code, tests or issues.
- Plain words, short sentences in docs and commit messages.

## Adding a dependency

Zoyya links code of others only under MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause or ISC, and the SQLite source, which is in the public domain. These are permissive and compatible with the AGPL-3.0 and the commercial licence. The list and the reason are in `tools/notices/allow.go`.

1. Use the standard library first. Add a module only when it saves real work.
2. Add it with a pinned version (`go get example.com/mod@v1.2.3`), then `go mod tidy`. Commit `go.mod` and `go.sum`.
3. Run `make notices` and commit `THIRD_PARTY_NOTICES`. It lists every module that is linked into `zoyya` or `zoyyad` on Linux, macOS or Windows, with the systems it is linked on, its licence text and its copyright lines. A module that is only in the module graph is not listed.
4. Run `make gate`. `make notices-check` checks the modules `go.mod` requires against `go.sum` (`go mod verify`), then reads the licence and notice files in every folder of every linked module, from the module cache only. A licence file is one whose name holds `LICENSE`, `LICENCE`, `COPYING` or `EULA`, a text file named after a licence (such as `MIT` or `GPL-3.0.txt`), or any file in a `LICENSES` folder; it must match a known licence text whole. A notice file is `NOTICE`, `COPYRIGHT`, `LICENSING`, `LEGAL` or `PATENTS`, with or without a text extension; it is copied, and it fails the check when it names a licence off the allow list. Files in `testdata` folders are skipped, because no build links them. It fails when one of them is off the allow list or not recognised, when a module has no licence file or is not in the module cache, when `go.sum` is missing, when a `vendor` folder, a `go.work` file or a `replace` directive is in use, and when `THIRD_PARTY_NOTICES` is not what `make notices` writes for the current `go.sum`.
5. In the pull request, name the library, its version and licence, and say why Zoyya needs it.

A module that fails the check is not added. Do not edit the notices file or the allow list to make it pass; a change to the allow list is a policy change of its own.

## Move the country database pin

The deb and rpm carry the month of DB-IP's country database that `packaging/country.lock` pins. DB-IP serves the current month and the one before it, so a pinned month leaves its server on the first day of the second month after it: `2026-12` leaves on 2027-02-01. After that no package builds until the pin moves. The workflow `country-pin` runs each day, fails from 7 days before that day, and also fails when the pinned file is gone or its sums differ.

A maintainer moves the pin once a month, from the 15th on, when the new month is 14 days old:

```
packaging/country.sh pin
ZOYYA_CACHE=$(mktemp -d) packaging/country.sh fetch "$(mktemp)"
make notices
packaging/country.sh check
```

The first line writes the new month and its sums to `packaging/country.lock`. The second downloads the file again and stops when its sums differ. The third writes the month into `THIRD_PARTY_NOTICES`. Commit both files in one pull request.

## Take over an outside pull request

For maintainers. A pull request from another account is never merged. To take a change from one:

1. Read it, and check that its author signed there. A pull request that changes `.github/workflows/cla.yml` changes its own check: read the signatures by hand.
2. Make the change again on a branch of your own. Credit the author in the commit with an email of their GitHub account, and record the signature with the number of the pull request they signed:

   ```
   Co-authored-by: <name> <email>
   CLA-Signed-By: <login> (#<number>, <YYYY-MM-DD>)
   ```

3. Open your pull request with a link to theirs, and ask the author to write the sentence of `CLA.md` in a comment on it. Then re-run the check `CLA signed`: it runs on pull request events, not on comments. It reads the `Co-authored-by:` lines and fails until everyone they name has signed.
4. Close their pull request with a link to yours.

GitHub maps an email to an account without verifying who wrote the commit, so the comment, not the line, is the signature.

## Make a release

- A tag starts `.github/workflows/release.yml`. It takes two forms:
  - `vX.Y.Z` is a release. Its packages carry the version `X.Y.Z`.
  - `vX.Y.Z-rc.N` is a release candidate. Its packages carry the version
    `X.Y.Z~rcN`, which apt and dnf order before `X.Y.Z`, so the release
    upgrades a candidate. Its files are named `X.Y.Z-rc.N`
    (`zoyya_0.5.0-rc.1_amd64.deb`), since GitHub may rename a `~` in an upload.
- `packaging/tag-version.sh` maps a tag to its version and refuses any other
  tag form.
- The workflow builds the packages, attests them and leaves a draft release.
  A candidate's draft is a prerelease and is never marked Latest, so the
  README's install lines keep pointing at the newest release.
- The container image of the command line is made only when the repository
  variable `PUBLISH_IMAGE` is `true`. `release.yml` then pushes it to
  `ghcr.io/sgnd/zoyya` under its version, beside the draft. `latest` moves
  when the release is published (`.github/workflows/image-latest.yml`), never
  for a candidate or a patch of an older minor. When a draft is dropped,
  delete the image of its version too. After the first push, check that the
  package is public: `verify-release` pulls it with no login.
- Before a tag, run the mutation check on the commit to tag, with the last
  tag as base: `sh scripts/mutation.sh <commit> <base>`. First run it with
  `--measure`: it runs up to ten mutants of each changed target file and gives
  the estimate, the mutants still to run times the seconds per mutant
  measured. The run mutates the target files of `scripts/mutation-targets.txt`
  that changed since the base and runs their named tests against each mutant.
  Every mutant must be killed; a mutant that lives gets its test first. A
  changed target file without mutant lines is listed as such in the report;
  give it mutants when its changed lines hold logic. A test run that ends
  unclearly (a signal, a test timeout) is reported and not kept. The script
  keeps results per file under a key of the file, its test files and the Go
  version, and uses its own `GOCACHE`.
- The run happens off this public repository: on a private runner, or locally
  through the maintainers' test gate. It never runs in this repository's
  Actions, and its report is kept private.
- Tags are made with the kit's `release.sh`, never with `git tag` by hand. It
  checks the commit and CI, pushes the tag, waits for the workflow and
  publishes the draft with its notes.
- After a release is published, run the `verify-release` workflow with its
  tag to download, check, install, run and remove it on clean machines.

## Security problems

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) says. Do not open a public issue for it.

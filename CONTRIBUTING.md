# Contributing

Thank you for helping. Keep changes small: one change, one pull request.

## Licence of contributions

zoyya is AGPL-3.0 with a commercial licence on request (`COMMERCIAL-LICENSE.md`). By opening a pull request you confirm that you wrote the change or have the right to submit it, and you grant PT Efolusi Dunia Teknologi the right to distribute it under the AGPL-3.0 and under the commercial licence. Sign your commits with `git commit -s` (Developer Certificate of Origin).

## Before you open a pull request

```
make gate
```

The gate runs gofmt, `go vet`, the tests with the race detector, the build, and the notices and licence check. CI runs the same target.

## Rules

- Write the test first. A change without a test that fails before it and passes after it will be asked for one.
- No code from a project under another licence. zoyya is written from its own feature list.
- No real secrets, tokens or personal data in code, tests or issues.
- Plain words, short sentences in docs and commit messages.

## Adding a dependency

zoyya links code of others only under MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause or ISC, and the SQLite source, which is in the public domain. These are permissive and compatible with the AGPL-3.0 and the commercial licence. The list and the reason are in `tools/notices/allow.go`.

1. Use the standard library first. Add a module only when it saves real work.
2. Add it with a pinned version (`go get example.com/mod@v1.2.3`), then `go mod tidy`. Commit `go.mod` and `go.sum`.
3. Run `make notices` and commit `THIRD_PARTY_NOTICES`. It lists every module that is linked into `zoyya` or `zoyyad` on Linux, macOS or Windows, with the systems it is linked on, its licence text and its copyright lines. A module that is only in the module graph is not listed.
4. Run `make gate`. `make notices-check` checks the modules `go.mod` requires against `go.sum` (`go mod verify`), then reads every licence file in every folder of every linked module, from the module cache only. It fails when one of them is off the allow list or not recognised, when a module has no licence file or is not in the module cache, when `go.sum` is missing, when a `vendor` folder, a `go.work` file or a `replace` directive is in use, and when `THIRD_PARTY_NOTICES` is not what `make notices` writes for the current `go.sum`.
5. In the pull request, name the library, its version and licence, and say why zoyya needs it.

A module that fails the check is not added. Do not edit the notices file or the allow list to make it pass; a change to the allow list is a policy change of its own.

## Security problems

See `SECURITY.md`. Do not use public issues.

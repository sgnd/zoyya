# Contributing

Thank you for helping. Keep changes small: one change, one pull request.

## Licence of contributions

zoyya is AGPL-3.0 with a commercial licence on request (`COMMERCIAL-LICENSE.md`). By opening a pull request you confirm that you wrote the change or have the right to submit it, and you grant PT Efolusi Dunia Teknologi the right to distribute it under the AGPL-3.0 and under the commercial licence. Sign your commits with `git commit -s` (Developer Certificate of Origin).

## Before you open a pull request

```
make gate
```

The gate runs gofmt, `go vet`, the tests with the race detector, and the build. CI runs the same target.

## Rules

- Write the test first. A change without a test that fails before it and passes after it will be asked for one.
- No code from a project under another licence. zoyya is written from its own feature list.
- No real secrets, tokens or personal data in code, tests or issues.
- Plain words, short sentences in docs and commit messages.

## Security problems

See `SECURITY.md`. Do not use public issues.

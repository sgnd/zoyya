# Security policy

## Report a vulnerability

Do not open a public issue for a vulnerability.

Use GitHub's private reporting: the **Security** tab of this repository, then **Report a vulnerability**.

Include the version, the command you ran, what you expected and what happened. A proof of concept helps.

## What to expect

| Step | Target |
|---|---|
| Acknowledge your report | 3 working days |
| First assessment | 10 working days |
| Fix and advisory | agreed with you, by severity |

You will be credited in the advisory unless you ask not to be.

## Supported versions

Until 1.0.0, only the latest release is supported.

## Scope

In scope: the `zoyya` command line, the `zoyyad` daemon and its kernel (eBPF) programs in this repository, its release files and CI workflows, and the site [zoyya.efolusi.com](https://zoyya.efolusi.com).

Out of scope: findings that need access to a machine you already control, and using Zoyya on a network you do not own.

# Security policy

Zorva runs with high privilege on the devices it manages. We take reports
of security problems seriously and thank everyone who sends one.

## Supported versions

Security fixes are made to the latest commit on `main`. The support policy
for published releases has not yet been specified.

| Version | Supported |
|---------|-----------|
| `main` (latest commit) | Yes |
| Published releases | Not yet specified |
| Earlier commits | No |

## Report a vulnerability

Do not report security problems in public issues, discussions or pull
requests.

1. Go to the
   [Security tab of this repository](https://github.com/OpenHATOS/zorva/security).
2. Select **Report a vulnerability**.
3. Write what you found, how to reproduce it, and which part it affects
   (client, server, website or documentation).

GitHub keeps the report private between you and the maintainers.

## What happens next

- We confirm that we received the report within 7 days.
- We tell you if we accept the report, and our plan, within 30 days.
- We fix the problem, publish a GitHub Security Advisory, and credit you,
  unless you ask us not to.

Please give us a reasonable time to release a fix before you disclose the
problem in public.

## Scope

All code in this repository is in scope:

- The client (`client/`): agent, local tools and shared crates
- The server (`server/`): management server and its deployment files
- The documentation website (`web/`) and the GitHub Actions workflows

Problems in third-party dependencies are in scope if they affect Zorva.
Please report them to the upstream project too.

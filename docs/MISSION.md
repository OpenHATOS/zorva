# Zorva: Mission, Vision and Purpose

This document records why Zorva exists, who it is for, and the principles
that guide design decisions. It is written for both human contributors and
AI agents. When a design choice is unclear, use this document to decide.
If a change would conflict with it, raise the conflict; do not work around it.

## Mission

Give families, small businesses, nonprofits and other small organizations
the device management, endpoint protection and secure networking tools that
large enterprises and governments use. Make them open source, self-hostable
and affordable, so that any administrator can keep their devices compliant
with their own policies.

## Vision

A world where strong device security and compliance are not a luxury of
large IT budgets. A parent who manages a household's laptops, the volunteer
who runs IT for a church, and the owner of a ten-person office all have
tools that meet or exceed what enterprise and government IT teams use. They
own those tools, they can inspect the code, and nobody can take them away.

## What Zorva is

Zorva is a unified suite for:

- **Device management (MDM):** enrol devices, define policy, and apply and
  verify configuration.
- **Endpoint protection (EPP):** detect, prevent and report threats on the
  managed device.
- **Secure networking (VPN):** connect managed devices to each other and to
  the resources they need.
- **Compliance:** continuously check each device against the policies,
  practices and baselines that the administrator chooses, and report the
  result.

The suite has two parts:

| Part | What it does | License |
|------|--------------|---------|
| **Client** (agent and local tools on each device) | Enforces and checks policy, protects the device, reports status | MIT OR Apache-2.0 |
| **Server** (management backend) | Central policy, fleet inventory, reporting, enrolment, coordination | AGPL-3.0-or-later |

## Who it is for

Primary users are administrators of **small groups** who do not have an
enterprise IT budget or a dedicated security team:

- Families and households
- Small businesses
- Nonprofits, schools, churches and community groups
- Individuals who want to harden their own devices

The software must still scale up. Nothing in the design should prevent
larger organizations from using it. But when a trade-off must be made,
optimize for the small administrator who has limited time and limited
expertise.

## Guiding principles

These are listed in rough priority order.

### 1. The client is useful on its own

The client tools must give real value **without a server**: offline, not
enrolled, or never registered. A user who only wants to harden and audit one
machine must be able to do so with the client alone.

- Never make a client feature depend on the server when it could work
  locally.
- Local policy must be possible (for example, a policy file on disk), not
  only policy pushed from a server.
- When an enrolled device loses its connection to the server, it continues
  to enforce the last known policy and queues reports until it reconnects.
- The server adds central management, fleet visibility and coordination. It
  does not unlock basic client features.

### 2. Self-hosting is a first-class path

An administrator must be able to self-host the complete system for little
or no additional software cost.

- The self-hosted server is the real product, not a reduced edition.
- Keep deployment simple: few moving parts, sensible defaults, and modest
  hardware requirements (a small VPS or a home server should be enough for
  a small fleet).
- Do not require paid third-party services for core features.

### 3. Meet or exceed enterprise capability

Zorva's feature bar is set by the tools that enterprises and governments
use, not by consumer "family safety" apps. Where public security baselines
and frameworks exist (for example CIS Benchmarks, NIST guidance, DISA
STIGs), Zorva should be able to express, check and report on them.

### 4. Simple for the small administrator

Enterprise capability must not require enterprise staff. Provide good
defaults, ready-made policy templates for common situations, and clear
explanations of what each setting does and why it matters.

### 5. Open, inspectable and trustworthy

Zorva runs with high privilege on people's devices. Its trust comes from
transparency.

- All client and server code is open source.
- A user of a managed device must be able to see that it is managed, and
  what policy applies to it.
- Collect only the data that management and security need. Say what is
  collected and why.
- Security-sensitive code (enrolment, policy signing, update delivery,
  privileged operations) must be reviewed with extra care.

### 6. Respect the license boundary

The two license zones are a design constraint, not only a legal detail.

- Client code (MIT OR Apache-2.0) must **never** depend on server code
  (AGPL-3.0-or-later).
- Code that both sides share, such as protocol definitions, policy schemas
  and common types, must be permissively licensed so the client can use it.
- When you add a dependency, check that its license is compatible with the
  zone it goes into.

## Sustainability model

Zorva is open source first. The project is funded by services, not by
withholding features:

- **Hosted SaaS:** a managed version of the server for those who do not
  want to run it themselves.
- **Consulting and support:** deployment help, policy design, and paid
  support for organizations that want it.

Contributors should not build features that only work in the hosted
service, and should not design the self-hosted server to push users toward
paid offerings.

## Non-goals

- **Covert surveillance.** Zorva is not stalkerware. It does not hide from
  the people who use managed devices, and it does not exist to secretly
  read personal messages, track location without disclosure, or capture
  keystrokes.
- **A proprietary "open core."** Core management, protection and compliance
  features are not reserved for a paid edition.
- **Lock-in.** Administrators must be able to export their data and policy,
  and move between self-hosted and hosted servers.

## How to use this document

- **Contributors and agents:** before you propose or build a feature, check
  it against the guiding principles. Say in the pull request which
  principle a design trade-off favours.
- **Conflicts:** if a request or a task appears to conflict with this
  document, stop and ask the maintainers. Do not silently pick one side.
- **Changes:** this document changes only by deliberate decision of the
  maintainers, through a reviewed pull request.

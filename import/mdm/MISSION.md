# Mission, Vision, and Purpose

This document states why OpenHATOS MDM exists, who it serves, and the principles
that guide design decisions. Human contributors and AI agents should read it
before they plan features, and use it to settle trade-offs that the code and
issue tracker do not answer.

## Mission

Give families, small businesses, nonprofits, and other small organizations
device management and compliance tools that match or exceed what large
enterprises and governments use, as open source software they can run
themselves at little or no software cost.

## Vision

A world where any administrator, whether they manage three family laptops or
three hundred nonprofit workstations, can define how their devices must be
configured and secured, prove that every device follows those rules, and fix
the ones that do not, without an enterprise budget, a vendor lock-in, or giving
up control of their data.

## Who We Serve

| Audience | What they need |
| --- | --- |
| **Families** | Keep household devices patched, encrypted, and safe with little effort. |
| **Small businesses** | Meet customer, insurance, and regulatory expectations without a dedicated IT team. |
| **Nonprofits, schools, and community groups** | Protect sensitive data on donated or mixed hardware with tight budgets. |
| **Independent IT providers and consultants** | Manage many small clients from one tool they can trust and extend. |

The primary user is **the admin**: the person who decides policy for a group of
devices. They may be a parent, an office manager, or a professional, so the
tools must be approachable for a non-specialist and still powerful for an expert.

## What the Project Does

OpenHATOS MDM lets an admin:

1. **Define policy.** Declare the required state of a device, for example
   packages, repositories, Flatpak apps, firmware, disk encryption, and
   security settings. Policies are signed so devices can trust them.
2. **Enforce and remediate.** The device agent applies policy and corrects
   drift, including when the device is offline.
3. **Measure compliance.** Devices report inventory and posture so the admin can
   see which devices comply, which do not, and why.
4. **Act at fleet scale.** Group devices, roll out changes in stages, and keep an
   audit trail of who changed what.

The admin decides what "compliant" means. The project supplies the mechanisms
and sensible defaults; it does not impose one organization's policy on another.

## Product Shape

- **Client (device side):** `mdm-serviced` agent, `mdm` CLI, and `mdm-gui`.
  Licensed `MIT OR Apache-2.0` so they can be installed and embedded anywhere.
- **Server side:** `mdm-api` and the `web/` UI. Licensed `AGPL-3.0-or-later` so
  improvements to hosted versions return to the community.
- **Self-hosting is a first-class deployment**, not a trial edition. A single
  admin must be able to run the server with the published container and Helm
  chart.

## Sustainability Model

The software is free and open source, both client and server. The project is
funded by optional paid services for customers who prefer them:

- **Hosted SaaS** of the server side, for admins who do not want to operate it.
- **Consulting and support**, such as deployment help, policy design, and
  priority support.

Paid offerings sell convenience and expertise, not features. A self-hosted admin
must be able to reach the same compliance outcomes as a SaaS customer.

## Guiding Principles

Use these when you choose between options. They are in priority order.

1. **Admin control and data ownership.** The admin owns their policies, device
   data, and keys. No mandatory phone-home, telemetry, or dependency on a
   project-run service.
2. **Security and trust by default.** Signed policies, hardware-backed device
   identity, least privilege, and safe failure modes. A management tool is a
   high-value target, so it must not weaken the devices it manages.
3. **Enterprise-grade capability, small-team effort.** Match the features of
   enterprise and government tools, but with defaults and workflows that a
   non-specialist can operate.
4. **Respect for the device user.** Be transparent about what is managed and
   collected. Collect only what a policy needs.
5. **Open and standards-based.** Prefer open standards and upstream platform
   tools (for example dnf5, RPM, Flatpak, fwupd, LUKS, TPM 2.0, SELinux) over
   proprietary mechanisms.
6. **Low cost to run.** Modest hardware requirements and simple operations, so
   self-hosting stays practical for small organizations.
7. **No feature paywall.** Do not build features that only work on the hosted
   service, unless the feature is the hosting itself.

## Scope

**In scope:** device enrollment and identity, policy definition and
enforcement, inventory and posture reporting, remediation, fleet grouping and
staged rollouts, audit logging, and secure connectivity between managed devices
and admin-approved resources.

**Out of scope (for now):** content filtering and surveillance of personal
activity, endpoint antivirus engines, and closed or proprietary agent
components. Revisit this list through a documented decision, not ad hoc.

## Current Focus

Linux, starting with Fedora (currently Fedora 45), is the first supported
platform. Other platforms may follow, but new work should first be solid on the
supported platform.

## For AI Agents and Contributors

When a request or design is unclear, check it against this document:

- Does it give the admin more control, or less?
- Would a self-hosted admin get the same result as a SaaS customer?
- Can a non-specialist operate it with the defaults?
- Does it keep the managed device as secure as, or more secure than, before?

If the answer to any of these is "no", raise it before you implement. For build,
test, and coding rules, see [`AGENTS.md`](AGENTS.md) and
[`CONTRIBUTING.md`](CONTRIBUTING.md).

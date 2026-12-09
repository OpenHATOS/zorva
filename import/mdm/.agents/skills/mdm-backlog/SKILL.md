---
name: mdm-backlog
description: Work the OpenHATOS MDM GitHub backlog one issue at a time, from selection through verified closure. Use when asked to pick the next MDM issue, run a backlog campaign, or resume an MDM backlog checkpoint.
---

# OpenHATOS MDM backlog workflow

Use the current [project instructions](../../../AGENTS.md),
[justfile](../../../justfile), and the
[OpenHATOS MDM wiki](https://github.com/OpenHATOS/mdm/wiki) (including
[RFC-0001](https://github.com/OpenHATOS/mdm/wiki/RFC-0001-Private-Access-Mesh-MagicDNS-TLS)).
The backlog is in
[`OpenHATOS/mdm`](https://github.com/OpenHATOS/mdm/issues), organized across
Milestones 1–6 (Fedora Workstation 45 Phases 1–6) and any linked GitHub
Project. Work on one issue at a time. Follow the user's current completion
target and scope.

## Select or resume

1. Reconcile any active issue with GitHub, its branch, and its PR. Check the
   issue and PR for a hold before resuming. Follow
   [Handle a hold](#handle-a-hold) if the hold still applies. Verify reports of
   a merge or a blocker against current GitHub state.
2. When ready to select, read open issues, milestones, native GitHub
   dependencies, and open PRs. Read a candidate's acceptance criteria and
   blockers before claiming it. Prefer useful, clearly scoped work from the
   earliest unblocked phase that can be verified with host unit tests or
   isolated QEMU/KVM VM tests (`just e2e-qemu`). Skip dependency-bot dashboards
   (e.g., Renovate), issues on hold, and work already owned by another PR.
3. Mark the selected item **In Progress** (in any linked project or via issue
   tracking). Use the assigned checkout; when working in separate worktrees,
   base the issue's topic worktree on current `origin/main` (e.g.,
   `feat/issue-<n>-<slug>` or `fix/issue-<n>-<slug>`). Record the issue,
   milestone, branch, worktree, and next verification step so a later turn can
   resume cleanly.

Use native GitHub dependency links when an issue must land before another can
proceed. Use ordinary cross-references for related work. Check for duplicates
before filing a follow-up, use the org issue types (`Feature`, `Bug`, `Task`),
attach the matching milestone, and describe the concrete gap and acceptance
criteria.

## Implement and verify

- When the user requests Sheepdog, use it to coordinate the issue. Apply the
  user's current role preferences (defaulting to Antigravity Argon for
  implementation and pi with DeepSeek Flash for independent review). Reuse
  Sheepdog's cached quota check for one hour per harness. Treat routine agent
  permission prompts as requests to inspect the exact command and approve only
  the authorized scope.
- Keep the patch tied to the acceptance criteria and enforce `AGENTS.md`
  rules:
  - `unsafe_code = "forbid"` workspace-wide; use
    `#[expect(clippy::..., reason = "...")]` rather than bare `#[allow(...)]`.
  - Never panic (`unwrap`, `expect`, unchecked indexing) on untrusted input.
  - Return RFC 9457 Problem Details (`application/problem+json`) for all
    `mdm-api` errors without leaking internal SQL or stack details.
  - Use pure-Rust TLS (`rustls`), never `openssl-sys`, and preserve the
    client/shared (`MIT OR Apache-2.0`) vs server/UI (`AGPL-3.0-or-later`)
    license boundary.
  - **All functional and end-to-end (E2E) tests MUST run strictly inside
    isolated VMs** (QEMU/KVM via `just e2e-qemu`), **never directly on the dev
    workstation**. Only pure unit and in-memory tests (`just ci`) run on the
    host; **never mutate dev workstation packages, systemd units,
    firewall/nftables, dconf, CA trust stores, WireGuard interfaces, or host
    networking**.
- Update affected docs and run the mandatory quality gates:
  - `just ci` (`fmt-check`, `clippy -D warnings`, `doc -D warnings`, `nextest`,
    doctests)
  - `just helm-lint` (when `deploy/helm/` changes)
  - `just web-generate` (when `web/` changes)
  - `cargo deny check` (and `just security` when dependencies or workflows
    change)
  - `bessemer` (`just maturity`)
  - `just e2e-qemu` (when `mdm-service`, `mdm-api`, or Fedora 45 client
    integration changes)
- Record exact commands, results, and any remaining verification gaps.
- Freeze the candidate for independent review when using the Sheepdog
  implementation and review workflow. Address concrete findings and rerun
  checks on the revised candidate. Revisit the plan if the issue requires a
  scope decision that the acceptance criteria do not settle.

## Land and reassess

- Fetch `origin/main` before committing and again before pushing. Incorporate
  new `main` changes and rerun relevant checks if the integration changes the
  candidate. Push the topic branch and open a PR that identifies the issue and
  milestone, and records the verification commands and material limits. Use a
  closing reference such as `Fixes #14` for a complete issue.
- Check live branch rules and required checks for the exact PR head. Review
  actionable CI and review findings (e.g., CodeRabbit, Aikido, SonarCloud), then
  address and reverify them. Respect the distinction between required and
  advisory jobs. Merge only with the user's authorization, matching the
  verified head when merging.
- Verify the PR merged, the issue closed, and any linked project shows
  **Done**. For work that needs no PR, verify the requested outcome before
  recording closure. Count each finished issue once; drafts, held issues, and
  new follow-ups do not count. Report the count and links, then reread the
  backlog and reassess which issue is best to take next. Stop selecting when
  the requested target is reached.

## Handle a hold

When the user requests a pause or an approval hold, stop work on that issue.
If authorized, preserve eligible in-progress work on a linked branch and in a
draft PR. Record the exact hold reason, what was verified, and what remains on
the issue and in the draft. Keep the issue open and clearly marked blocked.
Reassess and pick a different eligible issue only when the user has authorized
continuing past the hold.

# Guidance for AI agents and contributors

Read [docs/MISSION.md](docs/MISSION.md) before you start work. It defines
the purpose of Zorva, who it is for, and the principles that design
decisions must follow.

## Rules that are easy to break by accident

1. **The client works without the server.** Do not make a client feature
   require enrolment, a network connection or a running server when it
   could work locally. Enrolled clients keep enforcing the last known
   policy when they are offline.
2. **License boundary.** Client code is MIT OR Apache-2.0. Server code is
   AGPL-3.0-or-later. Client code must never depend on server code. Shared
   code (protocol, policy schema, common types) must be permissively
   licensed. Check the license of each new dependency against the zone it
   goes into.
3. **No hosted-only features.** Do not build features that work only in the
   hosted SaaS, or that weaken the self-hosted server.
4. **Transparent to the device user.** A managed device must show that it is
   managed and what policy applies. Do not add hidden monitoring.
5. **Small administrators first.** Prefer good defaults, templates and clear
   explanations over options that need expert knowledge.

If a task conflicts with these rules or with docs/MISSION.md, stop and ask.

## Git workflow (temporary)

During early development, work and commit directly on `main`. Do not create
feature branches. This rule will be removed when the project moves to a
branch and pull request workflow.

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
   AGPL-3.0-only. Client code must never depend on server code. Shared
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

## Repository layout

This repository is a monorepo with three parts:

| Folder | Contents | License |
|--------|----------|---------|
| `client/` | Rust Cargo workspace (multi-crate) for the client: agent, local tools and shared crates | MIT OR Apache-2.0 |
| `server/` | Rust Cargo workspace (multi-crate) for the management server | AGPL-3.0-only |
| `web/` | Static documentation website for users and administrators, made with Astro Starlight from Markdown | Content (`web/src/content/`): CC BY 4.0. Site code: MIT |

- `client/` and `server/` are two separate Cargo workspaces, each with its
  own `Cargo.toml` and `Cargo.lock`. There is no workspace at the root.
- Shared crates (protocol, policy schema, common types) go in the `client/`
  workspace, because they must be permissively licensed. `server/` crates
  can depend on `client/` crates with path dependencies. `client/` crates
  must never depend on `server/` crates.
- `docs/` holds the project documents that stay in this repository (see
  below). It is not the documentation website.

## Keep the documentation current

For each code change, find out if the documentation must change too. Do
this before you report the task as complete.

1. **Website (`web/`).** This is the user and administrator documentation.
   If the change has an effect on what a user or an administrator sees or
   does (install, configure, commands, policy settings, screens, error
   messages, behavior), update the pages in `web/` in the same commit or
   pull request as the code.
2. **Wiki.** If the change has an effect on a PRD, RFC, ADR, research page
   or other wiki page, change the wiki. Examples: a design changes during
   implementation, an RFC becomes `implemented`, or a requirement changes.
   - Do not change the wiki before the code change merges. The wiki has
     only one version, and it must agree with `main`.
   - In the pull request body, add a section with the heading
     `## Wiki changes`. List each page to change and the change to make.
     If no wiki change is necessary, write "None".
   - Right after the pull request merges, apply the listed changes to the
     wiki, then add a comment to the pull request with links to the
     changed pages.
   - New proposals (a new PRD, RFC or ADR with the status `draft` or
     `proposed`) are not code changes. You can add them to the wiki at any
     time.
3. If neither the website nor the wiki must change, say so in the pull
   request body or the commit message.

While the temporary git workflow is in effect (see the end of this file),
there are no pull requests. Put the `Wiki changes` list in the commit
message, and apply the wiki changes right after you push the commit to
`main`.

## Design documents live in the wiki

Keep product and design documents in the GitHub wiki
(<https://github.com/OpenHATOS/zorva/wiki>), not in this code repository.
This includes:

- PRDs (product requirements)
- ADRs (architecture decision records)
- RFCs (design proposals)
- Research reports and reference summaries
- Roadmaps, plans and other planning notes

The wiki is a separate git repository with one `master` branch. Every
branch and worktree of the code sees the same, latest version of each
document, and the code history stays free of planning churn.

Only these documents stay in this repository: `README.md`, `AGENTS.md`,
`CLAUDE.md`, `docs/MISSION.md`, the document templates in
`docs/templates/`, the license and policy files
(`CONTRIBUTING.md`, `SECURITY.md` and similar), the user and administrator
documentation website in `web/`, and documentation that must change
together with the code (API references, code comments, docstrings).

### How to edit the wiki

1. Clone it outside this repository's working tree, for example into a
   scratch directory:
   `git clone https://github.com/OpenHATOS/zorva.wiki.git`
2. Add or change the Markdown pages, commit, and push to `master`. Before
   you push, pull and rebase, because other agents and branches write to
   the same wiki.
3. Do not add the wiki as a submodule, and do not copy wiki pages into this
   repository.

### Wiki conventions

Follow the conventions of the `OpenHATOS/mdm` and `OpenHATOS/EEP` wikis:

- **Page names** use hyphens for spaces. The page name becomes the URL, for
  example `RFC-0002-Check-Packs-Security-Baselines.md`.
- **Numbered documents** use a type prefix and a four-digit number:
  `PRD-0001-...`, `ADR-0001-...`, `RFC-0001-...`. Use the next free number
  for that type. Never reuse or change a number.
- **Templates:** make each PRD, RFC and ADR from its template in
  `docs/templates/` (`PRD-Template.md`, `RFC-Template.md`,
  `ADR-Template.md`). Keep every section of the template. If a section
  does not apply, keep the heading and say why. The PRD and RFC templates
  start with a header list that gives the status and the related links.
  The ADR template uses a list of the MADR metadata fields (see below).
- **Reference material:** put summary pages for external sources under a
  `Ref-` prefix, and store source files (such as PDFs) in a subfolder, for
  example `compliance/pdfs/`.
- **Index pages for numbered documents:** each numbered type has one
  index page: `PRD-Index.md`, `ADR-Index.md` and `RFC-Index.md`. The index
  lists every document of that type, in number order, with its status and
  a one-line summary. When you add a numbered document or change its
  status, update its index page. Do not list individual PRDs, ADRs or RFCs
  in `Home.md` or `_Sidebar.md`; those pages link only to the three index
  pages.
- **Navigation for other pages:** when you add any other page, add a link
  with a one-line description to `Home.md`, and add the page to
  `_Sidebar.md` under the correct heading.
- **Links:** link wiki pages by page name without `.md`, for example
  `[RFC-0001](RFC-0001-Example-Title)`. From code, issues and pull
  requests, link with the full wiki URL.

### ADRs use MADR

Write architecture decision records in the
[MADR](https://adr.github.io/madr/) format (Markdown Architectural Decision
Records, version 4). Always use the full template. A copy of it, with
only the change to the metadata given below, is in
`docs/templates/ADR-Template.md` (source:
<https://github.com/adr/madr/blob/4.0.0/template/adr-template.md>). Do not
use the minimal or bare templates.

- Include every section of the full template, in its order: Context and
  Problem Statement, Decision Drivers, Considered Options, Decision
  Outcome (with Consequences and Confirmation), Pros and Cons of the
  Options, More Information. Do not remove the sections that MADR marks
  as optional. If a section does not apply, keep it and say why.
- Keep the MADR metadata fields: status, date, decision-makers,
  consulted and informed. Write them as a list under the title, as in
  `docs/templates/ADR-Template.md`. Do not use YAML front matter.
- Use the MADR status values: `proposed`, `accepted`, `rejected`,
  `deprecated`, or `superseded by ADR-NNNN`. When an ADR is superseded,
  update the status of the old ADR and link the new one. Do not delete
  or rewrite an accepted ADR; write a new ADR that supersedes it.
- Add links to the related issues, RFCs and PRDs in More Information.

Deviations from MADR for this project:

- **Location:** ADRs go in the wiki, not in `docs/decisions/` in this
  repository.
- **File name:** MADR uses `NNNN-title-with-dashes.md`. The wiki is one
  flat folder that holds all document types, so add the type prefix and
  use title case like the other wiki pages: `ADR-0001-Title-With-Dashes.md`.
- **Metadata:** MADR puts the metadata in YAML front matter. The GitHub
  wiki does not hide front matter. It shows the fields as one large
  heading. Thus, ADRs write the same fields as a list under the title.
- **Index:** MADR does not define an index. List each ADR on
  `ADR-Index.md`, as described in the wiki conventions above.

### Writing rules for wiki documents

Each wiki document uses three writing standards. Each standard has its own
area of use.

1. **Requirement keywords: BCP 14
   ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and
   [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)).**
   - Use the keywords MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD,
     SHOULD NOT, RECOMMENDED, NOT RECOMMENDED, MAY and OPTIONAL only in
     capitals, and only with the BCP 14 meaning.
   - Do not write these words in capitals for other meanings.
   - Each PRD and RFC includes the BCP 14 boilerplate paragraph from its
     template.
2. **Requirement syntax: EARS (Easy Approach to Requirements Syntax).**
   - Write each requirement in a PRD or RFC as one EARS statement that
     contains one BCP 14 keyword.
   - For a mandatory requirement, use SHALL or SHALL NOT, as EARS does. Do
     not use MUST or MUST NOT in requirement statements. Use SHOULD, SHOULD
     NOT or MAY for requirements that are not mandatory.
   - The PRD template lists the EARS patterns.
   - Give each requirement an identifier that does not change, for example
     `PRD-0003-R2` or `RFC-0007-R5`.
3. **All other text: ASD-STE100 Simplified Technical English.**
   - Write all other wiki text in ASD-STE100 (Issue 9). This includes
     descriptions, procedures, research reports, ADRs, and the prose
     sections of PRDs and RFCs.
   - The exceptions are requirement statements (rules 1 and 2), quoted
     text, titles of cited documents, code, identifiers, and command
     output.
   - If you have the `asd-ste100` skill, use it to write and check the
     text.
   - The most important STE rules are:
     - Use only approved words, with their approved meaning. For example,
       "make sure", not "ensure", and "use", not "utilize".
     - You can use technical nouns and technical verbs of the subject
       field, for example `server`, `policy`, `enrol` and `deploy`. Use
       one name for one item.
     - Use the active voice and simple verb tenses. Do not use "-ing"
       forms.
     - Write descriptive sentences of no more than 25 words, and
       procedural sentences of no more than 20 words. Write one
       instruction in each step.
     - Do not use semicolons, contractions or Latin abbreviations (write
       "for example", not "e.g.").

The wiki does not exist until its first page is created in the GitHub web
interface. If the clone fails with "Repository not found", ask a maintainer
to create the Home page first.

## Git workflow (temporary)

During early development, work and commit directly on `main`. Do not create
feature branches. This rule will be removed when the project moves to a
branch and pull request workflow.

### Keep up with remote main

Pull changes from `origin/main` before you start work, regularly during
long tasks, and before you push. Check for local changes before you pull
and preserve work in progress. If the histories have diverged, rebase local
commits that you have not pushed or merge `origin/main` into your branch.
Run the relevant checks again after you integrate upstream changes.

### Never force push

Never force push. This includes `git push --force`, `git push --force-with-lease`,
`git push -f`, and any push that rewrites or deletes history on a remote.
This applies to every remote and every branch, including `main`, feature
branches, tags, and the wiki repository (`OpenHATOS/zorva.wiki`).

Only a human user can authorize a force push, and only with a clear and
direct instruction for that specific push. Approval given earlier, approval
for a different branch, or a general request to "clean up" or "fix the
history" does not count. If a push is rejected, pull and rebase or merge
the remote changes. If that is not possible, stop and ask the user. Do not
work around the rejection with a force push.

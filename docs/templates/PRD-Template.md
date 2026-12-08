# PRD-{NNNN}: {Short title of the product need}

- **Status:** {draft | review | approved | delivered | abandoned | superseded by PRD-NNNN}
- **Date:** {YYYY-MM-DD of the last change}
- **Owner:** {name of the person who is responsible for this PRD}
- **Reviewers:** {names}
- **Related:** {links to RFCs, ADRs, research pages, milestones and issues}

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) when, and only when,
they appear in all capitals, as shown here.

<!--
How to use this template:
- Write all text in ASD-STE100 Simplified Technical English, except the
  requirement statements in section 6.
- Write each requirement in section 6 with an EARS pattern and a BCP 14
  keyword.
- Keep all sections. If a section does not apply, keep the heading and
  write why it does not apply.
- Remove these comments when you write the PRD.
-->

## 1. Summary

{Write one paragraph. Say which problem this PRD solves, for which users,
and what the result is for them.}

## 2. Press release

<!--
Optional "working backwards" text. Write a short press release for the day
that this feature is available. Write it for the user, not for developers.
If you do not write a press release, write "Not applicable" and why.
-->

{Two or three short paragraphs. Give the name of the feature, the user
problem, and how the feature solves the problem.}

## 3. Problem

{Give the problem. Give the facts that show that the problem exists:
user reports, issues, research pages, or data. Say what users do at
this time, and why that is not sufficient.}

## 4. Users

<!--
Use the users in docs/MISSION.md. Examples: household administrator,
small business owner, nonprofit volunteer administrator, individual user.
-->

| User | Necessary task | Problem at this time |
|------|------|-----------------|
| {user} | {what the user must do} | {why the user cannot do it now} |

## 5. Goals and non-goals

### Goals

- {A result that this PRD must give.}

### Non-goals

- {A result that this PRD does not try to give, and why.}

## 6. Requirements

<!--
Write each requirement as one EARS statement with a BCP 14 keyword.
Give each requirement an identifier that does not change: PRD-NNNN-R1,
PRD-NNNN-R2. Do not use an identifier again.

EARS patterns:
- Ubiquitous:   The <system> SHALL <response>.
- Event:        When <trigger>, the <system> SHALL <response>.
- State:        While <state>, the <system> SHALL <response>.
- Unwanted:     If <unwanted condition>, then the <system> SHALL <response>.
- Optional:     Where <feature is included>, the <system> SHALL <response>.
- Complex:      While <state>, when <trigger>, the <system> SHALL <response>.
-->

### 6.1 Functional requirements

| ID | Requirement | Priority |
|----|-------------|----------|
| PRD-{NNNN}-R1 | When {trigger}, the {system} SHALL {response}. | {must have / should have / could have} |

### 6.2 Quality requirements

<!-- Security, privacy, performance, reliability, accessibility, operation without a server. -->

| ID | Requirement | Priority |
|----|-------------|----------|
| PRD-{NNNN}-Q1 | While {state}, the {system} SHALL {response}. | {priority} |

## 7. Mission alignment

<!-- Refer to the guiding principles in docs/MISSION.md. -->

- **Client without a server:** {Which parts of this feature operate on the
  client alone? Which parts need the server, and why?}
- **Self-hosting:** {Does the feature operate fully on a self-hosted
  server?}
- **Transparency to the device user:** {What does the user of a managed
  device see?}
- **License zone:** {Which parts go in the client zone (MIT OR
  Apache-2.0), and which parts go in the server zone (AGPL-3.0-or-later)?}

## 8. User experience

{Give the primary tasks of the user, step by step. Add links to mock-ups
or examples.}

## 9. Success measures

| Measure | Target | How to measure |
|---------|--------|----------------|
| {measure} | {value} | {method} |

## 10. Release plan

{Give the milestones and the sequence of the work. Add links to the RFCs
that give the design of each part.}

## 11. Risks

| Risk | Effect | Mitigation |
|------|--------|------------|
| {risk} | {effect} | {mitigation} |

## 12. Open questions

- {A question that a person must answer before the reviewers approve this
  PRD. Give the name of the person who must answer it.}

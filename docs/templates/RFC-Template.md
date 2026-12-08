# RFC-{NNNN}: {Short title of the design}

- **Status:** {draft | discussion | accepted | implemented | rejected | abandoned | superseded by RFC-NNNN}
- **Date:** {YYYY-MM-DD of the last change}
- **Authors:** {names}
- **Reviewers:** {names}
- **PRD:** {link to the PRD that this RFC implements, or "None"}
- **Target milestones:** {links}
- **Tracking issues:** {links}
- **Background research:** {links to wiki research pages}

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in BCP 14
[RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
[RFC 8174](https://www.rfc-editor.org/rfc/rfc8174) when, and only when,
they appear in all capitals, as shown here.

<!--
How to use this template:
- Write all text in ASD-STE100 Simplified Technical English, except the
  requirement statements.
- Write each requirement with an EARS pattern and a BCP 14 keyword (see
  docs/templates/PRD-Template.md for the patterns).
- Keep all sections. If a section does not apply, keep the heading and
  write why it does not apply.
- Remove these comments when you write the RFC.
Source: the Rust RFC template (MIT OR Apache-2.0), with changes.
-->

## 1. Summary

{Write one paragraph that gives the design.}

## 2. Motivation

{Give the problem that this design solves, and for which users. Give
the use cases. If a PRD exists, refer to it. Do not write its text again.}

## 3. Goals and non-goals

### Goals

- {A result that this design must give.}

### Non-goals

- {A result that this design does not try to give, and why.}

## 4. Requirements

<!--
Give each requirement an identifier that does not change: RFC-NNNN-R1,
RFC-NNNN-R2, and so on. Refer to the PRD requirements that each one
implements.
-->

| ID | Requirement | Implements |
|----|-------------|------------|
| RFC-{NNNN}-R1 | When {trigger}, the {component} SHALL {response}. | PRD-{NNNN}-R{n} |

## 5. Guide-level explanation

{Explain the design as if it is already available. Write for an
administrator or a developer who uses it. Give examples: commands,
configuration, screens and error messages.}

## 6. Reference-level explanation

{Give the technical design. Include the components and crates, the data
model, the protocols and APIs, and the behavior in special cases. Refer
again to the examples in section 5 and show how the design makes them
operate.}

## 7. Mission alignment

<!-- Refer to the guiding principles in docs/MISSION.md. -->

- **Client without a server:** {What does the client do when it is not
  enrolled, or when it has no connection to the server?}
- **Self-hosting:** {What does a self-hosted server need for this design?}
- **Transparency to the device user:** {What does the user of a managed
  device see?}
- **License zone:** {List each new or changed crate, and its license zone.
  Make sure that client code does not depend on server code.}

## 8. Security and privacy

{Give the threats, the trust boundaries, the privileged operations, and
the data that the design collects or keeps. Say why the design needs each
data item.}

## 9. Testing

{Give the unit tests, the integration tests, and the end-to-end tests
in a VM. Say how the tests confirm each requirement in section 4.}

## 10. Drawbacks

{Give the reasons not to do this.}

## 11. Rationale and alternatives

- {Why is this design better than the alternatives?}
- {Which other designs did you examine, and why did you reject them?}
- {What is the result if the project does not do this?}

## 12. Prior art

{Give how other products solve this problem. Include enterprise and
government tools, and open-source tools. Give the good and the bad
results.}

## 13. Unresolved questions

- {A question that the RFC discussion must answer before the RFC is
  accepted.}
- {A question that the implementation must answer.}

## 14. Future possibilities

{Give related work that is out of scope for this RFC. If you cannot
find any, write "None".}

## 15. Implementation plan

{Give the order of the work, the milestones, and the tracking issues.}

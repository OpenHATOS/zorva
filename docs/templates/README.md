# Document templates

These templates are for documents in the project wiki
(<https://github.com/OpenHATOS/zorva/wiki>). The templates stay in this
repository so that they change with the project rules in `AGENTS.md`. The
documents that you make from them go in the wiki.

| Template | Document type | Wiki page name |
|----------|---------------|----------------|
| [PRD-Template.md](PRD-Template.md) | Product requirements document | `PRD-NNNN-Title-With-Dashes` |
| [RFC-Template.md](RFC-Template.md) | Design proposal | `RFC-NNNN-Title-With-Dashes` |
| [ADR-Template.md](ADR-Template.md) | Architecture decision record (MADR 4.0.0, full) | `ADR-NNNN-Title-With-Dashes` |

To make a new document:

1. Find the next free number on the index page of the type (`PRD-Index`,
   `RFC-Index` or `ADR-Index`).
2. Copy the template into the wiki clone, with the new page name.
3. Write the document. Follow the writing rules in `AGENTS.md`.
4. Add the document to the index page of its type.

## Sources and licenses

- `ADR-Template.md` is the full template of
  [MADR 4.0.0](https://github.com/adr/madr/blob/4.0.0/template/adr-template.md),
  with one change: the metadata is a list under the title, not YAML front
  matter, because the GitHub wiki shows front matter as a heading. MADR is
  licensed under MIT OR CC0-1.0.
- `RFC-Template.md` is adapted from the
  [Rust RFC template](https://github.com/rust-lang/rfcs/blob/master/0000-template.md),
  licensed under MIT OR Apache-2.0.
- `PRD-Template.md` was written for this project. Its requirement syntax
  uses EARS (Easy Approach to Requirements Syntax) and the BCP 14 keywords
  ([RFC 2119](https://www.rfc-editor.org/rfc/rfc2119),
  [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)). Section 2 uses the
  "working backwards" press release method.

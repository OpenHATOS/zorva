# Changelog

## [0.2.0]

- Adds public enrollment bootstrap endpoints and WireGuard peer provisioning. Shared allocation, ownership, and recovery remain incomplete.
- Adds OCSF event export, signed webhook delivery with persistent retries and dead letters, and an OpenAPI document. Reverse-engineering verdict production remains unfinished.
- Improves selected administrator authorization and transactional audit paths. Multi-tenant isolation, complete role coverage, identity verification and linking, and immutable audit remain unfinished.
- Includes the OpenAPI snapshot in the crate archive for contract tests.
- Compatibility: the Linux default-feature API check found breaking public API changes since 0.1.0.
- Internal crate dependencies are updated to 0.2.0; downstream dependencies may need corresponding updates.

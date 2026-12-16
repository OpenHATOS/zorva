# Changelog

## [0.2.0]

- Adds file-integrity monitoring with filesystem notifications, periodic scans, and local audit events. RPM transaction-aware suppression remains unfinished.
- Adds USB observation and policy-decision reporting; it does not enforce USB access.
- Improves execution-guard coverage and failure reporting, and bounds process-executable hashing.
- Compatibility: the Linux default-feature API check found breaking public API changes since 0.1.0.
- Internal crate dependencies are updated to 0.2.0; downstream dependencies may need corresponding updates.

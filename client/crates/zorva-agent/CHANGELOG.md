# Changelog

## [0.2.0]

- Adds local RPM, Flatpak, and Fedora advisory reporting with explicit unavailable and incomplete states.
- Adds client-side enrollment bootstrap and private management handoff. The server-side allocation and recovery path remains incomplete.
- Adds Windows offline service, status, and report-only baseline work. Windows qualification and release remain separate work.
- Adds USB observation and reporting controls; USB access is not enforced by those controls.
- Reports Windows firewall profile and Defender status as read-only evidence.
- Compatibility: the Linux default-feature API check found breaking public API changes since 0.1.0.
- Internal crate dependencies are updated to 0.2.0; downstream dependencies may need corresponding updates.

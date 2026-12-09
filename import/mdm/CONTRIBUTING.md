# Contributing to OpenHATOS MDM

## Licensing

OpenHATOS MDM uses a split license model:

- **Client & shared crates** (`mdm-core`, `mdm-ipc`, `mdm-service`, `mdm-cli`, `mdm-gui`): dual-licensed under **MIT OR Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`).
- **Server & Web UI** (`mdm-api`, `web/`): licensed under **AGPL-3.0-or-later** (`LICENSE-AGPL`).

Unless you explicitly state otherwise, contributions submitted for inclusion follow the license of the crate or component they modify.

## Pull Request Guidelines

- Use **Conventional Commits** for PR titles (e.g., `feat(api): ...`, `fix(service): ...`, `chore(deps): ...`). Use `!` in the header for breaking changes (`feat!:`).
- Run `just ci`, `just helm-lint`, and `just web-generate` locally before opening a PR.
- For Fedora 45 client/server changes, run the isolated two-VM test (`just e2e-qemu`).
- Never introduce `unsafe` code without an explicit review and documented `// SAFETY:` invariants.

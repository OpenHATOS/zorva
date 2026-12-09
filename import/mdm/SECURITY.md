# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` branch | Yes |
| Latest release | Yes |
| Older releases | No |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities. Report them privately through GitHub Security Advisories:

- [Report a vulnerability](https://github.com/OpenHATOS/mdm/security/advisories/new)

Please include:

- Affected crate, file, endpoint, or command
- Reproduction steps and the commit or version tested
- Expected security impact and any suggested mitigation

## Response Targets

| Milestone | Target |
| --- | --- |
| Initial acknowledgement | 7 days |
| Triage and severity assessment | 14 days |
| Fix or mitigation plan (confirmed issues) | 30 days |

## Disclosure & RustSec

Confirmed vulnerabilities are fixed on `main` and disclosed via a GitHub Security Advisory (crediting the reporter unless anonymity is requested). For vulnerabilities affecting published Rust crates, we coordinate a RustSec advisory (`RUSTSEC-*`) once the patched release is available.

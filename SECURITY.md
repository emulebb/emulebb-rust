# Security Policy

## Supported versions

Security fixes land on the current release line. Report issues on a supported
release or include the exact Nightly build and source revision.

| Version | Security support |
| --- | --- |
| `0.1.2` | Supported from Stable publication |
| `0.1.1` | Supported |
| `0.1.0` | Supported |
| `0.1.0-beta.2` | Supported |
| Nightly builds from `main` | Best effort; report the exact version and source revision |
| `0.1.0-beta.1` and older | Not supported; reproduce on Stable or a current Nightly |

Check [published releases](https://github.com/emulebb/emulebb-rust/releases)
for available builds. Before applying forward upgrades to a supported profile,
the daemon backs up the database and any existing bootstrap TOML. The upgrade
preserves the TOML. If startup rejects the database, keep the original
profile intact and follow the [manual recovery guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/#shutdown-updates-and-rollback).

## Reporting a vulnerability

Use GitHub's [private vulnerability reporting form](https://github.com/emulebb/emulebb-rust/security/advisories/new).
Do not open a public issue for a suspected vulnerability or include secrets,
API keys, private peer addresses, or unsanitized profile data in a report.

Include, where applicable:

- the exact release version or nightly source revision;
- operating system, architecture, and package or container type;
- a minimal reproduction and the expected security boundary;
- the practical impact and whether exploitation needs network or local access;
- sanitized logs, crash input, or packet captures small enough to review.

This policy covers the Rust daemon, embedded WebUI, official packaging and
release workflows, and images published from this repository. Report a defect
in an upstream dependency to that project as well when appropriate, but report
an exploitable eMuleBB integration or configuration weakness here privately.

## Response and disclosure

This is a volunteer project with no guaranteed response SLA. The maintainers
aim to acknowledge a complete report within seven days and provide an initial
assessment within fourteen days. Complex protocol or multi-platform findings
may take longer to reproduce.

Please coordinate public disclosure until a fix or mitigation is available and
affected release artifacts can be identified. The project will credit reporters
who want attribution and will publish an advisory when the impact warrants one.

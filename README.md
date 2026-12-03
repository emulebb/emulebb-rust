<p align="center">
  <img src="https://emulebb.github.io/assets/brand/rust-social-preview.png" alt="eMuleBB Rust, the universal eMule daemon" width="960" height="480" />
</p>

<h1 align="center">eMuleBB Rust</h1>

<p align="center">
  <strong>The universal eMule daemon</strong><br />
  A headless eD2K/Kad client built for resource-efficient sharing, large libraries, and unattended operation. Manage it through its embedded WebUI or authenticated REST API.
</p>

<p align="center">
  <a href="https://github.com/emulebb/emulebb-rust/releases"><strong>Nightly downloads</strong></a> &nbsp;&middot;&nbsp;
  <a href="https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/"><strong>First launch</strong></a>
</p>
<p align="center">
  <a href="#downloads-and-platforms">Platforms</a> &middot;
  <a href="https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-CONTRIBUTING/">Contribute</a> &middot;
  <a href="https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/">REST API</a> &middot;
  <a href="https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/#roadmap">Roadmap</a> &middot;
  <a href="#help-and-security">Help</a>
</p>
<p align="center">
  <a href="https://github.com/emulebb/emulebb-rust/releases"><img src="https://img.shields.io/github/v/release/emulebb/emulebb-rust?include_prereleases&amp;label=nightly" alt="Latest nightly" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/ci.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/ci.yml/badge.svg?branch=main" alt="Rust CI" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/codeql.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL workflow" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/releases"><img src="https://img.shields.io/github/downloads/emulebb/emulebb-rust/total?label=release%20asset%20downloads" alt="Release asset downloads" /></a>
</p>

**Active beta.** Dated nightly prereleases are the current public testing
channel. Prebuilt packages need no Rust toolchain.
[GPL-2.0-only](LICENSE)

The [roadmap](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/#roadmap)
starts with Client qualification, then adds a persistent eD2K/Kad indexer
and focused Arr integration.

## What you can do

<table>
<tr>
<td width="50%" valign="top">
<h3>Search and transfer</h3>
<p>Search eD2K/Kad, add downloads and follow transfer progress from the packaged browser console.</p>
</td>
<td width="50%" valign="top">
<h3>Keep your library seeding</h3>
<p>Share chosen folders, monitor recursive library trees and review hashing as files are added.</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>Automate through REST</h3>
<p>Connect integrations to an authenticated API with a documented OpenAPI contract.</p>
</td>
<td width="50%" valign="top">
<h3>Inspect your client</h3>
<p>Review network status, diagnostics, logs and source-bound package checksums.</p>
</td>
</tr>
</table>

## Downloads and platforms

Choose a runnable asset from the [nightly releases](https://github.com/emulebb/emulebb-rust/releases),
then compare its exact filename against that release's `SHA256SUMS`.
The [platform run guide](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/)
owns installation commands, profile paths, requirements and qualification scope.

| Platform | Choose | Install and run |
| --- | --- | --- |
| Windows | x64 or ARM64 ZIP | [Extract and launch](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#windows-x64-and-arm64) |
| Linux | x64 or ARM64 DEB, AppImage or static-musl tar/zstd | [Choose a Linux variant](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#linux) |
| macOS | Intel or Apple Silicon DMG | [Copy and launch the app](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#macos-intel-and-apple-silicon) |
| Docker / OCI | Linux amd64 or arm64; Ubuntu or Alpine | [Run with persistent volumes](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#containers) |
| Android APK | Universal ARM64 + x86_64; Android 12+ | [Permissions, manual Start and WebUI](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#android-application) |
| Native Android shell | ARM64 or x86_64 tar/zstd | [Shell setup and qualification](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#termux-native-shell) |

The macOS app is unsigned and not notarized. For containers, both
[`ghcr.io/emulebb/emulebb-rust`](https://github.com/emulebb/emulebb-rust/pkgs/container/emulebb-rust)
variants publish versioned tags and moving `nightly` / `nightly-ubuntu` /
`nightly-alpine` aliases; there is no `latest` tag.

**Android.** Choose the signed APK for the app and start its foreground service
manually, including after reboot. Published APK qualification covers Android
API 31–37 emulators. The two native shell archives target API 28 and carry
compile and ELF validation. Termux, Fire OS, broader physical-device coverage,
and 24-hour continuous operation remain open qualification items.
[Android qualification details](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/active/items/RUST-FEAT-056/)

## Get started

1. Follow your [platform's run instructions](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/).
   Keep the complete extracted archive layout, including `webui`.
2. Open **<http://127.0.0.1:20017/>** on the daemon host. The default listener
   is **`0.0.0.0:20017`**. Native packages use the ready key
   **`change_me_123change_me_123change_me_123`**; the APK supplies a generated
   key through **Copy API key** and **Open WebUI**.
3. Review network, incoming and shared-folder settings, then search or add a
   download. Default P2P ports are TCP **20019** and UDP **20020**.

Direct daemon launches keep the profile beside the executable, independently
of the working directory. Select another writable profile with `--profile`.
Desktop launchers, containers and the APK explicitly choose their documented
profile paths. The private `emulebb-rust-settings.toml` owns REST bootstrap
settings; mutable client settings live in the profile database.

Startup may fetch discovery inputs and start configured networking. During beta,
an incompatible database requires an entirely fresh profile; preserve the
stopped old profile, payloads and matching binary for rollback. The
[getting-started guide](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/)
covers everyday operation, shutdown and troubleshooting.

## Use the API

All `/api/v1` routes use the **`X-API-Key`** header. Start with read-only
`GET /api/v1/capabilities` and `GET /api/v1/status`; keep credentials in headers.

- [API consumer guide](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/)
- [OpenAPI contract](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/api/REST-API-OPENAPI.yaml)

The beta API is still evolving; use the contract for your selected build.

<details>
<summary>Android native HTTPS trust</summary>

Native CLI bundles verify certificates and hostnames with packaged Mozilla CA
roots, without a JVM. Android/Termux CA stores and `SSL_CERT_FILE` do not extend
this trust set. Updated roots arrive with new client builds.

</details>

## Develop and contribute

<table>
<tr>
<td width="50%" valign="top">
<h3>Work on the client</h3>
<p>Improve the daemon, browser console, tests or documentation.</p>
<a href="https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-CONTRIBUTING/">Build and validation guide</a> &middot; <a href="CONTRIBUTING.md">Contributing</a>
</td>
<td width="50%" valign="top">
<h3>Find the next change</h3>
<p>Review current work and coordinate an actionable issue before implementation.</p>
<a href="https://github.com/orgs/emulebb/projects/3">Project #3</a> &middot; <a href="https://github.com/emulebb/emulebb-rust/issues">Issues</a>
</td>
</tr>
</table>

## Help and security

- [Troubleshoot startup, listeners and logs](https://emulebb.github.io/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/#common-problems).
- [Report a bug](https://github.com/emulebb/emulebb-rust/issues) with the package
  version and sanitized reproduction steps.
- Follow [private security reporting](SECURITY.md) for vulnerabilities.

Diagnostic bundles are private operator evidence and can contain credentials,
paths, identifiers and logs. Review them before sharing publicly.

## License

[GPL-2.0-only](LICENSE). Dependencies retain their own licenses; see
[third-party notices](THIRD-PARTY-LICENSES.md).

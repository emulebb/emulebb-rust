<p align="center">
  <img src="https://emulebb.org/assets/brand/rust-social-preview.png" alt="eMuleBB Rust, the universal eMule daemon" width="960" height="480" />
</p>

<h1 align="center">eMuleBB Rust</h1>

<p align="center">
  <strong>The universal eMule daemon</strong><br />
  A headless daemon that acts as an eD2K and Kad client. Use its WebUI or authenticated REST API to find, download, and share files. Run it on an Android phone, a PC, a NAS, or Linux on IBM Z.
</p>

<p align="center">
  <a href="https://github.com/emulebb/emulebb-rust/releases"><strong>📦 Downloads</strong></a> &nbsp;&middot;&nbsp;
  <a href="https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/"><strong>▶ First launch</strong></a>
</p>
<p align="center">
  <a href="#downloads-and-platforms">Platforms</a> &middot;
  <a href="https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-CONTRIBUTING/">Contribute</a> &middot;
  <a href="https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/">REST API</a> &middot;
  <a href="https://emulebb.org/emulebb-tooling/products/emulebb-rust/#roadmap">Roadmap</a> &middot;
  <a href="#help-and-security">Help</a>
</p>
<p align="center">
  <a href="https://github.com/emulebb/emulebb-rust/releases"><img src="https://img.shields.io/github/v/release/emulebb/emulebb-rust?include_prereleases&amp;label=release" alt="GitHub release version" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/ci.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/ci.yml/badge.svg?branch=main" alt="Rust CI" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/codeql.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL workflow" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/releases"><img src="https://img.shields.io/github/downloads/emulebb/emulebb-rust/total?label=release%20asset%20downloads" alt="Release asset downloads" /></a>
</p>

Choose the [latest Stable release](https://github.com/emulebb/emulebb-rust/releases/latest) for everyday use. Dated Nightly prereleases
are available for public testing. Prebuilt packages need no Rust toolchain.
[All releases](https://github.com/emulebb/emulebb-rust/releases) · [GPL-2.0-only](LICENSE)

## Client improvements in 0.1.2

- If a verified file fails to reach its destination, fix the folder or free
  disk space, then choose **Retry delivery** in the download details. You
  can keep the verified file without downloading it again.
- When your public IP address changes, the daemon rechecks how peers can
  reach you and refreshes the contact details it publishes on Kad.
- Bring your own `server.met` or `nodes.dat` in **Servers** or **Kad**. Each
  upload accepts up to 8 KiB. To stop automatic downloads of missing lists,
  turn off **Fetch initial discovery lists automatically** and restart.
- In **Settings**, adjust **Kad publishing packets per second** (2–128)
  and **Maximum Kad Buddy slots** (0–8) while the daemon runs. The daemon
  uses less capacity on constrained hosts or busy networks. Zero Buddy
  slots stops hosting other peers. You can still use a Buddy yourself.
- Turn off **Remember Kad Buddies across restarts** to clear saved
  candidates without interrupting a live connection. The default keeps up
  to 16 hints for 14 days. Kad verifies each peer again before use.
- Open **Diagnostics** to check for overdue Kad announcements, blocked
  peer traffic, storage waits and slow database work. A publication
  acknowledgement means a peer accepted a store. Confirm discovery with
  a search from another client.

## WebUI on desktop and phone

Manage the same download queue in a desktop browser or on a phone. Both use
the same links for downloads, searches, and library files. These screenshots
show the 0.1.1 WebUI in its default dark theme with example data. Follow the
[Getting Started guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/)
for setup and the WebUI walkthrough.

<p align="center">
  <a href="resources/readme/desktop-downloads.png"><img src="resources/readme/desktop-downloads.png" width="670" alt="eMuleBB Rust desktop WebUI showing the Downloads table with transfer progress, rates, and sources" /></a>
  <a href="resources/readme/phone-downloads.png"><img src="resources/readme/phone-downloads.png" width="215" alt="eMuleBB Rust phone WebUI showing the same Downloads table and compact navigation" /></a>
</p>

## Downloads and platforms

Run the same eD2K/Kad daemon on a desktop, Linux server, Raspberry Pi, NAS,
Android phone or TV. Open **Complete package index** on the release page for
all available downloads, file sizes and hashes. Check your download against
the release's `SHA256SUMS` before installing.
[GitHub Releases](https://github.com/emulebb/emulebb-rust/releases)

| Where you run it | CPU | What to download |
| --- | --- | --- |
| **🖥 Windows (64-bit)** | x64, ARM64 | Portable ZIP or Scoop manifest |
| **🖥 Windows 10 (32-bit)** | x86 | Portable ZIP when listed in the release |
| **Debian and Ubuntu** | x86_64, ARM64 | DEB and AppImage builds for both CPUs |
| **Portable Linux** | x86_64, ARM64 | Standalone static musl archive (`.tar.zst`) |
| **Fedora** | x86_64, ARM64 | RPM |
| **Arch Linux** | x86_64, ARM64 | Pacman package (`.pkg.tar.zst`), including Arch Linux ARM when listed in the release |
| **🖥 IBM Z Linux** | s390x | GNU/Linux portable archive (`.tar.zst`) when listed in the release |
| **LoongArch Linux** | LoongArch64 (`loong64`) | GNU/Linux portable archive (`.tar.zst`) when listed in the release |
| **Other GNU/Linux ports** | ARMv7 hard-float, i686, RISC-V64, PPC64LE | Use a matching GNU archive only if listed in the selected release |
| **Alpine Linux** | x86_64, ARM64 | Alpine APK package and matching signing key |
| **OpenWrt routers** | x86_64, ARM64 | OpenWrt APK for `x86/64` or `armsr/armv8` firmware |
| **macOS** | Intel, Apple Silicon | DMG for your CPU, or a Universal2 DMG for both when listed |
| **📱 Android phones, Android TV, and compatible Fire TV** | ARMv7, ARM64, x86_64 | Android 9+ APK for your CPU when listed, or the universal APK |
| **Android command line** | ARM64, x86_64 | Native shell tar/zstd archive |
| **Chromebook** | x64, ARM64 | Crostini DEB or static musl archive, or the signed APK on eligible ChromeOS devices. Check the setup guide for current testing coverage. |
| **Docker on Linux** | amd64, arm64 | Debian 13 or Alpine OCI image on GitHub Container Registry |
| **Docker Compose on Linux** | amd64, arm64 | Plain Compose bundle pinned to the Debian image |
| **🗄 NAS with Docker Compose** | amd64, arm64 | NAS Compose bundle pinned to the Alpine image |

**Install and run.** Follow the
[platform guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/)
for profile paths, storage access, and 24/7 operation. The macOS DMGs are
unsigned and unnotarized. On Android, open the app and start its foreground
service after installation or reboot.
[Chromebook setup and storage](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#chromebook)
covers Crostini and ChromeOS Android, with separate profiles for each runtime.

**Android APKs.** For 0.1.2, choose the APK that matches your Android system
(`arm64-v8a`, `armeabi-v7a` or `x86_64`). If you are unsure, choose the universal APK.
Install a newer GitHub APK over your existing GitHub app to keep the profile.
The planned ARM64 F-Droid package would use a different signing key.
Switching stores requires uninstalling first and deletes app data. Back up your files before
switching.

**Choose by evidence.** The Android APK passed on x86_64 emulators across
API 28–37 for [Stable 0.1.1](https://github.com/emulebb/emulebb-rust/releases/tag/rust-v0.1.1).
Check the selected release's candidate manifest for test coverage. The Android
shell archives have separate compile and ELF checks.
[Android, NVIDIA SHIELD and Fire TV device compatibility](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#android-9-and-tv)

**Run in a container.** Pull
[ghcr.io/emulebb/emulebb-rust](https://github.com/emulebb/emulebb-rust/pkgs/container/emulebb-rust)
using an immutable digest or choose a published version tag. Check the Nightly
release notes for the exact image digests. The `nightly` and `nightly-debian`
tags use Debian 13. Use `nightly-alpine` for Alpine. For routed VPN setups, check
the release table for the Gluetun Compose bundle.
[Direct and Gluetun Compose setup](packaging/docker/SETUP.md)

## What you can do

<table>
<tr>
<td width="50%" valign="top">
<h3>🔎 Search and transfer</h3>
<p>Search eD2K/Kad, add downloads and follow transfer progress from the packaged browser console.</p>
</td>
<td width="50%" valign="top">
<h3>📁 Keep your library seeding</h3>
<p>Share chosen folders, monitor recursive library trees and review hashing as files are added.</p>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<h3>⚙ Automate through REST</h3>
<p>Connect integrations to an authenticated API with a documented OpenAPI contract.</p>
</td>
<td width="50%" valign="top">
<h3>📊 Inspect the daemon</h3>
<p>Review network status, diagnostics, logs and source-bound package checksums.</p>
</td>
</tr>
</table>

## Built to run unattended

- **Large libraries.** A 0.1.1 development build passed a Linux x64 test at **1 GiB** with one CPU, zero swap, **100,000 shared files**, and **100,000 retained download jobs**. It completed a hash-verified transfer while hashing shared files and preserved the job history across restart. [1 GiB test results](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7828461865)
- **512 MiB on Linux x64.** A separate 0.1.1 development build passed with **50,000 shared files**, **100,000 retained download jobs**, one CPU, and zero swap. It verified the transfer hash, watched-folder changes, and catalog recovery after restart. [512 MiB test results](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7828920846)
- **Constrained Linux hosts.** Native x64 and ARM64 development builds passed the 30-minute **256 MiB** test with one CPU, no swap, 1,000 shared files, and 1,000 retained jobs. Both resumed a verified partial after restart and recovered a delivery after the destination ran out of inodes. [x64 test results](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7824488628) · [ARM64 test results](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7829908337)
- **Repeatable releases.** [GitHub Actions](https://github.com/emulebb/emulebb-rust/actions) runs CI, builds packages, and checks release candidates. GitHub Releases provides checksums, SBOMs, and qualification reports alongside supported packages.
- **Dependency maintenance.** [Dependabot](.github/dependabot.yml) opens update PRs. CI and [CodeQL](.github/workflows/codeql.yml) help review them before release.

## Get started

1. Follow your [platform's run instructions](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/).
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

Startup may fetch discovery inputs and start configured networking.

**To upgrade**, stop the old daemon and start the new version with the same
profile. Schema 156 opens directly. For schemas 147–155, the daemon backs up
the database and any existing bootstrap TOML before upgrading the database
and saved settings. The TOML stays unchanged. For earlier schemas, keep
the original profile and start with a fresh one. The
[getting-started guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/)
covers everyday operation, shutdown and troubleshooting.

Before manual rollback, stop the daemon and close other profile tools. In
the original profile, copy the UUID from the chosen
`.emulebb-upgrade-<UUID>/backup` directory name. Run
`emulebb-rust --profile PATH check-backup UUID` before moving any files.
This offline check verifies the database, profile identity and optional
bootstrap. The file timestamp is only a hint about the age of saved progress.
Keep external payloads in place and use the matching earlier binary for
restoration. The check leaves files untouched and cannot verify payloads.

## Use the API

All `/api/v1` routes use the **`X-API-Key`** header. Start with read-only
`GET /api/v1/capabilities` and `GET /api/v1/status`; keep credentials in headers.

- [API consumer guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/)
- [OpenAPI contract](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/REST-API-OPENAPI.yaml)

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
<a href="https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-CONTRIBUTING/">Build and validation guide</a> &middot; <a href="CONTRIBUTING.md">Contributing</a>
</td>
<td width="50%" valign="top">
<h3>Find the next change</h3>
<p>Review current work and coordinate an actionable issue before implementation.</p>
<a href="https://github.com/orgs/emulebb/projects/3">Project #3</a> &middot; <a href="https://github.com/emulebb/emulebb-rust/issues">Issues</a>
</td>
</tr>
</table>

## Help and security

- [Troubleshoot startup, listeners and logs](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/#common-problems).
- [Report a bug](https://github.com/emulebb/emulebb-rust/issues) with the package
  version and sanitized reproduction steps.
- Follow [private security reporting](SECURITY.md) for vulnerabilities.

Diagnostic bundles are private operator evidence and can contain credentials,
paths, identifiers and logs. Review them before sharing publicly.

## License

[GPL-2.0-only](LICENSE) covers the app and its original
[donkey launcher artwork](resources/icons/donkey-512.png). You may redistribute
and modify them under that license. The Android launcher and store icon use
the same 512 px PNG. Dependencies retain their own licenses. See the
[third-party notices](THIRD-PARTY-LICENSES.md).

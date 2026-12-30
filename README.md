<p align="center">
  <img src="resources/icons/donkey-256.png" width="104" height="104" alt="" />
</p>

<h1 align="center">eMuleBB Rust</h1>

<p align="center">
  <strong>The universal eMule daemon for eD2K and Kad</strong><br />
  Keep downloads moving and your library available while you're away.<br />
  Run one lightweight Rust daemon on a PC, NAS, server or Android device.<br />
  Manage it from a browser or the authenticated REST API.
</p>

<p align="center">
  <a href="https://github.com/emulebb/emulebb-rust/releases/latest"><strong>Download Stable</strong></a> &nbsp;·&nbsp;
  <a href="#get-started"><strong>Quick start</strong></a> &nbsp;·&nbsp;
  <a href="packaging/docker/SETUP.md"><strong>Docker</strong></a> &nbsp;·&nbsp;
  <a href="https://emulebb.org/emulebb-tooling/products/emulebb-rust/"><strong>Documentation</strong></a>
</p>

<p align="center">
  <a href="https://github.com/emulebb/emulebb-rust/releases/latest"><img src="https://img.shields.io/github/v/release/emulebb/emulebb-rust?label=Stable&amp;sort=date&amp;style=flat-square&amp;color=188679" alt="Latest Stable release" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/releases"><img src="https://img.shields.io/github/downloads/emulebb/emulebb-rust/total?label=asset%20downloads&amp;style=flat-square&amp;color=28669E" alt="GitHub release asset downloads" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/nightly.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/nightly.yml/badge.svg?branch=main" alt="Nightly build status" /></a>
<br />
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/ci.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/ci.yml/badge.svg?branch=main" alt="Rust CI on main" /></a>
  <a href="https://github.com/emulebb/emulebb-rust/actions/workflows/codeql.yml"><img src="https://github.com/emulebb/emulebb-rust/actions/workflows/codeql.yml/badge.svg?branch=main" alt="CodeQL on main" /></a>
  <a href="https://github.com/emulebb/emulebb-tooling/actions/workflows/docs-site.yml"><img src="https://github.com/emulebb/emulebb-tooling/actions/workflows/docs-site.yml/badge.svg?branch=main" alt="Documentation build on main" /></a>
</p>

<p align="center">
  <a href="#downloads-and-platforms">Platforms</a> ·
  <a href="#built-to-run-unattended">Engineering</a> ·
  <a href="#measured-workloads">Scalability</a> ·
  <a href="#use-the-api">REST API</a> ·
  <a href="#develop-and-contribute">Contribute</a> ·
  <a href="#help-and-security">Help</a>
</p>

## WebUI on desktop and phone

<p align="center">
  <a href="resources/readme/desktop-downloads.png"><img src="resources/readme/desktop-downloads.png" width="670" alt="Desktop Downloads table with categories, rates, progress and available sources" /></a>
  <a href="resources/readme/phone-downloads.png"><img src="resources/readme/phone-downloads.png" width="215" alt="The same download queue with compact navigation and per-file controls on a phone" /></a>
</p>

These views use the 0.1.2 WebUI with example data. Close the browser and
transfers continue while the daemon runs. [Take the tour](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/).

## What you can do

- 🔎 **Find a file.** Search eD2K and Kad, inspect reported sources or paste several eD2K links. See which downloads were added and which need attention.
- 📥 **Follow a download.** Check why a job is waiting, view its sources and change its name before delivery. Recover a verified file after freeing space.
- 📚 **Share a library.** Select folders, monitor changes and review indexing progress without starting a full rescan for each change.
- 🛡️ **Control connectivity.** Select a network interface, check TCP and UDP reachability separately and see when VPN Guard has blocked peer traffic.
- 🔌 **Integrate your tools.** Use the [OpenAPI contract](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/REST-API-OPENAPI.yaml) to build a dashboard or manage transfers remotely.

## Built to run unattended

| When you need to… | How the daemon helps |
| --- | --- |
| Keep a small host responsive | Asynchronous Rust tasks schedule networking and storage independently. Bounded queues apply backpressure when a worker is busy. Events and deadlines wake work as needed. |
| Resume after a restart | SQLite transactions keep related changes together. The daemon checks saved download state against local files before reusing verified data. |
| Manage a large library | Incremental indexing, shared in-memory lookups and paginated API reads reduce repeated work. Indexed IPv4 filters let the daemon check a peer without walking the whole filter list. |
| Recover connectivity | The daemon rechecks reachable routes after an address change. During widespread Kad silence, it temporarily protects affected contacts and sends paced recovery probes. |
| Maintain a headless installation | One daemon package includes the WebUI and authenticated API. Automated tests cover regression cases, protocol interactions, upgrades and package startup on selected platforms. |

[Architecture](https://emulebb.org/emulebb-tooling/products/emulebb-rust/design/architecture/) ·
[Networking and security](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-NETWORKING/) ·
[CI results](https://github.com/emulebb/emulebb-rust/actions)

## Measured workloads

On Linux x64, a 0.1.1 development build handled **100,000 shared files and
100,000 retained download jobs** with **one CPU, 1 GiB RAM and zero swap**.
A transfer progressed during hashing and passed SHA-256 verification.
After restart the catalog reloaded in about 46 seconds.

| Host limit | Workload | Evidence |
| --- | --- | --- |
| 1 GiB | 100,000 files · 100,000 retained jobs | [Scan, transfer and warm reload](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7828461865) |
| 512 MiB | 50,000 files · 100,000 retained jobs | [Watched folders and restart](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7828920846) |
| 256 MiB | 1,000 files · 1,000 retained jobs | [Linux x64](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7824488628) and [ARM64](https://github.com/emulebb/emulebb-rust/issues/351#issuecomment-7829908337) resumed a partial download during 30-minute tests |

The two larger fixtures held 99,000 completed, 900 stopped and 100 queued
jobs. They measured one additional active transfer. Memory use and throughput
depend on file sizes, peers and storage. [Workloads, versions and limits](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-SCALABILITY/).

## Client improvements in 0.1.2

- **Downloads** distinguishes automatic delivery retries from a manual **Retry delivery** action. Fix the folder or free space first. If a peer offers a second eligible file, the client can negotiate it on the same connection.
- **Servers** and **Kad** accept local `server.met` and `nodes.dat` files up to 8 KiB. **Android** starts without automatic list downloads. Other builds fetch missing lists by default. Change **Fetch initial discovery lists automatically** in **Settings** and restart. List providers see your IP address.
- **Settings** lets you adjust **Kad publishing packets per second** (2–128) and **Maximum Kad Buddy slots** (0–8) live. Zero slots stops hosting other peers. You can still use a Buddy yourself. Turn off **Remember Kad Buddies across restarts** to clear saved candidates.
- **Diagnostics** shows overdue Kad work, connection limits and storage waits. An acknowledgement means a peer accepted a publication. Check discovery independently.

[Release notes](https://github.com/emulebb/emulebb-rust/releases) · [Operating guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/)

## Downloads and platforms

Choose the [latest numbered Stable release](https://github.com/emulebb/emulebb-rust/releases/latest)
for regular use. Dated [Nightly prereleases](https://github.com/emulebb/emulebb-rust/releases)
are available for testing. Prebuilt packages need no Rust toolchain.

Run the same eD2K/Kad daemon on a desktop, Linux server, Raspberry Pi, NAS,
Android phone or TV. Open **Complete package index** on the release page for
all available downloads, file sizes and hashes. Check your download against
the release's `SHA256SUMS` before installing.
[GitHub Releases](https://github.com/emulebb/emulebb-rust/releases)

| Where you run it | CPU | What to download |
| --- | --- | --- |
| **Windows (64-bit)** | x64, ARM64 | Portable ZIP or Scoop manifest |
| **Windows 10 (32-bit)** | x86 | Portable ZIP when listed in the release |
| **Debian and Ubuntu** | x86_64, ARM64 | DEB package |
| **Portable Linux** | x86_64, ARM64 | AppImage for compatible GNU/Linux systems or a static musl archive (`.tar.zst`) |
| **Fedora** | x86_64, ARM64 | RPM |
| **Arch Linux** | x86_64, ARM64 | Pacman package (`.pkg.tar.zst`), including Arch Linux ARM when listed in the release |
| **IBM Z Linux** | s390x | GNU/Linux portable archive (`.tar.zst`) when listed in the release |
| **LoongArch Linux** | LoongArch64 (`loong64`) | GNU/Linux portable archive (`.tar.zst`) when listed in the release |
| **Other GNU/Linux ports** | ARMv7 hard-float, i686, RISC-V64, PPC64LE | Use a matching GNU archive only if listed in the selected release |
| **Alpine Linux** | x86_64, ARM64 | Alpine APK package and matching signing key |
| **OpenWrt routers** | x86_64, ARM64 | OpenWrt APK for `x86/64` or `armsr/armv8` firmware |
| **BSD** | x86_64, ARM64 | Check the [BSD platform guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/#bsd-native-packages) for OS and package combinations listed in your release |
| **macOS** | Intel, Apple Silicon | DMG for your CPU, or a Universal2 DMG for both when listed |
| **Android phones, Android TV, and compatible Fire TV** | ARMv7, ARM64, x86_64 | Android 9+ APK for your CPU when listed, or the universal APK |
| **Android command line** | ARM64, x86_64 | Native shell tar/zstd archive |
| **Chromebook** | x64, ARM64 | Crostini DEB or static musl archive, or the signed APK on eligible ChromeOS devices. Check the setup guide for current testing coverage. |
| **Docker on Linux** | amd64, arm64 | Debian 13 or Alpine OCI image on GitHub Container Registry |
| **Docker Compose on Linux** | amd64, arm64 | Plain Compose bundle pinned to the Debian image |
| **Synology DSM and QNAP QTS** | x86_64, ARM64 | SPK for DSM or QPKG for QTS when listed. Package checks cover structure. Check device installation evidence before use. |
| **NAS with Docker Compose** | amd64, arm64 | NAS Compose bundle pinned to the Alpine image |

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
using an immutable digest or choose a published version tag. Check the selected
release notes for the exact image digests. The `nightly` and `nightly-debian`
tags use Debian 13. Use `nightly-alpine` for Alpine. For routed VPN setups, check
the release table for the Gluetun Compose bundle.
[Direct and Gluetun Compose setup](packaging/docker/SETUP.md)

## Get started

1. Restrict management access to trusted hosts before first launch.
   Follow your [platform's run instructions](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/).
   Keep the complete extracted archive layout, including `webui`.
   To supply your own server and Kad lists, [disable automatic list downloads](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-GETTING-STARTED/#use-local-discovery-files) before the first launch.
2. Open **<http://127.0.0.1:20017/>** on the daemon host. The default listener
   is **`0.0.0.0:20017`** on a direct native launch. Replace the example
   key in the private profile before allowing network access. The Android
   app provides **Copy API key** and **Open WebUI**. Containers generate
   a private key on first use.
3. Review network, incoming and shared-folder settings, then search or add a
   download. Default P2P ports are TCP **20019** and UDP **20020**.

Direct daemon launches keep the profile beside the executable, independently
of the working directory. Select another writable profile with `--profile`.
Desktop launchers, containers and the APK explicitly choose their documented
profile paths. The private `emulebb-rust-settings.toml` owns REST bootstrap
settings. Mutable client settings live in the profile database.

Startup may fetch discovery inputs and start configured networking.

**Public IP checks.** After P2P starts, the daemon can ask Google, Cloudflare,
Nextcloud or Twilio for your public IPv4 address. These STUN servers see your
IP address and UDP port. **Use public STUN servers** is off by default on
Android (APK and native archive). Other targets enable it by default. Change it independently
of list downloads in **Settings** and restart. With it off, peers and servers
can still report your address. Until it is known, the daemon may delay
obfuscated UDP requests to check your queue position.

**VPN Guard** in **Block** mode with allowed public IP networks still needs
STUN and HTTPS checks. The HTTPS services (api.ipify.org, ipv4.icanhazip.com,
checkip.amazonaws.com, v4.ident.me and ipecho.net) also see your IP address
and port.

**To upgrade**, stop the old daemon and start the new version with the same
profile. Schema 160 opens directly. For schemas 147–159, the daemon backs up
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
`GET /api/v1/capabilities` and `GET /api/v1/status`. Keep keys out of URLs.

- [API consumer guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/)
- [OpenAPI contract](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/REST-API-OPENAPI.yaml)

The WebUI and API evolve together. Use the contract for your selected build.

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

Treat diagnostic bundles as private. They can contain paths, identifiers, logs
and credentials. Use the limited support report when possible and review it
before sharing. Never post an API key or a private profile.

## License

[GPL-2.0-only](LICENSE) covers the app and its original
[donkey launcher artwork](resources/icons/donkey-512.png). You may redistribute
and modify them under that license. The Android launcher and store icon use
the same 512 px PNG. Dependencies retain their own licenses. See the
[third-party notices](THIRD-PARTY-LICENSES.md).

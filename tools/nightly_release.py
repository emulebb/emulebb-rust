#!/usr/bin/env python3
"""Prepare, document, verify, and prune immutable emulebb-rust nightlies."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence
from urllib.parse import quote


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPOSITORY = "emulebb/emulebb-rust"
SCHEDULED_DISCOVERY_SECONDS = 25 * 60
RELEASE_NOTES_ENTRIES_PER_CATEGORY = 12
VERSION_NUMBER = r"(?:0|[1-9][0-9]*)"
NUMBERED_VERSION = rf"{VERSION_NUMBER}\.{VERSION_NUMBER}\.{VERSION_NUMBER}"
NUMBERED_VERSION_RE = re.compile(NUMBERED_VERSION)
PROMOTED_BETA_RE = re.compile(rf"{NUMBERED_VERSION}-beta\.{VERSION_NUMBER}")
NIGHTLY_VERSION_RE = re.compile(
    rf"(?P<base>{NUMBERED_VERSION}(?P<beta>-beta\.{VERSION_NUMBER})?)"
    r"(?(beta)\.|-)nightly\."
    r"(?P<date>\d{8})\.g(?P<sha>[0-9a-f]{7,40})"
)
NIGHTLY_TAG_RE = re.compile(rf"rust-v(?P<version>{NIGHTLY_VERSION_RE.pattern})")
SAFE_REF_RE = re.compile(r"[A-Za-z0-9._/-]+")
METADATA_SCHEMA_PATH = "crates/emulebb-metadata/src/schema.rs"
METADATA_SCHEMA_RE = re.compile(r"^pub const SCHEMA_VERSION: i64 = (?P<version>\d+);$", re.MULTILINE)
PROFILE_MIGRATION_PATH = "crates/emulebb-daemon/src/profile_upgrade/migrations.rs"
UPGRADE_FLOOR_RE = re.compile(r"^pub\(super\) const MIN_SUPPORTED_SCHEMA: i64 = (?P<version>\d+);$", re.MULTILINE)
# Keep the last published schema-147 Windows build while that upgrade path is supported.
PROFILE_UPGRADE_NIGHTLY_TAG = "rust-v0.1.0-beta.2.nightly.20261210.g808e0c01"
PROFILE_UPGRADE_NIGHTLY_SOURCE = "808e0c0191e73ca32bcb9abedbdd37c747152968"
PROFILE_UPGRADE_NIGHTLY_WINDOWS_SHA256 = "6f18e29887bf850e260698fdddba3da4c7c01977f119ed95e37490b0ae234b8c"
PROFILE_UPGRADE_NIGHTLY_LINUX_SHA256 = "aa06c3d81d91d29f7eeee7812cdc8006016b9cfe4c2db4b68063b3fc8cf6f2c6"
PROFILE_UPGRADE_FIXTURES = {
    "windows-x64": ("windows-x64.zip", PROFILE_UPGRADE_NIGHTLY_WINDOWS_SHA256),
    "linux-amd64-musl": ("linux-amd64-musl.tar.zst", PROFILE_UPGRADE_NIGHTLY_LINUX_SHA256),
}
STABLE_PROFILE_BASELINE = ROOT / "tools/stable-profile-baseline.json"
DESKTOP_BASELINES = ("nightly", "stable")
REQUIRED_SOURCE_WORKFLOWS = {"Required CI": "ci.yml", "Required CodeQL": "codeql.yml"}
REQUIRED_SOURCE_CHECKS = tuple(REQUIRED_SOURCE_WORKFLOWS)
OPTIONAL_PLATFORM_WORKFLOW = {"Optional Platform CI": "optional-platforms.yml"}


class SourceChecksNotReady(RuntimeError):
    """Required source workflows are missing or their latest invocation did not pass."""


class SourceChecksPending(SourceChecksNotReady):
    """An exact source check needs another inventory read before qualification."""


class SourceChecksActive(SourceChecksPending):
    """Actions confirms a matching workflow attempt is queued or running."""


@dataclass(frozen=True)
class Change:
    """One commit-derived nightly changelog entry."""

    sha: str
    subject: str
    category: str


def run(command: Sequence[str], *, cwd: Path = ROOT,
        timeout: float | None = None) -> subprocess.CompletedProcess[str]:
    """Runs one checked command and captures its text output."""

    return subprocess.run(
        list(command),
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )


def git_output(*args: str, root: Path = ROOT) -> str:
    """Returns stripped output from git in the Rust repository."""

    return run(("git", *args), cwd=root).stdout.strip()


def workspace_version(root: Path = ROOT) -> str:
    """Returns the Cargo workspace version used to derive nightlies."""

    with (root / "Cargo.toml").open("rb") as stream:
        value = str(tomllib.load(stream)["workspace"]["package"]["version"])
    return validate_workspace_version(value)


def workspace_version_at_ref(ref: str) -> str:
    """Returns the Cargo workspace version at one Git ref."""

    if not SAFE_REF_RE.fullmatch(ref):
        raise RuntimeError(f"unsafe Cargo version ref: {ref}")
    source = git_output("show", f"{ref}:Cargo.toml")
    value = str(tomllib.loads(source)["workspace"]["package"]["version"])
    return validate_workspace_version(value)


def validate_workspace_version(value: str) -> str:
    """Requires a numbered or beta version suitable for nightly derivation."""

    if not (NUMBERED_VERSION_RE.fullmatch(value) or PROMOTED_BETA_RE.fullmatch(value)):
        raise RuntimeError(f"nightly builds require a numbered or beta Cargo version, got {value!r}")
    return value


def nightly_prefix(base_version: str) -> str:
    suffix = "-nightly." if NUMBERED_VERSION_RE.fullmatch(base_version) else ".nightly."
    return base_version + suffix


def nightly_version(base_version: str, date: str, sha: str) -> str:
    """Derive a SemVer nightly version from the Cargo version."""

    try:
        validate_workspace_version(base_version)
    except RuntimeError as error:
        raise ValueError(f"invalid Nightly base version: {base_version}") from error
    if not re.fullmatch(r"\d{8}", date):
        raise ValueError(f"invalid nightly date: {date}")
    normalized_sha = sha.lower()
    if not re.fullmatch(r"[0-9a-f]{7,40}", normalized_sha):
        raise ValueError(f"invalid source commit: {sha}")
    return f"{nightly_prefix(base_version)}{date}.g{normalized_sha}"


def metadata_schema_version(source: str) -> int:
    """Extracts the single current-only metadata schema version declaration."""

    matches = METADATA_SCHEMA_RE.findall(source)
    if len(matches) != 1:
        raise RuntimeError("metadata schema source must declare exactly one SCHEMA_VERSION")
    return int(matches[0])


def metadata_schema_version_at_ref(ref: str, *, root: Path = ROOT) -> int:
    """Reads the metadata schema version from one validated Git ref."""

    if not SAFE_REF_RE.fullmatch(ref):
        raise RuntimeError(f"unsafe metadata schema ref: {ref}")
    source = git_output("show", f"{ref}:{METADATA_SCHEMA_PATH}", root=root)
    return metadata_schema_version(source)


def minimum_upgrade_schema_at_ref(ref: str, *, root: Path) -> int | None:
    if not git_output("ls-tree", "--name-only", ref, "--", PROFILE_MIGRATION_PATH, root=root):
        return None
    text = git_output("show", f"{ref}:{PROFILE_MIGRATION_PATH}", root=root)
    return minimum_upgrade_schema(text)


def minimum_upgrade_schema(text: str) -> int:
    """Read the same migration floor from release sources and the current tree."""
    matches = UPGRADE_FLOOR_RE.findall(text)
    if len(matches) != 1 or int(matches[0]) < 1:
        raise RuntimeError("profile migration registry must declare exactly one supported schema floor")
    return int(matches[0])


def verify_profile_guidance(root: Path) -> None:
    """Keep the user-visible upgrade instructions aligned with the actual migrator."""
    target = metadata_schema_version((root / METADATA_SCHEMA_PATH).read_text(encoding="utf-8"))
    floor = minimum_upgrade_schema((root / PROFILE_MIGRATION_PATH).read_text(encoding="utf-8"))
    readme = " ".join((root / "README.md").read_text(encoding="utf-8").split())
    direct = re.findall(r"\bSchema (\d+) opens directly\b", readme)
    upgrades = re.findall(r"\bschemas (\d+)[–-](\d+)\b", readme)
    expected = [(str(floor), str(target - 1))] if floor < target else []
    if direct != [str(target)] or upgrades != expected:
        raise RuntimeError(
            f"README.md upgrade guidance is stale. Direct schema {target}, supported upgrade floor {floor}."
        )


def matching_nightly_tags(base_version: str, tags: Sequence[str]) -> list[str]:
    """Returns well-formed nightly tags for the selected Cargo version."""

    matched: list[str] = []
    for tag in tags:
        parsed = NIGHTLY_TAG_RE.fullmatch(tag)
        if parsed and parsed.group("base") == base_version:
            matched.append(tag)
    return matched


def latest_nightly_tag(base_version: str, tags: Sequence[str]) -> str | None:
    """Returns the first matching tag from a newest-first tag sequence."""

    matched = matching_nightly_tags(base_version, tags)
    return matched[0] if matched else None


def published_nightly_releases(
    base_version: str,
    releases: Sequence[dict[str, object]],
) -> list[dict[str, object]]:
    """Returns newest-first published nightlies for one Cargo version."""

    matching = [
        release
        for release in releases
        if release.get("isPrerelease") is True
        and release.get("isDraft") is False
        and isinstance(release.get("publishedAt"), str)
        and NIGHTLY_TAG_RE.fullmatch(str(release.get("tagName", "")))
        and str(release["tagName"]).startswith(f"rust-v{nightly_prefix(base_version)}")
    ]
    matching.sort(key=lambda release: str(release["publishedAt"]), reverse=True)
    return matching


def published_nightly_for_date(
    base_version: str,
    release_date: str,
    releases: Sequence[dict[str, object]],
) -> bool:
    """Reports whether one beta already has a published nightly for a UTC date."""

    return any(
        NIGHTLY_TAG_RE.fullmatch(str(release["tagName"])).group("date") == release_date
        for release in published_nightly_releases(base_version, releases)
    )


def github_releases(repository: str) -> list[dict[str, object]]:
    """Loads the bounded release history used by nightly coordination."""

    response = run(
        (
            "gh",
            "release",
            "list",
            "--repo",
            repository,
            "--limit",
            "100",
            "--json",
            "tagName,publishedAt,isPrerelease,isDraft",
        )
    )
    payload = json.loads(response.stdout)
    if not isinstance(payload, list) or not all(isinstance(item, dict) for item in payload):
        raise RuntimeError("GitHub release history returned an invalid payload")
    return payload


def should_build_nightly(
    *,
    force: bool,
    publish: bool,
    scheduled: bool,
    tag_exists: bool,
    published_for_date: bool,
    source_changed: bool,
    version: str,
) -> bool:
    """Applies retry, daily publication, and immutable-version rules."""

    if publish and force and tag_exists:
        raise RuntimeError(f"refusing to republish existing nightly version {version}")
    return (force or source_changed) and not (scheduled and published_for_date)


def parse_bool(value: str) -> bool:
    """Parses a workflow-friendly boolean string."""

    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off", ""}:
        return False
    raise argparse.ArgumentTypeError(f"expected a boolean value, got {value!r}")


def metadata(
    *,
    date: str | None = None,
    force: bool = False,
    publish: bool = False,
    scheduled: bool = False,
    repository: str = DEFAULT_REPOSITORY,
) -> dict[str, str]:
    """Computes immutable nightly metadata from the current checkout and tags."""

    # WHY: release source and workflow share one immutable revision. Selecting
    # an older green ancestor would violate that binding instead of qualifying it.
    source_sha = git_output("rev-parse", "HEAD").lower()
    base_version = workspace_version_at_ref(source_sha)
    short_sha = source_sha[:8]
    release_date = date or datetime.now(timezone.utc).strftime("%Y%m%d")
    version = nightly_version(base_version, release_date, short_sha)
    tag = f"rust-v{version}"
    tags = git_output(
        "tag",
        "--list",
        "--sort=-creatordate",
        f"rust-v{nightly_prefix(base_version)}*",
    ).splitlines()
    releases = github_releases(repository)
    published_releases = published_nightly_releases(base_version, releases)
    previous_ref = (
        str(published_releases[0]["tagName"])
        if published_releases
        else f"rust-v{base_version}"
    )
    if not SAFE_REF_RE.fullmatch(previous_ref):
        raise RuntimeError(f"unsafe previous nightly ref: {previous_ref}")
    try:
        run(("git", "merge-base", "--is-ancestor", previous_ref, source_sha))
    except subprocess.CalledProcessError:
        previous_ref = f"rust-v{base_version}"
        try:
            run(("git", "merge-base", "--is-ancestor", previous_ref, source_sha))
        except subprocess.CalledProcessError:
            if not NUMBERED_VERSION_RE.fullmatch(base_version):
                raise
            previous_ref, _ = release_notes_baseline(source_sha, "", root=ROOT)
    previous_sha = git_output("rev-parse", f"{previous_ref}^{{commit}}").lower()
    schema_version = metadata_schema_version_at_ref(source_sha)
    previous_schema_version = metadata_schema_version_at_ref(previous_ref)
    tag_exists = tag in tags
    already_published_today = published_nightly_for_date(
        base_version,
        release_date,
        releases,
    )
    should_build = should_build_nightly(
        force=force,
        publish=publish,
        scheduled=scheduled,
        tag_exists=tag_exists,
        published_for_date=already_published_today,
        source_changed=previous_sha != source_sha,
        version=version,
    )
    skip_reason = ""
    if scheduled and should_build:
        try:
            wait_for_source_checks(repository, source_sha, discovery_seconds=SCHEDULED_DISCOVERY_SECONDS)
            live = git_output("ls-remote", "--exit-code", "origin", "refs/heads/main").split()
            if len(live) != 2 or live[1] != "refs/heads/main" or not re.fullmatch(r"[0-9a-f]{40}", live[0]):
                raise RuntimeError("Could not identify the live Nightly main revision")
            if live[0] != source_sha:
                raise SourceChecksNotReady("Scheduled source is no longer the live main revision")
        except SourceChecksNotReady as error:
            should_build = False
            skip_reason = str(error)
    compare_url = f"https://github.com/{repository}/compare/{previous_ref}...{source_sha}"
    return {
        "base_version": base_version,
        "version": version,
        "tag": tag,
        "sha": source_sha,
        "short_sha": short_sha,
        "release_date": release_date,
        "previous_ref": previous_ref,
        "schema_version": str(schema_version),
        "previous_schema_version": str(previous_schema_version),
        "schema_changed": str(schema_version != previous_schema_version).lower(),
        "published_for_date": str(already_published_today).lower(),
        "tag_exists": str(tag_exists).lower(),
        "should_build": str(should_build).lower(),
        "skip_reason": skip_reason,
        "compare_url": compare_url,
    }


def write_github_output(path: Path, values: dict[str, str]) -> None:
    """Appends simple scalar outputs for later GitHub Actions jobs."""

    with path.open("a", encoding="utf-8", newline="\n") as stream:
        for name, value in values.items():
            if "\n" in value or "\r" in value:
                raise ValueError(f"GitHub output {name!r} must be a scalar")
            stream.write(f"{name}={value}\n")


def normalize_subject(subject: str) -> tuple[str | None, str, str]:
    """Extracts an item id, conventional kind, and readable commit subject."""

    item_id: str | None = None
    item_match = re.match(r"^(RUST-(?:BUG|FEAT|REF|CI)-\d+)(?::|\s+)\s*(.*)$", subject)
    if item_match:
        item_id = item_match.group(1)
        subject = item_match.group(2)
    else:
        freeform_prefix = re.match(r"^[A-Z][A-Z0-9_-]*:\s*(.*)$", subject)
        if freeform_prefix:
            subject = freeform_prefix.group(1)
    kind = ""
    kind_match = re.match(r"^(feat|fix|ci|docs|test|build|chore|refactor|release)(?:\([^)]*\))?!?:\s*(.*)$", subject)
    if kind_match:
        kind = kind_match.group(1)
        subject = kind_match.group(2)
    readable = subject.strip()
    if readable:
        readable = readable[0].upper() + readable[1:]
    if readable and readable[-1] not in ".!?":
        readable += "."
    return item_id, kind, readable


def categorize_change(item_id: str | None, kind: str, subject: str) -> str:
    """Assigns one stable user-facing nightly notes section."""

    lowered = subject.lower()
    if kind == "fix" or (item_id and "-BUG-" in item_id):
        return "Fixed"
    if kind == "feat" or (item_id and "-FEAT-" in item_id) or lowered.startswith(("add ", "enable ")):
        return "Added"
    if kind in {"ci", "docs", "test", "build", "chore", "release"} or (item_id and "-CI-" in item_id):
        return "Engineering"
    return "Changed"


def changes_from_log(raw_log: str) -> list[Change]:
    """Converts a tab-delimited git log into changelog entries."""

    changes: list[Change] = []
    for line in raw_log.splitlines():
        if not line.strip():
            continue
        sha, subject = line.split("\t", 1)
        item_id, kind, readable = normalize_subject(subject)
        if not readable:
            continue
        prefix = f"{item_id}: " if item_id else ""
        changes.append(
            Change(
                sha=sha,
                subject=f"{prefix}{readable}",
                category=categorize_change(item_id, kind, readable),
            )
        )
    return changes


def render_notes(
    *,
    version: str,
    previous_ref: str,
    source_sha: str,
    schema_version: int,
    previous_schema_version: int,
    changes: Sequence[Change],
    repository: str = DEFAULT_REPOSITORY,
    channel: str = "nightly",
    previous_sha: str | None = None,
    minimum_upgrade_schema: int | None = None,
) -> str:
    """Renders deterministic user-facing notes plus exact source comparison."""

    parsed = NIGHTLY_VERSION_RE.fullmatch(version)
    if channel == "nightly":
        if not parsed:
            raise ValueError(f"invalid nightly version: {version}")
        baseline_label = "Previous successful nightly"
        build_label = "nightly beta" if parsed.group("beta") else "nightly"
        introduction = f"This {build_label} was built from the verified source commit."
    elif channel in {"beta", "candidate"} and PROMOTED_BETA_RE.fullmatch(version):
        introduction = ("Validation candidate; not a promoted beta release." if channel == "candidate"
                        else "Beta build from the source commit below. API, configuration and schema compatibility remain unstable.")
        baseline_label = "Comparison baseline"
        build_label = "beta build"
    elif channel in {"stable", "candidate"} and NUMBERED_VERSION_RE.fullmatch(version):
        introduction = ("Stable Client release built from the verified source commit." if channel == "stable"
                        else "Unpublished candidate for a numbered stable release.")
        baseline_label = "Comparison baseline"
        build_label = "build"
    else:
        raise ValueError(f"invalid release channel or version: {channel}/{version}")
    if not SAFE_REF_RE.fullmatch(previous_ref) or not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise ValueError("invalid nightly comparison ref or source SHA")
    if previous_sha is not None and not re.fullmatch(r"[0-9a-f]{40}", previous_sha):
        raise ValueError("invalid release baseline commit")
    product = (
        "eMuleBB Rust is the universal eMule daemon for long-running downloads and seeding from large libraries. "
        "Control eD2K and Kad from your browser or through the authenticated REST API."
    )
    lines = [
        f"# eMuleBB Rust {version}",
        "",
        f"> {product} {introduction}",
        "",
        *([f"- Base {'beta' if parsed.group('beta') else 'version'}: `{parsed.group('base')}`"]
          if channel == "nightly" else []),
        f"- Source: [`{source_sha[:8]}`](https://github.com/{repository}/commit/{source_sha})",
        f"- {baseline_label}: `{previous_ref}`",
        *([f"- Baseline commit: `{previous_sha}`"] if previous_sha is not None else []),
        "",
    ]
    if channel == "stable" and version == "0.1.2":
        lines.extend((
            "## What changed in 0.1.2",
            "",
            "- **Search.** Automatic search uses only eD2K servers when you set "
            "**Minimum complete sources**. Clear it to include Kad. To compare conflicting names, hover over a result "
            "name or press Tab to focus it. **Reported file names** shows up to six names. Press Escape to "
            "dismiss the preview or open **Details** for more. Global server searches stream results as they "
            "arrive. Older search results keep leading filename characters that could disappear during "
            "Windows-1252 conversion. Large Kad searches limit optional file verification hints to keep space for saving "
            "the final results. In Kad, a required phrase can supply the lookup word for a search such as "
            "`(alpha OR beta) AND \"red pine\"`. A search for `rain` skips `Train.bin` without using a result slot.",
            "- **Media searches.** An eD2K server can match an artist, album or title in the filename. "
            "Open **Search observations** and expand **Reported metadata** to see which values came from "
            "the server. A conflicting tag still excludes that reply.",
            "- **Server connections.** Fresh keyword searches on one TCP connection wait at least a second "
            "after a reply. Callbacks can continue during the wait. Classic HighID file offers use the TCP port "
            "from login when they include a port. If a server sends its publication limits late, the daemon can "
            "reduce the next batch or wait longer before sending it.",
            "- **Discovery lists.** Import a local `server.met` or `nodes.dat` and choose whether to fetch "
            "missing lists at startup. On Android, automatic list downloads are off by default. To opt in, "
            "enable **Fetch initial discovery lists automatically** in Settings and restart.",
            "- **Public IP checks.** **Use public STUN servers** is a separate setting, off by default on "
            "Android and on elsewhere. Restart to apply. STUN providers see your IP address and UDP port. "
            "VPN Guard in Block mode with allowed public IP networks still uses STUN and HTTPS.",
            "- **Adding downloads.** Set a destination for pasted links or files from a peer. Start them "
            "immediately or leave them stopped. Review each outcome. If the category disappears, choose a "
            "new destination before retrying unresolved items. If your session expires during a paste, "
            "note which link was interrupted and which links were skipped. Sign in and check **Downloads** "
            "before pasting the remaining links again.",
            "- **Transfer progress.** Check **Sources** and the wait reason for a job. The client can try known "
            "peers while discovery continues, negotiate another eligible download on an existing connection and "
            "keep unrelated source replies and uploads active. When the availability of a partial file is "
            "uncertain, the daemon can renew a peer's queue rank without advertising unconfirmed parts. "
            "New upload requests recheck which parts are available. The daemon caches a block only "
            "after it finishes reading and checking it. When sharing sources for a partial download, "
            "the daemon makes room for recently confirmed peers with useful parts.",
            "- **Delivery.** Edit an unfinished name before delivery. After a storage failure, restore space or "
            "access and check whether delivery retries automatically. Use **Retry delivery** when offered to "
            "reuse the verified file. The daemon rechecks ownership when storage returns. Lost parts need "
            "verification before peers can see them again.",
            "- **Disk space.** Keep the temporary file until delivery finishes. Allow room for a full copy "
            "at the destination. If the staged file cannot be renamed into place, delivery may need a second "
            "copy there. When space runs low, the daemon checks for an already allocated temporary file "
            "on supported local NTFS and ext4 volumes. On OpenBSD, NetBSD and DragonFly BSD, temporary data "
            "can remain after completion or removal. Check the [cleanup limits]"
            "(https://github.com/emulebb/emulebb-rust/issues/231) before planning disk capacity.",
            "- **Sharing and browsing.** Change sharing for selected files and check individual outcomes. "
            "**Reported by peer** separates remote ratings and media details from your own metadata. The daemon "
            "retries the scan when part of a shared folder becomes unreadable. When a rename replaces a "
            "shared file, the old offer moves to another eligible copy or disappears.",
            "- **Kad.** Publication prioritizes overdue work, makes room for new files and responds to resource "
            "pressure. A multipart keyword batch counts only when one contact acknowledges every part. "
            "Files omitted during a library change need a fresh attempt.",
            "- **Kad coverage.** Compare distinct files attempted and acknowledged in Diagnostics. After each "
            "five-hour interval on the same publisher, look for `Kad publication window completed` in the "
            "info log. The summary separates first attempts from refreshes. An acknowledgement "
            "does not guarantee that another client can find a file. See the [controlled schedules and network "
            "measurements](https://github.com/emulebb/emulebb-rust/issues/720).",
            "- **Kad cache.** A full keyword cache keeps live records while refusing new ones. "
            "After a restart the daemon skips cached keywords with no current publisher.",
            "- **Buddy service.** Upload capacity and available connections limit the number of peers served. "
            "Set **Maximum Kad Buddy slots** to zero to stop serving other peers. You can still use a Buddy "
            "for your own connection.",
            "- **LowID recovery.** The daemon rechecks saved Buddy candidates, retries locally rejected "
            "registrations and temporarily protects contacts during widespread UDP silence. When your "
            "Buddy changes ports, the daemon can refresh a recent Kad index within the usual packet limits. "
            "Compatible IPv4 peers can use a Buddy to coordinate a direct connection. Restrictive NAT can "
            "still block it.",
            "- **Shared addresses.** Peers behind the same router or VPN can share a public IPv4 address. "
            "Kad keeps distinct TCP listeners within its per-address limits. A direct callback to the "
            "daemon's own UDP endpoint no longer delays an independent Buddy or server callback.",
            "- **Port mapping.** If an automatic UPnP port is busy, the daemon can try another without "
            "displacing its owner. On the same gateway it can request a previously verified port after "
            "restart. It checks the new assignment before using it. TCP and UDP leases recover separately. "
            "On shutdown it stops requesting new mappings and tries to release the mappings it owns on the original route.",
            "- **Network changes.** At the connection limit, the daemon gives expected callbacks "
            "and server checks a chance to finish. A compatible server can recheck HighID without a "
            "reconnect. After a verified promotion, compatible peers can learn the new ID on existing "
            "connections. UDP replies use the current network binding. After a public IP change the "
            "daemon rechecks reachability. Follow an "
            "externally assigned VPN port or use one local number for TCP and UDP. See the [networking "
            "guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-NETWORKING/) "
            "before changing bindings.",
            "- **Background work.** Hidden WebUI tabs pause routine reads and refresh when visible again. "
            "The daemon clears expired source request history in small batches independently of file "
            "delivery. Active downloads keep their retry delays.",
            "- **IP filtering.** The daemon reads local lists one line at a time. After replacing the file, "
            "choose **Reload IP filter** in Settings and check **Loaded SHA-256** and **Ranges**. If the file "
            "cannot be read or decoded as UTF-8, the previous index stays active.",
            "- **Operations.** Inspect storage delays, download a limited support report or verify an upgrade "
            "backup offline with `check-backup`. Full diagnostic bundles contain credentials. Review and "
            "revoke individual peer or IP bans on the Uploads page. Use the [API "
            "guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/api/GUIDE-API-CONSUMERS/) for the "
            "updated settings, per-item outcomes and recovery counters.",
            "- **Packages.** The Universal2 disk image returns for Macs. Use one installer on Intel and Apple "
            "silicon. Check the package index on the release page for the exact systems, architectures, "
            "containers and checksums. The [platform "
            "guide](https://emulebb.org/emulebb-tooling/products/emulebb-rust/reference/GUIDE-DOWNLOADS-PLATFORMS/) "
            "explains which checks ran on each kind of build.",
            "",
        ))
    lines.extend(("## Profile compatibility", ""))
    if minimum_upgrade_schema is not None and not 1 <= minimum_upgrade_schema <= schema_version:
        raise ValueError("invalid profile upgrade schema floor")
    if channel == "stable":
        if minimum_upgrade_schema is None:
            raise ValueError("Stable notes require a supported profile schema floor")
        lines.append(f"This release uses metadata schema `{schema_version}`.")
        if minimum_upgrade_schema < schema_version:
            lines.extend((
                f"Supported profile schemas range from `{minimum_upgrade_schema}` to `{schema_version}`.",
                "Starting with an older supported profile upgrades it automatically.",
                "Before an upgrade, the client backs up the database and any existing bootstrap TOML.",
            ))
        lines.extend((
            f"For profiles older than schema `{minimum_upgrade_schema}`, start with a fresh profile and keep the previous profile and build.",
            "",
        ))
    elif schema_version == previous_schema_version:
        lines.extend(
            (
                f"- Metadata schema: `{schema_version}` (unchanged from `{previous_ref}`).",
                f"- Profile schema status: unchanged. Back up the profile before testing this {build_label}.",
                "",
            )
        )
    elif minimum_upgrade_schema is not None and minimum_upgrade_schema <= previous_schema_version < schema_version:
        lines.extend((
            f"- Metadata schema: `{schema_version}` (changed from `{previous_schema_version}` at `{previous_ref}`).",
            "- Profile schema status: starting this build upgrades the previous profile after taking a backup.",
            "",
        ))
    else:
        lines.extend(
            (
                f"- Metadata schema: `{schema_version}` (changed from `{previous_schema_version}` at `{previous_ref}`).",
                "- Profile schema status: incompatible with the previous build.",
                "",
                "> Use a fresh profile. This build does not migrate, repair, or reset incompatible databases. Back up an existing profile before testing.",
                "",
            )
        )
    if minimum_upgrade_schema is not None and channel != "stable":
        lines.extend((f"Supported source schemas start at `{minimum_upgrade_schema}`.", ""))
        if channel == "nightly":
            lines.extend(("If this Nightly upgrades a profile previously used for startup or import with Stable, "
                          "restore the pre-Nightly backup with its matching binary when switching back. "
                          "For the Android APK, manual recovery requires direct access to private app storage.", ""))
    for category in ("Added", "Fixed", "Changed", "Engineering"):
        entries = [change for change in changes if change.category == category]
        if not entries:
            continue
        lines.extend((f"## {category}", ""))
        if len(entries) > RELEASE_NOTES_ENTRIES_PER_CATEGORY:
            lines.extend((f"Latest {RELEASE_NOTES_ENTRIES_PER_CATEGORY} of {len(entries)} changes.", ""))
            entries = entries[-RELEASE_NOTES_ENTRIES_PER_CATEGORY:]
        for change in entries:
            lines.append(
                f"- {change.subject} ([`{change.sha[:8]}`](https://github.com/{repository}/commit/{change.sha}))"
            )
        lines.append("")
    compare_url = f"https://github.com/{repository}/compare/{previous_sha or previous_ref}...{source_sha}"
    lines.extend((f"[Full source comparison]({compare_url})", ""))
    return "\n".join(lines)


def release_notes_baseline(source_sha: str, previous_ref: str, *, root: Path,
                           prefer_stable: bool = False) -> tuple[str, str]:
    """Resolve one ancestor once so moving tags cannot change the documented range."""
    previous_sha = None
    if not previous_ref:
        tags = git_output("tag", "--merged", source_sha, "--sort=-version:refname", "--list", "rust-v*",
                          root=root).splitlines()
        if prefer_stable:
            # Git can sort a same-version beta ahead of the numbered release.
            tags.sort(key=lambda tag: NUMBERED_VERSION_RE.fullmatch(tag.removeprefix("rust-v")) is None)
        for tag in tags:
            if tag.startswith("rust-v") and (NUMBERED_VERSION_RE.fullmatch(tag.removeprefix("rust-v"))
                                              or PROMOTED_BETA_RE.fullmatch(tag.removeprefix("rust-v"))):
                commit = git_output("rev-parse", "--verify", f"{tag}^{{commit}}", root=root).lower()
                if commit != source_sha:
                    previous_ref = tag
                    previous_sha = commit
                    break
        else:
            raise RuntimeError("Release notes require full Git history and an earlier numbered or beta release ancestor")
    if not SAFE_REF_RE.fullmatch(previous_ref) or previous_ref.startswith("-"):
        raise RuntimeError("Release notes require a safe comparison ref")
    if previous_sha is None:
        previous_sha = git_output("rev-parse", "--verify", f"{previous_ref}^{{commit}}", root=root).lower()
    if not re.fullmatch(r"[0-9a-f]{40}", previous_sha):
        raise RuntimeError("Release notes require a full baseline commit")
    try:
        git_output("merge-base", "--is-ancestor", previous_sha, source_sha, root=root)
    except subprocess.CalledProcessError as error:
        raise RuntimeError("Release notes baseline must be an ancestor of the selected source") from error
    return previous_ref, previous_sha


def write_release_documents(*, version: str, channel: str, source_sha: str, source_root: Path,
                            previous_ref: str, output_dir: Path, repository: str = DEFAULT_REPOSITORY) -> None:
    """Generate versioned release documents from candidate objects without executing candidate code."""
    from release_publish import PUBLIC_RELEASE_CHANNELS

    if re.fullmatch(r"[0-9a-f]{40}", source_sha) is None:
        raise ValueError("Release documents require a full source commit")
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) is None:
        raise ValueError("Release documents require a repository identity")
    if git_output("rev-parse", "HEAD", root=source_root).lower() != source_sha:
        raise RuntimeError("Release document source checkout does not match the selected commit")
    if channel == "nightly" and not previous_ref:
        raise RuntimeError("Nightly documents require the selected previous release ref")
    baseline_ref, baseline_sha = release_notes_baseline(source_sha, previous_ref, root=source_root,
                                                        prefer_stable=channel == "stable")
    # WHY: tooling no longer stores versioned release notes. Read immutable Git
    # objects before building packages, including schemas and the entire range.
    raw_log = git_output("log", "--reverse", "--format=%H%x09%s", f"{baseline_sha}..{source_sha}", root=source_root)
    changes = changes_from_log(raw_log)
    minimum_upgrade_schema = (minimum_upgrade_schema_at_ref(source_sha, root=source_root)
                              if channel in {"nightly", "stable"} else None)
    if channel == "stable" and minimum_upgrade_schema is None:
        raise RuntimeError("stable release notes require the supported profile upgrade baseline")
    public_download_page = channel in PUBLIC_RELEASE_CHANNELS
    notes = render_notes(version=version, channel=channel, previous_ref=baseline_ref, previous_sha=baseline_sha,
                         source_sha=source_sha, schema_version=metadata_schema_version_at_ref(source_sha, root=source_root),
                         previous_schema_version=metadata_schema_version_at_ref(baseline_sha, root=source_root),
                         changes=() if public_download_page else changes, repository=repository,
                         minimum_upgrade_schema=minimum_upgrade_schema)
    lines = ([notes.rstrip(), "", "## Commits", ""] if public_download_page else
             [f"# eMuleBB Rust {version} commit changelog", "", f"Source: `{source_sha}`",
              f"Baseline: `{baseline_sha}` (`{baseline_ref}`)", "", "## Commits", ""])
    lines.extend(f"- [`{change.sha[:8]}`](https://github.com/{repository}/commit/{change.sha}) {change.subject}"
                 for change in changes)
    if not changes:
        lines.append("No commits differ from the comparison baseline.")
    documents = {f"RELEASE-{version}-NOTES.md": notes, f"RELEASE-{version}-CHANGELOG.md": "\n".join(lines) + "\n"}
    # A failed preflight must not replace previously retained release evidence.
    output_dir.mkdir(parents=True, exist_ok=False)
    for name, content in documents.items():
        with (output_dir / name).open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(content)


def _github_api_failure(error: subprocess.CalledProcessError) -> tuple[str, bool, float]:
    """Summarize only known response metadata and classify retryable read failures."""
    stderr = error.stderr or ""
    status = re.search(r"\(HTTP ([1-5][0-9]{2})\)", stderr)
    headers = {
        key.lower(): value for key, value in re.findall(
            r"(?im)^(x-github-request-id|retry-after|x-ratelimit-remaining|x-ratelimit-reset):[ \t]*([a-z0-9:-]{1,80})[ \t]*$",
            error.stdout or "",
        )
    }
    code = int(status[1]) if status else None
    retry_after = headers.get("retry-after", "")
    delay = float(retry_after) if re.fullmatch(r"[0-9]{1,10}", retry_after) else 0
    remaining = headers.get("x-ratelimit-remaining")
    reset = headers.get("x-ratelimit-reset", "")
    if remaining == "0" and re.fullmatch(r"[0-9]{1,10}", reset):
        delay = max(delay, int(reset) - time.time())
    retryable = code in {408, 429, 500, 502, 503, 504} or (
        code == 403 and (remaining == "0" or bool(delay)
                         or re.search(r"(?:secondary|API) rate limit", stderr, re.IGNORECASE) is not None)
    )
    label = f"HTTP {code}" if code is not None else f"gh exited {error.returncode}"
    if code is None and re.search(r"i/o timeout|TLS handshake timeout|connection reset by peer|unexpected EOF|error connecting to api\.github\.com",
                                  stderr, re.IGNORECASE):
        retryable = True
        label = "GitHub transport interruption"
    detail = ", ".join(f"{key}={value}" for key, value in sorted(headers.items()))
    return label + (f" ({detail})" if detail else ""), retryable, delay


def _action_rows(endpoint: str, field: str) -> list[dict[str, object]]:
    """Read every Actions page with a bounded retry for transient failures."""
    request_deadline = time.monotonic() + 45
    failure = "Exact-source qualification timed out before an Actions request"
    for attempt in range(1, 4):
        timeout = min(15, request_deadline - time.monotonic())
        if timeout <= 0:
            raise SourceChecksPending(f"{failure}: {endpoint}")
        delay = 0.0
        try:
            response = run(("gh", "api", "--paginate", "--slurp", "--include", endpoint), timeout=timeout)
        except subprocess.TimeoutExpired:
            failure = "Exact-source qualification Actions request timed out"
        except subprocess.CalledProcessError as error:
            detail, retryable, delay = _github_api_failure(error)
            failure = f"Exact-source qualification Actions request failed ({detail})"
            if not retryable:
                raise SourceChecksNotReady(f"{failure}: {endpoint}") from None
        else:
            break
        delay = max(delay, 2 ** (attempt - 1))
        if attempt == 3 or time.monotonic() + delay >= request_deadline:
            raise SourceChecksPending(f"{failure}: {endpoint}") from None
        print(f"{failure}: {endpoint}; retrying in {delay:.1f}s", file=sys.stderr, flush=True)
        time.sleep(delay)
    # gh interleaves the response headers inside the slurped JSON array.
    payload = re.sub(r"(?<=[\[,])HTTP/\d+(?:\.\d+)? 2\d\d[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n",
                     "", response.stdout)
    pages = json.loads(payload)
    if not isinstance(pages, list) or not pages:
        raise RuntimeError("Actions eligibility requires a paginated response")
    rows = []
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get(field), list):
            raise RuntimeError(f"Actions eligibility requires a {field} inventory")
        for row in page[field]:
            if not isinstance(row, dict):
                raise RuntimeError(f"Actions {field} entries must be objects")
            rows.append(row)
    return rows


def verify_source_checks(repository: str, sha: str, *, platform_profile: str = "full",
                         allow_pr_platform_checks: bool = False,
                         branch_diagnostic: bool = False,
                         poll_all: bool = False) -> dict[str, dict[str, int]]:
    """Require exact latest workflow attempts for the explicit caller target profile."""
    if (re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) is None
            or re.fullmatch(r"[0-9a-f]{40}", sha) is None):
        raise RuntimeError("Source eligibility requires a repository and full lowercase source SHA")
    if platform_profile not in {"full", "windows-linux"}:
        raise RuntimeError("Source eligibility requires an explicit supported platform profile")
    if branch_diagnostic and (platform_profile != "windows-linux" or allow_pr_platform_checks):
        raise RuntimeError("Branch diagnostics require the unpublished Windows and Linux profile")
    workflows = dict(REQUIRED_SOURCE_WORKFLOWS)
    if branch_diagnostic:
        workflows = {"Ad-hoc CI (full)" if check == "Required CI" else check: workflow
                     for check, workflow in workflows.items()}
    # WHY: optional failures cannot gate scoped candidates, while default full
    # nightlies/tags retain all existing native and Android qualification.
    if platform_profile == "full":
        workflows.update(OPTIONAL_PLATFORM_WORKFLOW)
    evidence = {}
    pr_platform = None
    active = []
    nested_platform_pending = False
    for check, workflow in workflows.items():
        if nested_platform_pending and check in OPTIONAL_PLATFORM_WORKFLOW:
            continue
        if allow_pr_platform_checks and check in OPTIONAL_PLATFORM_WORKFLOW and pr_platform is not None:
            evidence[check] = pr_platform
            continue
        rows = _action_rows(f"repos/{repository}/actions/workflows/{workflow}/runs?head_sha={sha}&per_page=100",
                            "workflow_runs")
        # WHY: this endpoint already filters by source. Dropping malformed or
        # foreign rows would disguise a broken inventory as an ordinary skip.
        for row in rows:
            if (row.get("head_sha") != sha or row.get("path") != f".github/workflows/{workflow}"
                    or (check == "Required CI" and row.get("event") not in ("push", "pull_request", "workflow_dispatch"))
                    or any(type(row.get(key)) is not int or row[key] <= 0 for key in ("id", "run_number", "run_attempt"))):
                raise RuntimeError(f"Invalid {check} workflow identity")
        if check == "Required CI":
            # WHY: ci.yml dispatches produce Ad-hoc CI checks. Select the latest
            # push or PR invocation that can produce Required CI.
            rows = [row for row in rows if row["event"] in ("push", "pull_request")]
        elif check == "Ad-hoc CI (full)":
            rows = [row for row in rows if row.get("event") == "workflow_dispatch"]
        if not rows:
            raise SourceChecksPending(f"No {check} workflow invocation for source {sha}")
        # WHY: an older green check must not mask a newer failed or queued
        # workflow, including one whose aggregate job has not started yet.
        # GitHub's run_number increments per workflow invocation and remains
        # unchanged by reruns; opaque database IDs do not define that ordering.
        latest = max(rows, key=lambda row: (row["run_number"], row["run_attempt"]))
        current = [row for row in rows if (row["run_number"], row["run_attempt"]) == (latest["run_number"], latest["run_attempt"])]
        if any((row["id"], row.get("status"), row.get("conclusion")) !=
               (latest["id"], latest.get("status"), latest.get("conclusion")) for row in current):
            raise RuntimeError(f"{check} latest workflow snapshot is inconsistent")
        status, conclusion = latest.get("status"), latest.get("conclusion")
        if (not isinstance(status, str)
                or status not in {"queued", "in_progress", "requested", "waiting", "pending", "completed"}
                or status != "completed" and conclusion is not None
                or status == "completed" and (not isinstance(conclusion, str) or conclusion not in {
                    "success", "failure", "cancelled", "skipped", "timed_out", "neutral",
                    "action_required", "stale", "startup_failure",
                })):
            raise RuntimeError(f"Invalid {check} latest workflow state")
        if status != "completed":
            message = f"{check} latest workflow attempt {latest['id']}/{latest['run_attempt']} is {status}"
            if not poll_all:
                raise SourceChecksActive(message)
            # WHY: a slow build must not hide a failed sibling. A ready PR's
            # platform proof comes from CI itself once the parent finishes.
            active.append(message)
            if check == "Required CI" and allow_pr_platform_checks and latest.get("event") == "pull_request":
                nested_platform_pending = True
            continue
        if conclusion != "success":
            raise SourceChecksNotReady(f"{check} latest workflow attempt must complete successfully")
        jobs = _action_rows(f"repos/{repository}/actions/runs/{latest['id']}/attempts/{latest['run_attempt']}/jobs?per_page=100",
                            "jobs")
        aggregate = [job for job in jobs if job.get("name") == check]
        if len(aggregate) != 1:
            raise RuntimeError(f"{check} latest attempt must contain exactly one required aggregate job")
        job = aggregate[0]
        if (type(job.get("id")) is not int or job["id"] <= 0
                or type(job.get("run_id")) is not int or job["run_id"] != latest["id"] or type(job.get("run_attempt")) is not int
                or job["run_attempt"] != latest["run_attempt"] or job.get("head_sha") != sha
                or (job.get("status"), job.get("conclusion")) != ("completed", "success")):
            raise RuntimeError(f"{check} aggregate must pass in the exact latest source workflow attempt")
        evidence[check] = {"runId": latest["id"], "runNumber": latest["run_number"],
                           "runAttempt": latest["run_attempt"], "jobId": job["id"]}
        if (allow_pr_platform_checks and platform_profile == "full" and check == "Required CI"
                and latest.get("event") == "pull_request"):
            # The reusable workflow is recorded as a job of CI on ready PRs.
            # Reuse that proof for a build-only candidate without dispatching it again.
            nested = [row for row in jobs if row.get("name") == "extra-platforms / Optional Platform CI"]
            if (len(nested) != 1 or type(nested[0].get("id")) is not int or nested[0]["id"] <= 0
                    or nested[0].get("run_id") != latest["id"] or nested[0].get("run_attempt") != latest["run_attempt"]
                    or nested[0].get("head_sha") != sha
                    or (nested[0].get("status"), nested[0].get("conclusion")) != ("completed", "success")):
                raise SourceChecksNotReady("Optional Platform CI must pass in the exact ready PR workflow attempt")
            pr_platform = {**evidence[check], "jobId": nested[0]["id"]}
    if active:
        raise SourceChecksActive(", ".join(active))
    return evidence


def wait_for_source_checks(repository: str, sha: str, *, platform_profile: str = "full",
                           allow_pr_platform_checks: bool = False,
                           branch_diagnostic: bool = False,
                           discovery_seconds: float = 480, interval_seconds: float = 30) -> dict[str, dict[str, int]]:
    """Bound missing inventory discovery while allowing confirmed runs to finish."""
    if not 0 <= discovery_seconds <= SCHEDULED_DISCOVERY_SECONDS or not 0 < interval_seconds <= 60:
        raise RuntimeError("Invalid source discovery or polling interval")
    discovery_deadline = None
    while True:
        try:
            return verify_source_checks(repository, sha, platform_profile=platform_profile,
                                        allow_pr_platform_checks=allow_pr_platform_checks,
                                        branch_diagnostic=branch_diagnostic, poll_all=True)
        except SourceChecksActive as error:
            discovery_deadline = None
            print(f"Waiting for source checks: {error}", file=sys.stderr, flush=True)
            time.sleep(interval_seconds)
        except SourceChecksPending as error:
            now = time.monotonic()
            if discovery_deadline is None:
                discovery_deadline = now + discovery_seconds
            remaining = discovery_deadline - now
            if remaining <= 0:
                raise SourceChecksNotReady(f"Exact-source discovery timed out: {error}") from error
            time.sleep(min(interval_seconds, remaining))


def _pr_nightly_read(endpoint: str) -> dict:
    """Read one GitHub object for the operator's build-only preflight."""
    try:
        response = run(("gh", "api", "--method", "GET", endpoint), timeout=15)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError("GitHub timed out reading PR Nightly preflight metadata") from error
    except subprocess.CalledProcessError as error:
        detail, _, _ = _github_api_failure(error)
        raise RuntimeError(f"GitHub PR Nightly preflight read failed ({detail})") from error
    payload = json.loads(response.stdout)
    if not isinstance(payload, dict):
        raise RuntimeError("PR Nightly preflight requires a GitHub object")
    return payload


def _ready_pr_nightly_head(number: int, sha: str) -> str:
    """Check the explicit source against the open, ready, same-repository PR."""
    pr = _pr_nightly_read(f"repos/{DEFAULT_REPOSITORY}/pulls/{number}")
    message = f"PR #{number} must be open and ready with the exact same-repository head {sha}"
    try:
        head, base = pr["head"], pr["base"]
        if (pr["number"] != number or pr["state"] != "open" or pr["draft"] is not False
                or base["ref"] != "main" or base["repo"]["full_name"] != DEFAULT_REPOSITORY
                or head["repo"]["full_name"] != DEFAULT_REPOSITORY or head["sha"] != sha):
            raise RuntimeError(message)
        ref = head["ref"]
    except (KeyError, TypeError) as error:
        raise RuntimeError(message) from error
    if not isinstance(ref, str) or not ref or ref == "main":
        raise RuntimeError(message)
    return ref


def _pr_nightly_branch_sha(ref: str) -> str:
    """Read the live commit for a branch in the release repository."""
    branch = _pr_nightly_read(f"repos/{DEFAULT_REPOSITORY}/git/ref/heads/{quote(ref, safe='/')}")
    target = branch.get("object")
    sha = target.get("sha") if isinstance(target, dict) and target.get("type") == "commit" else None
    if branch.get("ref") != f"refs/heads/{ref}" or not isinstance(sha, str) or re.fullmatch(r"[0-9a-f]{40}", sha) is None:
        raise RuntimeError(f"PR Nightly preflight requires an exact commit for branch {ref}")
    return sha


def verify_pr_nightly_dispatch(number: int, sha: str) -> dict:
    """Create the build-only dispatch payload after checking the exact ready PR and source CI."""
    if number < 1 or re.fullmatch(r"[0-9a-f]{40}", sha) is None:
        raise RuntimeError("PR Nightly preflight requires a positive PR number and a full lowercase source SHA")
    ref = _ready_pr_nightly_head(number, sha)
    base_sha = _pr_nightly_branch_sha("main")
    comparison = _pr_nightly_read(f"repos/{DEFAULT_REPOSITORY}/compare/{base_sha}...{sha}?per_page=1")
    merge_base = comparison.get("merge_base_commit")
    if not isinstance(merge_base, dict) or merge_base.get("sha") != base_sha:
        raise RuntimeError(f"PR #{number} head must contain the current main commit {base_sha}")
    checks = verify_source_checks(DEFAULT_REPOSITORY, sha, allow_pr_platform_checks=True)
    if _ready_pr_nightly_head(number, sha) != ref:
        raise RuntimeError(f"PR #{number} changed branches during the Nightly preflight")
    if _pr_nightly_branch_sha("main") != base_sha:
        raise RuntimeError("Canonical main moved during the PR Nightly preflight")
    if _pr_nightly_branch_sha(ref) != sha:
        raise RuntimeError(f"PR #{number} branch no longer points to {sha}")
    return {"repository": DEFAULT_REPOSITORY, "pullRequest": number, "sourceSha": sha, "baseSha": base_sha,
            "workflow": "nightly.yml",
            "dispatchPayload": {"ref": ref, "inputs": {"publish": False, "force": True}}, "sourceChecks": checks}


def nightly_tags_to_prune(releases: Sequence[dict[str, object]], keep: int) -> list[str]:
    """Selects only old immutable nightly prereleases for deletion."""

    if keep < 1:
        raise ValueError("nightly retention must keep at least one release")
    candidates = [
        release
        for release in releases
        if release.get("isPrerelease") is True
        and isinstance(release.get("tagName"), str)
        and NIGHTLY_TAG_RE.fullmatch(str(release["tagName"]))
        and release["tagName"] != PROFILE_UPGRADE_NIGHTLY_TAG
    ]
    candidates.sort(key=lambda release: str(release.get("createdAt", "")), reverse=True)
    return [str(release["tagName"]) for release in candidates[keep:]]


def stable_profile_baseline() -> dict:
    """Read the reviewed pins for the preceding numbered release."""
    baseline = json.loads(STABLE_PROFILE_BASELINE.read_text(encoding="utf-8"))
    if (not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", baseline["version"])
            or not re.fullmatch(r"[0-9a-f]{40}", baseline["sourceSha"])
            or type(baseline["schema"]) is not int or baseline["schema"] <= 0
            or set(baseline["desktop"]) != set(PROFILE_UPGRADE_FIXTURES)
            or not all(re.fullmatch(r"[0-9a-f]{64}", digest) for digest in baseline["desktop"].values())
            or not all(re.fullmatch(r"[0-9a-f]{64}", baseline["android"][field]) for field in (
                "apkSha256", "manifestSha256", "signerSha256"))
            or type(baseline["android"]["versionCode"]) is not int or baseline["android"]["versionCode"] <= 0):
        raise RuntimeError("Stable profile baseline requires exact numbered release, schema and artifact pins")
    return baseline


def _desktop_fixtures(baseline: dict) -> dict[str, tuple[str, str]]:
    return {platform: (suffix, baseline["desktop"][platform])
            for platform, (suffix, _) in PROFILE_UPGRADE_FIXTURES.items()}


def desktop_baseline_outputs(channel: str, version: str) -> dict[str, str]:
    """Select the trusted baseline and exact desktop package pins for the workflow."""
    stable = stable_profile_baseline() if channel == "stable" else None
    if stable is not None and tuple(map(int, stable["version"].split("."))) >= tuple(map(int, version.split("."))):
        raise RuntimeError("Stable profile baseline must precede the candidate version")
    fixtures = _desktop_fixtures(stable) if stable is not None else PROFILE_UPGRADE_FIXTURES
    return {
        "desktop_baseline": "stable" if stable is not None else "nightly",
        "desktop_baseline_version": stable["version"] if stable is not None else "",
        "desktop_baseline_schema": str(stable["schema"]) if stable is not None else "147",
        "desktop_baseline_source": stable["sourceSha"] if stable is not None else PROFILE_UPGRADE_NIGHTLY_SOURCE,
        "desktop_baseline_windows_sha256": fixtures["windows-x64"][1],
        "desktop_baseline_linux_sha256": fixtures["linux-amd64-musl"][1],
    }


def download_profile_upgrade_fixture(output: Path, platform: str = "windows-x64", *, baseline: str = "nightly") -> None:
    """Download the selected published fixture and hand off only verified bytes."""
    if baseline not in DESKTOP_BASELINES:
        raise ValueError("Unknown desktop profile baseline")
    stable = stable_profile_baseline() if baseline == "stable" else None
    tag = "rust-v" + stable["version"] if stable is not None else PROFILE_UPGRADE_NIGHTLY_TAG
    fixtures = _desktop_fixtures(stable) if stable is not None else PROFILE_UPGRADE_FIXTURES
    suffix, digest = fixtures[platform]
    output.parent.mkdir(parents=True, exist_ok=True)
    asset = f"emulebb-{tag}-{suffix}"
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        download = Path(directory) / asset
        run(("gh", "release", "download", tag, "--repo", DEFAULT_REPOSITORY,
             "--pattern", asset, "--output", str(download.resolve())))
        with download.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise RuntimeError("Published profile upgrade fixture does not match the pinned SHA-256")
        download.replace(output)


def required_windows_profile_import_cases(target: int) -> set[str]:
    """Return the exact pytest names for the selected Rust metadata schema."""
    # The published Nightly supplies schema 147. Reconstructed profile imports
    # start at 149. Rust migration tests exercise the intermediate 148 format.
    if target < 150:
        raise RuntimeError(f"Windows profile imports require schema 150 or newer, got {target}")
    profiles = ["current", "published-nightly", *(f"schema-{n}" for n in range(149, target))]
    test = "test_operator_import_reuses_shareddir_hashes_with_existing_profile"
    return {f"{test}[{profile}-{flavor}]" for profile in profiles for flavor in ("stock", "mfc")}


def verify_windows_profile_import_cases(source_root: Path, names: Sequence[str]) -> int:
    """Check the exact import cases at collection and after execution, returning their target schema."""
    target = metadata_schema_version((source_root / METADATA_SCHEMA_PATH).read_text(encoding="utf-8"))
    required = required_windows_profile_import_cases(target)
    observed = Counter(names)
    if observed != Counter(required):
        missing = sorted(required - observed.keys())
        unexpected = sorted(observed.keys() - required)
        duplicates = sorted(name for name, count in observed.items() if count > 1)
        raise RuntimeError(
            f"Incomplete Windows import matrix for schema {target}. Expected {len(required)} cases, got {len(names)}. "
            f"Missing {missing}, unexpected {unexpected}, duplicates {duplicates}. "
            "Check the pinned Harness profile fixtures against the selected Rust source."
        )
    return target


def verify_windows_profile_imports(report: Path, source_root: Path) -> None:
    """Require a passing stock and MFC import for every supported fixture."""
    document = ET.parse(report).getroot()
    suites = document.findall("testsuite")
    if document.tag != "testsuites" or len(suites) != 1:
        raise RuntimeError("Expected a single Windows profile import test suite")
    suite = suites[0]
    cases = suite.findall("testcase")
    if (any(suite.get(field) != "0" for field in ("skipped", "errors", "failures"))
            or suite.get("tests") != str(len(cases))
            or any(node.tag in {"skipped", "failure", "error"} for case in cases for node in case)):
        raise RuntimeError("Stable profile import and upgrade tests must pass without skips")
    verify_windows_profile_import_cases(source_root, [case.get("name", "") for case in cases])


def verify_profile_upgrade_fixtures(builder: Path, builder_sha: str, *, desktop_baseline: str = "nightly",
                                    candidate_version: str | None = None) -> dict[str, object]:
    """Check the published upgrade fixture inventory without transferring package bytes."""
    from release_publish import checked_checkout

    builder = checked_checkout(builder, builder_sha, label="Profile-upgrade Builder")
    if desktop_baseline not in DESKTOP_BASELINES:
        raise ValueError("Unknown desktop profile baseline")
    # The schema-147 stock/MFC import exercise still needs these retained historical bytes.
    result = verify_published_profile_assets(
        PROFILE_UPGRADE_NIGHTLY_TAG, PROFILE_UPGRADE_NIGHTLY_SOURCE,
        dict(PROFILE_UPGRADE_FIXTURES.values()), prerelease=True,
    )
    result["builderSha"] = builder_sha
    if desktop_baseline == "stable":
        baseline = stable_profile_baseline()
        verify_preceding_stable(baseline["version"], candidate_version)
        expected = dict(_desktop_fixtures(baseline).values())
        expected.update({
            "android-universal.apk": baseline["android"]["apkSha256"],
            "android-universal.apk.manifest.json": baseline["android"]["manifestSha256"],
        })
        result["stableBaseline"] = verify_published_profile_assets(
            "rust-v" + baseline["version"], baseline["sourceSha"], expected, prerelease=False,
        )
    return result


def verify_preceding_stable(baseline_version: str, candidate_version: str | None) -> None:
    """Reject stale pins even when the older pinned release still exists."""
    from release_publish import gh_rows

    if not candidate_version or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", candidate_version):
        raise RuntimeError("Stable profile verification requires the numbered candidate version")
    candidate = tuple(map(int, candidate_version.split(".")))
    older = []
    for release in gh_rows(f"repos/{DEFAULT_REPOSITORY}/releases?per_page=100"):
        tag = re.fullmatch(r"rust-v([0-9]+\.[0-9]+\.[0-9]+)", str(release.get("tag_name")))
        if tag and release.get("draft") is False and release.get("prerelease") is False and release.get("published_at"):
            version = tuple(map(int, tag[1].split(".")))
            if version < candidate:
                older.append(version)
    if not older or max(older) != tuple(map(int, baseline_version.split("."))):
        raise RuntimeError("Stable profile baseline must match the preceding published numbered release")


def verify_published_profile_assets(tag: str, source: str, expected: dict[str, str], *, prerelease: bool) -> dict[str, object]:
    """Verify published baseline metadata against source and digest pins before packaging."""
    from release_publish import gh_rows

    repository = f"repos/{DEFAULT_REPOSITORY}"
    actual = run(("gh", "api", f"{repository}/commits/refs/tags/{tag}", "--jq", ".sha"), timeout=60).stdout.strip()
    if actual != source:
        raise RuntimeError("Published profile upgrade tag differs from its pinned source")
    release = json.loads(run(("gh", "api", f"{repository}/releases/tags/{tag}"), timeout=60).stdout)
    if (not isinstance(release, dict) or release.get("tag_name") != tag or release.get("draft") is not False
            or release.get("prerelease") is not prerelease or type(release.get("id")) is not int or release["id"] <= 0):
        raise RuntimeError("Profile upgrade requires the exact published release")
    assets = gh_rows(f"{repository}/releases/{release['id']}/assets?per_page=100")
    verified = []
    for suffix, digest in expected.items():
        name = f"emulebb-{tag}-{suffix}"
        matches = [row for row in assets if row.get("name") == name]
        if len(matches) != 1:
            raise RuntimeError(f"Missing or repeated published profile upgrade asset: {name}")
        asset = matches[0]
        if (asset.get("state") != "uploaded" or type(asset.get("size")) is not int or asset["size"] <= 0
                or asset.get("digest") != f"sha256:{digest}"):
            raise RuntimeError(f"Published profile upgrade asset metadata differs from its pin: {name}")
        verified.append({"name": name, "sizeBytes": asset["size"], "sha256": digest})
    return {"tag": tag, "sourceSha": source, "releaseId": release["id"], "assets": verified}


def prune(repository: str, keep: int, *, dry_run: bool) -> list[str]:
    """Deletes old nightly releases and their matching tags after strict filtering."""

    response = run(
        (
            "gh",
            "release",
            "list",
            "--repo",
            repository,
            "--limit",
            "100",
            "--json",
            "tagName,createdAt,isPrerelease",
        )
    )
    selected = nightly_tags_to_prune(json.loads(response.stdout), keep)
    if not dry_run:
        for tag in selected:
            run(("gh", "release", "delete", tag, "--repo", repository, "--cleanup-tag", "--yes"))
    return selected


def build_parser() -> argparse.ArgumentParser:
    """Builds the command-line parser."""

    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    metadata_parser = subparsers.add_parser("metadata", help="Compute the nightly version and source range.")
    metadata_parser.add_argument("--date", help="UTC YYYYMMDD override used by deterministic tests.")
    metadata_parser.add_argument("--force", type=parse_bool, default=False)
    metadata_parser.add_argument("--publish", type=parse_bool, default=False)
    metadata_parser.add_argument("--scheduled", type=parse_bool, default=False)
    metadata_parser.add_argument("--repository", default=DEFAULT_REPOSITORY)
    metadata_parser.add_argument("--github-output", type=Path)

    notes_parser = subparsers.add_parser("notes", help="Write compact nightly release notes.")
    notes_parser.add_argument("--version", required=True)
    notes_parser.add_argument("--previous-ref", required=True)
    notes_parser.add_argument("--repository", default=DEFAULT_REPOSITORY)
    notes_parser.add_argument("--output", type=Path, required=True)
    notes_parser.add_argument("--source-root", type=Path, default=ROOT,
                              help="Candidate Git history to read as data using this trusted helper.")

    documents_parser = subparsers.add_parser("release-docs", help="Preflight and generate immutable-source release documents.")
    documents_parser.add_argument("--version", required=True)
    documents_parser.add_argument("--channel", choices=("beta", "candidate", "nightly", "stable"), required=True)
    documents_parser.add_argument("--source-sha", required=True)
    documents_parser.add_argument("--source-root", type=Path, required=True)
    documents_parser.add_argument("--previous-ref", default="")
    documents_parser.add_argument("--output-dir", type=Path, required=True)
    documents_parser.add_argument("--repository", default=DEFAULT_REPOSITORY)
    preflight_parser = subparsers.add_parser("release-preflight", help="Run the same document preflight on this local checkout.")
    preflight_parser.add_argument("--output-dir", type=Path, required=True)

    verify_parser = subparsers.add_parser(
        "verify-source",
        help="Require build, conformance, policy, and CodeQL checks for one commit.",
    )
    verify_parser.add_argument("--repository", default=DEFAULT_REPOSITORY)
    verify_parser.add_argument("--allow-pr-platform-checks", type=parse_bool, default=False)
    verify_parser.add_argument("--branch-diagnostic", type=parse_bool, default=False)
    verify_parser.add_argument("--sha", required=True)
    verify_parser.add_argument("--platform-profile", choices=("full", "windows-linux"), default="full")

    pr_nightly_parser = subparsers.add_parser(
        "verify-pr-nightly-dispatch",
        help="Read-only preflight for a build-only Nightly on a ready PR's exact head.",
    )
    pr_nightly_parser.add_argument("--pr", type=int, required=True)
    pr_nightly_parser.add_argument("--sha", required=True)

    fixture_parser = subparsers.add_parser("profile-upgrade-fixture", help="Download a verified published upgrade fixture.")
    fixture_parser.add_argument("--output", type=Path, required=True)
    fixture_parser.add_argument("--platform", choices=PROFILE_UPGRADE_FIXTURES, default="windows-x64")
    fixture_parser.add_argument("--desktop-baseline", choices=DESKTOP_BASELINES, default="nightly")
    imports = subparsers.add_parser("verify-windows-profile-imports", help="Verify the Stable Windows import matrix.")
    imports.add_argument("--report", type=Path, required=True)
    imports.add_argument("--source-root", type=Path, required=True)
    fixture_check = subparsers.add_parser("verify-profile-upgrade-fixtures",
                                         help="Check the exact published Stable upgrade fixtures without downloading them.")
    fixture_check.add_argument("--builder-repo", type=Path, required=True)
    fixture_check.add_argument("--builder-sha", required=True)
    fixture_check.add_argument("--desktop-baseline", choices=DESKTOP_BASELINES, default="nightly")
    fixture_check.add_argument("--candidate-version")

    prune_parser = subparsers.add_parser("prune", help="Keep only the newest immutable nightly releases.")
    prune_parser.add_argument("--repository", default=DEFAULT_REPOSITORY)
    prune_parser.add_argument("--keep", type=int, default=14)
    prune_parser.add_argument("--dry-run", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Runs one nightly-release helper command."""

    args = build_parser().parse_args(argv)
    if args.command in {"release-docs", "release-preflight"}:
        if args.command == "release-preflight":
            write_release_documents(version=workspace_version(), channel="candidate",
                                    source_sha=git_output("rev-parse", "HEAD"), source_root=ROOT,
                                    previous_ref="", output_dir=args.output_dir)
        else:
            write_release_documents(version=args.version, channel=args.channel, source_sha=args.source_sha,
                                    source_root=args.source_root, previous_ref=args.previous_ref,
                                    output_dir=args.output_dir, repository=args.repository)
        print(args.output_dir)
        return 0
    if args.command == "metadata":
        values = metadata(
            date=args.date,
            force=args.force,
            publish=args.publish,
            scheduled=args.scheduled,
            repository=args.repository,
        )
        if args.github_output:
            write_github_output(args.github_output, values)
        print(json.dumps(values, indent=2))
        return 0
    if args.command == "notes":
        if not SAFE_REF_RE.fullmatch(args.previous_ref):
            raise RuntimeError(f"unsafe previous nightly ref: {args.previous_ref}")
        source_sha = git_output("rev-parse", "HEAD", root=args.source_root).lower()
        raw_log = git_output("log", "--reverse", "--format=%H%x09%s", f"{args.previous_ref}..{source_sha}", root=args.source_root)
        schema_version = metadata_schema_version_at_ref(source_sha, root=args.source_root)
        previous_schema_version = metadata_schema_version_at_ref(args.previous_ref, root=args.source_root)
        rendered = render_notes(
            version=args.version,
            previous_ref=args.previous_ref,
            source_sha=source_sha,
            schema_version=schema_version,
            previous_schema_version=previous_schema_version,
            changes=changes_from_log(raw_log),
            repository=args.repository,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8", newline="\n")
        print(args.output)
        return 0
    if args.command == "verify-source":
        wait_for_source_checks(args.repository, args.sha, platform_profile=args.platform_profile,
                               allow_pr_platform_checks=args.allow_pr_platform_checks, branch_diagnostic=args.branch_diagnostic)
        print(f"required source checks passed for {args.sha}")
        return 0
    if args.command == "verify-pr-nightly-dispatch":
        print(json.dumps(verify_pr_nightly_dispatch(args.pr, args.sha), indent=2))
        return 0
    if args.command == "verify-windows-profile-imports":
        verify_windows_profile_imports(args.report, args.source_root)
        return 0
    if args.command == "profile-upgrade-fixture":
        download_profile_upgrade_fixture(args.output, args.platform, baseline=args.desktop_baseline)
        print(args.output)
        return 0
    if args.command == "verify-profile-upgrade-fixtures":
        fixtures = verify_profile_upgrade_fixtures(
            args.builder_repo, args.builder_sha, desktop_baseline=args.desktop_baseline,
            candidate_version=args.candidate_version,
        )
        print(json.dumps(fixtures, indent=2))
        return 0
    if args.command == "prune":
        selected = prune(args.repository, args.keep, dry_run=args.dry_run)
        print(json.dumps({"deleted" if not args.dry_run else "selected": selected}, indent=2))
        return 0
    raise AssertionError(f"unhandled command: {args.command}")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (RuntimeError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"nightly release error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc

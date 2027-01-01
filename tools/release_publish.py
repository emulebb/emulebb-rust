#!/usr/bin/env python3
"""Validate release publication inputs before they become externally visible."""

from __future__ import annotations

import argparse
import errno
import html
import importlib
import os
import hashlib
import json
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Mapping, Sequence
from urllib.parse import quote, unquote


sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[1]
GITHUB_RELEASE_BODY_CHAR_LIMIT = 125_000
GITHUB_RELEASE_BODY_SOFT_LIMIT = 110_000
PUBLIC_RELEASE_CHANNELS = frozenset({"beta", "nightly", "stable"})
# Optional until shipped. A selected CPU needs every same-run proof.
_STABLE_GNU_ADDITIONS = {
    "armv7": "ARMv7 hard-float (armhf)",
    "riscv64": "RISC-V 64-bit (RV64GC)",
    "ppc64le": "PowerPC64 little-endian (ppc64le)",
    "i686": "x86 32-bit (i686)",
}
OCI_DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
COMMIT_SHA_RE = re.compile(r"[0-9a-f]{40}")
SHA256_RE = re.compile(r"[0-9a-f]{64}")
SEMVER_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)"
    r"(?:-(?:"
    r"(?:0|[1-9][0-9]*)|"
    r"(?:[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r")(?:\.(?:"
    r"(?:0|[1-9][0-9]*)|"
    r"(?:[0-9A-Za-z-]*[A-Za-z-][0-9A-Za-z-]*)"
    r"))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
BETA_VERSION_RE = re.compile(
    r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\."
    r"(?:0|[1-9][0-9]*)-beta\.(?:0|[1-9][0-9]*)"
)
STABLE_VERSION_RE = re.compile(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)")
NIGHTLY_SUFFIX_RE = re.compile(r"nightly\.[0-9]{8}\.g[0-9a-f]{7,40}")
MAX_INDEX_BYTES = 1024 * 1024
OPENBSD_ARM64_DEFERRALS = {
    "0.1.0": "native-build-hosted-runtime-limit",
}


def expected_native_bsd_deferral(version: str) -> dict[str, str]:
    """Select only the OpenBSD ARM64 exceptions approved for a specific release."""
    reason = OPENBSD_ARM64_DEFERRALS.get(version)
    return {"openbsd-arm64": reason} if reason else {}


ANDROID_STANDALONES = {
    "arm64-v8a": "ARM64 · most phones and tablets",
    "armeabi-v7a": "32-bit ARM · older devices and TVs",
    "x86_64": "Intel or AMD 64-bit",
}


def android_version_code(now: datetime | None = None) -> int:
    """One UTC authority across manual and scheduled APK entrypoints."""
    code = int(((now or datetime.now(UTC)) - datetime(2020, 1, 1, tzinfo=UTC)).total_seconds())
    if not 1 <= code <= 2_100_000_000:
        raise RuntimeError("Android version code is outside its supported UTC range")
    return code


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def resolve_workflow_source(
    workflow_sha: str, *, source_ref: str = "", candidate_ref: str = "",
) -> str:
    """Bind release source to the immutable revision owning its workflow.

    Independently selected source can execute build code with access to the
    default branch's cache scope, even when contents permissions are read-only.
    """
    if COMMIT_SHA_RE.fullmatch(workflow_sha) is None:
        raise RuntimeError("workflow revision must be a full lowercase commit SHA")
    for requested in (source_ref, candidate_ref):
        if not requested:
            continue
        if COMMIT_SHA_RE.fullmatch(requested) is None:
            raise RuntimeError("release source assertion must be a full lowercase commit SHA")
        if requested != workflow_sha:
            raise RuntimeError(
                "release source must match the workflow revision; select its branch or tag "
                "when dispatching the workflow"
            )
    return workflow_sha


def resolve_platform_profile(profile: str, *, event_name: str, channel: str, publish: str,
                             branch_diagnostic: bool = False) -> str:
    """Allow a reduced inventory only for explicitly unpublished manual candidates."""
    if profile not in {"full", "windows-linux"} or publish not in {"true", "false"}:
        raise RuntimeError("Invalid release platform profile or publish assertion")
    if branch_diagnostic and (profile != "windows-linux" or channel != "nightly"):
        raise RuntimeError("Branch diagnostics require the Windows/Linux profile and Nightly migration behavior")
    reduced_channel = "nightly" if branch_diagnostic else "candidate"
    if profile != "full" and (event_name != "workflow_dispatch" or channel != reduced_channel or publish != "false"):
        raise RuntimeError("Windows/Linux profile requires an unpublished manual candidate")
    return profile


def native_matrix(platform_profile: str) -> list[dict[str, str]]:
    """Bind native package and smoke matrices to the validated caller profile."""
    if platform_profile not in {"full", "windows-linux"}:
        raise RuntimeError("Invalid release platform profile")
    targets = [
        {"os": "windows", "arch": "x64", "slug": "windows-x64", "runner": "windows-latest"},
        {"os": "windows", "arch": "ARM64", "slug": "windows-arm64", "runner": "windows-11-arm"},
        {"os": "linux", "arch": "x64", "slug": "linux-x64", "runner": "ubuntu-24.04"},
        {"os": "linux", "arch": "ARM64", "slug": "linux-arm64", "runner": "ubuntu-24.04-arm"},
    ]
    if platform_profile == "full":
        targets.extend([
            {"os": "macos", "arch": "x64", "slug": "macos-x64", "runner": "macos-15-intel"},
            {"os": "macos", "arch": "ARM64", "slug": "macos-arm64", "runner": "macos-15"},
        ])
    return targets


def workspace_version(root: Path = ROOT) -> str:
    """Return the validated Cargo workspace package version."""

    try:
        with (root / "Cargo.toml").open("rb") as stream:
            value = tomllib.load(stream)["workspace"]["package"]["version"]
    except (OSError, KeyError, tomllib.TOMLDecodeError) as error:
        raise RuntimeError(f"could not read Cargo workspace version: {error}") from error
    if not isinstance(value, str) or SEMVER_RE.fullmatch(value) is None:
        raise RuntimeError(f"Cargo workspace version is not valid SemVer: {value!r}")
    return value


def resolve_release_version(
    *,
    requested_version: str,
    channel: str,
    ref_name: str,
    ref_type: str,
    cargo_version: str,
    stable_rehearsal: bool = False,
) -> str:
    """Resolve one release version and bind it to its authoritative source."""

    if SEMVER_RE.fullmatch(cargo_version) is None:
        raise RuntimeError(f"Cargo workspace version is not valid SemVer: {cargo_version!r}")
    requested = requested_version.strip()

    if stable_rehearsal:
        if channel != "stable" or ref_type != "branch" or STABLE_VERSION_RE.fullmatch(cargo_version) is None:
            raise RuntimeError("stable rehearsals require a branch with a numbered Cargo version")
        if requested and requested != cargo_version:
            raise RuntimeError("stable rehearsal version does not match Cargo version")
        return cargo_version

    if channel in {"beta", "stable"}:
        if ref_type != "tag":
            raise RuntimeError(f"{channel} releases require a rust-v* tag")
        tag = re.fullmatch(r"rust-v(?P<version>.+)", ref_name)
        pattern = STABLE_VERSION_RE if channel == "stable" else BETA_VERSION_RE
        if tag is None or pattern.fullmatch(tag.group("version")) is None:
            raise RuntimeError(f"invalid {channel} release tag: {ref_name!r}")
        version = tag.group("version")
        if requested and requested != version:
            raise RuntimeError(
                f"requested version {requested!r} does not match release tag {ref_name!r}"
            )
        if version != cargo_version:
            raise RuntimeError(
                f"release tag version {version!r} does not match Cargo version "
                f"{cargo_version!r}"
            )
        return version

    if channel == "nightly":
        if BETA_VERSION_RE.fullmatch(cargo_version):
            prefix = f"{cargo_version}."
        elif STABLE_VERSION_RE.fullmatch(cargo_version):
            prefix = f"{cargo_version}-"
        else:
            raise RuntimeError(
                f"nightly releases require a numbered or beta Cargo version, got {cargo_version!r}"
            )
        suffix = requested.removeprefix(prefix)
        if not requested.startswith(prefix) or NIGHTLY_SUFFIX_RE.fullmatch(suffix) is None:
            raise RuntimeError(
                f"nightly version {requested!r} is not derived from Cargo version "
                f"{cargo_version!r}"
            )
        return requested

    if channel == "candidate":
        if ref_type == "tag":
            raise RuntimeError("tagged releases must use the beta or stable channel")
        if requested and requested != cargo_version:
            raise RuntimeError(
                f"candidate version {requested!r} does not match Cargo version "
                f"{cargo_version!r}"
            )
        return cargo_version

    raise RuntimeError(f"unsupported release channel: {channel!r}")


def resolve_workflow_release(
    *, event_name: str, ref_type: str, ref_name: str, requested_channel: str,
    requested_version: str, publish: bool, stable_rehearsal: bool,
    rehearse_distributions: bool, cargo_version: str, stable_tag: str = "", branch_diagnostic: bool = False,
    android_profile_upgrade: bool = False,
) -> dict[str, str]:
    """Bind build and publication intent to the trusted workflow event and source."""
    if stable_tag:
        if (event_name != "workflow_dispatch" or ref_type != "branch" or ref_name != "main"
                or publish or stable_rehearsal or rehearse_distributions or requested_channel or requested_version):
            raise RuntimeError("Stable publication requires a standalone manual run on main")
        channel = "stable"
        publish = True
        ref_name, ref_type = stable_tag, "tag"
    elif event_name in {"push", "workflow_dispatch"} and ref_type == "tag":
        if publish or stable_rehearsal or rehearse_distributions or requested_channel:
            raise RuntimeError("release tags derive their publication mode without workflow inputs")
        if STABLE_VERSION_RE.fullmatch(ref_name.removeprefix("rust-v")):
            raise RuntimeError("Stable publication requires publish_stable on main")
        raise RuntimeError("Historical Beta tags are not publishable by this workflow")
    elif event_name == "workflow_dispatch" and ref_type == "branch":
        if stable_rehearsal and (publish or requested_channel or rehearse_distributions):
            raise RuntimeError("stable rehearsal is a standalone unpublished mode")
        channel = "stable" if stable_rehearsal else requested_channel or "candidate"
        if channel not in {"candidate", "nightly"} and not stable_rehearsal:
            raise RuntimeError("manual stable builds require explicit rehearsal mode")
        if publish and (channel != "nightly" or ref_name != "main" or rehearse_distributions):
            raise RuntimeError("workflow dispatch can only publish a Nightly from main")
    else:
        raise RuntimeError("release requires a tag push or a manual run")

    if branch_diagnostic and (event_name != "workflow_dispatch" or ref_type != "branch" or ref_name == "main"
                              or channel != "nightly" or publish or rehearse_distributions):
        raise RuntimeError("Branch diagnostics require an unpublished Nightly on a topic branch")
    if android_profile_upgrade and not branch_diagnostic:
        raise RuntimeError("An explicit Android profile upgrade requires an unpublished branch diagnostic")
    version = resolve_release_version(
        requested_version=requested_version, channel=channel, ref_name=ref_name,
        ref_type=ref_type, cargo_version=cargo_version, stable_rehearsal=stable_rehearsal,
    )
    title = f"eMuleBB Rust {version}"
    if channel == "nightly":
        _, date, commit_ref = version.rsplit(".", 2)
        release_date = datetime.strptime(date, "%Y%m%d").date().isoformat()
        title = f"eMuleBB Rust Nightly · {release_date} · {commit_ref[1:9]}"
    # The stable rehearsal exercises the same inventory as an approved stable tag.
    return {
        "version": version,
        "title": title,
        "channel": channel,
        "publish": str(publish).lower(),
        "android": str(android_profile_upgrade or not branch_diagnostic and channel in {"stable", "nightly"}).lower(),
        "distributions": str(channel == "stable" or (channel == "nightly" and (publish or rehearse_distributions))).lower(),
    }


def _read_unique_regular_member(
    archive: tarfile.TarFile,
    name: str,
    *,
    max_bytes: int | None = None,
) -> bytes:
    """Read one exact regular-file member and reject ambiguous archives."""

    matches = [member for member in archive.getmembers() if member.name == name]
    if len(matches) != 1:
        raise RuntimeError(f"OCI archive must contain exactly one {name!r}")
    member = matches[0]
    if not member.isfile():
        raise RuntimeError(f"OCI archive member {name!r} is not a regular file")
    if max_bytes is not None and member.size > max_bytes:
        raise RuntimeError(f"OCI archive member {name!r} exceeds {max_bytes} bytes")
    stream = archive.extractfile(member)
    if stream is None:
        raise RuntimeError(f"could not read OCI archive member {name!r}")
    return stream.read()


def oci_archive_digest(path: Path) -> str:
    """Return the verified manifest digest represented by one OCI archive."""

    try:
        with tarfile.open(path, mode="r:*") as archive:
            index_bytes = _read_unique_regular_member(
                archive,
                "index.json",
                max_bytes=MAX_INDEX_BYTES,
            )
            try:
                index = json.loads(index_bytes)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise RuntimeError("OCI archive index.json is not valid JSON") from error

            if not isinstance(index, dict) or index.get("schemaVersion") != 2:
                raise RuntimeError("OCI archive index.json must use schemaVersion 2")
            manifests = index.get("manifests")
            if not isinstance(manifests, list) or len(manifests) != 1:
                raise RuntimeError("OCI archive index.json must describe exactly one manifest")
            descriptor = manifests[0]
            if not isinstance(descriptor, dict):
                raise RuntimeError("OCI archive manifest descriptor must be an object")
            digest = descriptor.get("digest")
            if not isinstance(digest, str) or OCI_DIGEST_RE.fullmatch(digest) is None:
                raise RuntimeError("OCI archive manifest has an invalid sha256 digest")

            algorithm, hex_digest = digest.split(":", maxsplit=1)
            blob = _read_unique_regular_member(
                archive,
                f"blobs/{algorithm}/{hex_digest}",
                max_bytes=MAX_INDEX_BYTES,
            )
    except (OSError, tarfile.TarError) as error:
        raise RuntimeError(f"could not read OCI archive {path}: {error}") from error

    actual_digest = f"sha256:{hashlib.sha256(blob).hexdigest()}"
    if actual_digest != digest:
        raise RuntimeError(
            f"OCI archive manifest digest mismatch: expected {digest}, got {actual_digest}"
        )
    return digest


def checked_checkout(root: Path, expected_sha: str, *, label: str) -> Path:
    """Require a clean Git root at the caller's immutable revision before loading code."""
    if COMMIT_SHA_RE.fullmatch(expected_sha) is None:
        raise RuntimeError(f"{label} requires a full lowercase commit SHA")
    root = root.resolve()
    if not root.is_dir():
        raise RuntimeError(f"{label} checkout does not exist")

    def git(*arguments: str) -> str:
        return subprocess.check_output(["git", "-C", str(root), *arguments], text=True, timeout=30).strip()

    if (Path(git("rev-parse", "--show-toplevel")).resolve() != root
            or git("rev-parse", "HEAD") != expected_sha
            or git("status", "--porcelain", "--untracked-files=all")):
        raise RuntimeError(f"{label} must be a clean Git root at the required revision")
    return root


def candidate_owner(args: argparse.Namespace):
    """Load packaging code only after verifying its clean, pinned checkout."""
    expected = {"GITHUB_REPOSITORY": args.repository, "GITHUB_RUN_ID": args.run_id,
                "GITHUB_RUN_ATTEMPT": args.run_attempt, "GITHUB_WORKFLOW_SHA": args.workflow_sha}
    if os.environ.get("GITHUB_ACTIONS") != "true" or any(
        os.environ.get(key) != value for key, value in expected.items()
    ):
        raise RuntimeError("Candidate control requires the actual GitHub run and workflow identities")
    checked_checkout(ROOT, args.workflow_sha, label="Release control")
    build_root = checked_checkout(args.build_repo, args.release_validator_build_ref, label="Release reader")
    for name, module in tuple(sys.modules.items()):
        if name == "emule_workspace" or name.startswith("emule_workspace."):
            filename = getattr(module, "__file__", None)
            if filename is None or not Path(filename).resolve().is_relative_to(build_root):
                raise RuntimeError("A different packaging owner is already loaded")
    # WHY: candidate metadata selects no executable code. The explicit checkout
    # must pass its source fence before Python imports any packaging helper.
    sys.path.insert(0, str(build_root))
    try:
        owner = importlib.import_module("emule_workspace.release_candidate")
    finally:
        sys.path.pop(0)
    if Path(owner.__file__).resolve() != build_root / "emule_workspace/release_candidate.py":
        raise RuntimeError("Candidate verification loaded a different packaging owner")
    return owner


def candidate_context(args: argparse.Namespace, owner):
    apk = {}
    android = args.channel in {"nightly", "stable"}
    if args.apk_universal_api28 not in {"true", "false"} or (args.apk_universal_api28 == "true" and not android):
        raise RuntimeError("API 28 APK candidate mode requires a Nightly or stable release")
    if args.channel == "stable" and args.apk_universal_api28 != "true":
        raise RuntimeError("Stable APK validation requires the signed universal APK")
    if android:
        if not all((args.apk_build_ref, args.apk_harness_ref, args.apk_signer_sha256, args.apk_harness_repo, args.apk_version_code)):
            raise RuntimeError(f"{args.channel.capitalize()} APK validation requires explicit source, signer, version code and Harness authorities")
        harness = checked_checkout(args.apk_harness_repo, args.apk_harness_ref, label="APK Harness")
        apk = {"apk_sources": owner.ApkSourceContext(args.apk_build_ref, args.apk_harness_ref),
               "apk_signer_sha256": args.apk_signer_sha256, "apk_harness_root": harness,
               "apk_version_code": args.apk_version_code, "apk_universal_api28": args.apk_universal_api28 == "true"}
    profile = {}
    if args.channel == "stable":
        from nightly_release import metadata_schema_version_at_ref, stable_profile_baseline

        profile = {
            "stable_profile_baseline": stable_profile_baseline(),
            "profile_target_schema": metadata_schema_version_at_ref(args.source_sha, root=ROOT),
        }
    return owner.CandidateContext(
        version=args.release_version, channel=args.channel,
        source={"emulebbRust": args.source_sha, "emulebbBuild": args.emulebb_build_ref,
                "emulebbBuildTests": args.emulebb_build_tests_ref, "emulebbTooling": args.emulebb_tooling_ref,
                "emulebbMiniupnp": args.emulebb_miniupnp_ref, "emulebbLibpcpnatpmp": args.emulebb_libpcpnatpmp_ref},
        workflow={"repository": args.repository, "runId": args.run_id,
                  "runAttempt": args.run_attempt, "workflowSha": args.workflow_sha},
        platform_profile=args.platform_profile,
        release_validator_build_sha=args.release_validator_build_ref,
        oci_builder_sha=args.oci_builder_ref,
        producer_build_root=getattr(args, "producer_build_repo", None),
        **apk, **profile,
    ).checked()


def archive_identity_reader(args: argparse.Namespace):
    harness = checked_checkout(args.harness_repo, args.emulebb_build_tests_ref, label="OCI reader")
    identities = runpy.run_path(str(harness / "scripts/smoke-rust-container.py"))["oci_platform_identities"]

    def read(archive: Path):
        return oci_archive_digest(archive), identities(archive)

    return read


def release_download_guidance(data: dict, layout: dict, candidate_name: str, *,
                              local_asset_urls: dict[str, str] | None = None, quick_only: bool = False) -> str:
    """Render downloads from the verified inventory and exact OCI identities."""
    version = data["releaseVersion"]
    stem = f"emulebb-rust-v{version}-"
    names = {artifact["name"] for artifact in data["artifacts"]}
    local = local_asset_urls is not None
    public_release = not local and data.get("channel") in PUBLIC_RELEASE_CHANNELS
    if local:
        if (data.get("origin") != "local-development" or "workflow" not in data or data["workflow"] is not None
                or data.get("publicationEligible") is not False or set(local_asset_urls) != names | {candidate_name}):
            raise RuntimeError("Local download guidance requires an unpublished inventory and exact artifact links")
    else:
        workflow = data["workflow"]
        repository = workflow["repository"]
        base = f"https://github.com/{repository}/releases/download/rust-v{quote(version, safe='')}"

    def link(name: str, label: str = "") -> str:
        target = local_asset_urls[name] if local else f"{base}/{quote(name, safe='')}"
        return f"[{label or name.removeprefix(stem)}]({target})"

    native_heading = "Quick downloads" if public_release else "Native packages"
    groups = {native_heading: [], "Portable Linux musl": []}
    quick_labels = {".zip": "ZIP", ".deb": "DEB (Debian/Ubuntu)", ".appimage": "AppImage", ".dmg": "DMG"}
    platforms = {"windows-x64": "Windows x64", "windows-arm64": "Windows ARM64",
                 "linux-x64": "Linux x64 GNU", "linux-arm64": "Linux ARM64 GNU",
                 "macos-x64": "macOS Intel", "macos-arm64": "macOS Apple Silicon",
                 "linux-x64-musl": "Linux x64 musl", "linux-arm64-musl": "Linux ARM64 musl"}
    payloads = set()
    for platform, assets in layout.items():
        present = [name for name in assets if name in names]
        if present:
            heading = "Portable Linux musl" if platform.endswith("-musl") else native_heading
            downloads = (link(name, quick_labels.get(Path(name).suffix.lower(), ""))
                         if public_release and heading == native_heading else link(name) for name in present)
            groups[heading].append((platforms.get(platform, platform), " · ".join(downloads)))
            payloads.update(present)
    # WHY: Builder has already validated the candidate manifest and package
    # proofs. Render its verified public filenames independently of evidence keys.
    apk = stem + "android-universal.apk"
    standalones = {stem + f"android-{abi}.apk": (abi, label) for abi, label in ANDROID_STANDALONES.items()}
    android_apks = {name for name in names if name.startswith(stem + "android-") and name.endswith(".apk")}
    if android_apks - {apk} and (android_apks != {apk, *standalones} or data.get("apkUniversalApi28") is not True):
        raise RuntimeError("Android downloads require a universal APK and all three matching standalone APKs")
    if apk in names:
        sizes = {item["name"]: item.get("sizeBytes") for item in data["artifacts"]}

        def apk_link(name: str, label: str) -> str:
            size = sizes[name]
            suffix = f" ({size / 1_000_000:.1f} MB)" if type(size) is int and size > 0 else ""
            return link(name, label) + suffix

        rows = groups.setdefault(native_heading if public_release else "Android application", [])
        if len(android_apks) > 1:
            for name, (abi, label) in standalones.items():
                rows.append((f"Android 9+ · {label}", apk_link(name, f"{abi} APK")))
            rows.append(("Android 9+ · unsure which to choose?", apk_link(apk, "Signed universal APK")))
        else:
            apk_platform = ("Android 9+ · ARMv7, ARM64 and x86_64" if data.get("apkUniversalApi28") is True
                            else "Android 12+ · ARM64 and x86_64")
            rows.append((apk_platform, apk_link(apk, "Signed universal APK")))
        payloads.update(android_apks)
    native_archive = re.compile(re.escape(stem) + r"android-([a-z0-9_]+(?:-[a-z0-9_]+)*)\.tar\.zst")
    android = [(match[1], name) for name in sorted(names) if (match := native_archive.fullmatch(name))]
    if android:
        groups["Android native shell archives"] = [(abi, link(name)) for abi, name in android]
        payloads.update(name for _, name in android)

    native_nas = data.get("nativeNasPackages", {})
    for vendor, label, extension in (("synology-dsm", "Synology DSM", "spk"), ("qnap-qts", "QNAP QTS", "qpkg")):
        for cpu, cpu_label in (("amd64", "x86-64"), ("arm64", "ARM64")):
            lane = f"{vendor}-{cpu}"
            if lane not in native_nas:
                continue
            name = f"{stem}{lane}.{extension}"
            if name not in names or native_nas[lane].get("asset") != name:
                raise RuntimeError(f"Verified native NAS lane is missing its download: {name}")
            groups.setdefault("Additional packages", []).append((f"{label} {cpu_label}", link(name)))
            payloads.add(name)

    bsd_receipt = data.get("nativeBsdPackages", {})
    native_bsd = bsd_receipt.get("packages", {})
    deferred_bsd = bsd_receipt.get("deferred", {})
    expected_deferral = expected_native_bsd_deferral(version) if data.get("channel") == "stable" else {}
    if ((deferred_bsd and deferred_bsd != expected_deferral)
            or (expected_deferral and "openbsd-arm64" in native_bsd)):
        raise RuntimeError("Unexpected native BSD release deferral")
    for (family, family_label, suffix) in (
        ("freebsd", "FreeBSD", "pkg"), ("openbsd", "OpenBSD", "tgz"),
        ("netbsd", "NetBSD", "tgz"), ("dragonfly", "DragonFly BSD", "pkg"),
    ):
        for cpu, cpu_label in (("x64", "x86-64"), ("arm64", "ARM64")):
            lane = f"{family}-{cpu}"
            if lane not in native_bsd:
                continue
            name = f"{stem}{lane}.{suffix}"
            if name not in names or native_bsd[lane]["asset"]["name"] != name:
                raise RuntimeError(f"Verified native BSD lane is missing its download: {name}")
            groups.setdefault("BSD packages", []).append((f"{family_label} {cpu_label}", link(name)))
            payloads.add(name)

    distributions = data.get("optionalDistributions", {})
    optional_downloads = {
        "alpine-x86_64": (("Alpine x86_64 · guest smoke", stem + "linux-x86_64-alpine.apk"),),
        "alpine-aarch64": (("Alpine aarch64 · guest smoke", stem + "linux-aarch64-alpine.apk"),),
        "arch": (("Arch Linux x86_64 · guest smoke", stem + "linux-x86_64-arch.pkg.tar.zst"),),
        "arch-arm": (("Arch Linux ARM aarch64 · guest smoke", stem + "linux-aarch64-arch.pkg.tar.zst"),),
        "fedora": (("Fedora x86_64", stem + "linux-x86_64.rpm"),
                   ("Fedora aarch64", stem + "linux-aarch64.rpm")),
        "fedora-x86_64": (("Fedora x86_64", stem + "linux-x86_64.rpm"),),
        "fedora-aarch64": (("Fedora aarch64", stem + "linux-aarch64.rpm"),),
        "macos-universal2": (("macOS Universal2 · Intel and Apple Silicon", stem + "macos-universal2.dmg"),),
        "nas": (("Generic NAS · Docker Compose · native amd64 and arm64 smoke", stem + "nas-compose.zip"),),
        "compose": (("Debian · Docker Compose · native amd64 and arm64 lifecycle", stem + "compose.zip"),),
        "gluetun": (("Debian · Docker Compose with Gluetun · amd64 and arm64 tunnel smoke", stem + "gluetun-compose.zip"),),
        "openwrt": (("OpenWrt x86_64 · guest smoke", stem + "linux-x86_64-openwrt.apk"),),
        "openwrt-arm64": (("OpenWrt aarch64 · guest smoke", stem + "linux-aarch64-openwrt.apk"),),
        "windows-x86": (("Windows 10 32-bit (x86) · native guest smoke", stem + "windows-x86.zip"),),
        "gnu-s390x": (("IBM Z (s390x) · GNU/Linux portable archive · native guest lifecycle", stem + "linux-s390x-gnu.tar.zst"),),
        "gnu-loong64": (("LoongArch64 · GNU/Linux portable archive · native guest lifecycle", stem + "linux-loong64-gnu.tar.zst"),),
        **{f"gnu-{cpu}": ((f"{label} · GNU/Linux portable archive · full-system guest lifecycle",
                           stem + f"linux-{cpu}-gnu.tar.zst"),)
           for cpu, label in _STABLE_GNU_ADDITIONS.items()},
        "scoop": (("Windows · Scoop · x64 and ARM64 clean install and lifecycle smoke", stem + "scoop.json"),),
    }
    for lane, downloads in optional_downloads.items():
        if lane in distributions:
            for label, name in downloads:
                if name not in names:
                    raise RuntimeError(f"Verified optional distribution is missing its download: {name}")
                download = link(name)
                if lane in {"alpine-x86_64", "alpine-aarch64"}:
                    key = f"emulebb-rust-{lane}.rsa.pub"
                    if key not in names:
                        raise RuntimeError(f"Verified optional distribution is missing its signing key: {key}")
                    if not public_release:
                        download += " · " + link(key, "APK signing key")
                    payloads.add(key)
                platform = label.partition(" · ")[0] if public_release else label
                if public_release and lane in {"nas", "compose", "gluetun", "scoop"}:
                    platform = {"nas": "NAS Docker Compose", "compose": "Docker Compose",
                                "gluetun": "Docker Compose with Gluetun", "scoop": "Windows Scoop"}[lane]
                groups.setdefault("Additional packages", []).append((platform, download))
                payloads.add(name)

    if public_release:
        changelog = f"RELEASE-{version}-CHANGELOG.md"
        if changelog not in names:
            raise RuntimeError(f"Verified release inventory is missing its changelog: {changelog}")
        index = data.get("packageIndex")
        if index is not None:
            notes = f"RELEASE-{version}-NOTES.md"
            if index != f"RELEASE-{version}-PACKAGE-INDEX.md" or not {notes, index} <= names:
                raise RuntimeError("Verified release inventory is missing its notes or package index")
            if quick_only:
                groups = {native_heading: groups[native_heading]}
            else:
                groups = group_public_packages(groups)
                # New qualified formats can be linked before adding curated labels.
                extra = sorted(name for name in names - payloads if runnable_release_asset(name, stem))
                for name in extra:
                    variant = name.removeprefix(stem)
                    groups.setdefault(package_os_group(variant), []).append((variant, link(name)))
        lines = ["## Downloads", ""]
        for heading, rows in groups.items():
            if rows:
                lines.extend((f"### {heading}", "", "| Platform | Download |", "|---|---|"))
                lines.extend(f"| {platform} | {downloads} |" for platform, downloads in rows)
                lines.append("")
        if index is None:
            lines.extend((link(changelog, "Full changelog"), ""))
        else:
            lines.extend((" · ".join((link(index, "Complete package index"), link(notes, "Release notes"),
                                       link(changelog, "Full changelog"))), ""))
        return "\n".join(lines)

    lines = ["<!-- emulebb-release-downloads:start -->", "## Downloads", ""]
    if local:
        lines.extend(("Unpublished release candidate.", ""))
    if deferred_bsd:
        reason = ("native qualification exceeded the hosted runtime limit" if version == "0.1.0"
                  else "independent native qualification is pending")
        lines.extend((f"OpenBSD ARM64 is deferred for {version} because {reason}. "
                      "The OpenBSD x86-64 package is available below.", ""))
    for heading, rows in groups.items():
        if rows:
            lines.extend((f"### {heading}", ""))
            if heading == "Android application":
                lines.append("Start the foreground service manually, including after reboot.")
                if local:
                    lines.append("The candidate APK passed local emulator runtime qualification.")
                else:
                    lines.append("The published APK passed emulator runtime qualification.")
                lines.append("")
            if heading == "Android native shell archives":
                lines.extend((
                    "The shell archives have compilation and ELF checks. Runtime qualification is recorded separately for the APK.",
                    "Read the bundled `emulebb-rust/README.txt` before use.",
                    "",
                ))
            lines.extend(("| Platform | Download |", "|---|---|"))
            lines.extend(f"| {platform} | {downloads} |" for platform, downloads in rows)
            lines.append("")
    if data["images"]:
        lines.extend(("### Container images", "", "| Variant | Platforms | Immutable image |", "|---|---|---|"))
        for variant, image in sorted(data["images"].items(), key=lambda item: (item[0] != "debian", item[0])):
            digest = image["ociManifestDigest"]
            if local:
                archive = image["archiveName"]
                reference = f"{link(archive, 'OCI archive')} · `{digest}`"
                payloads.add(archive)
            else:
                reference = f"`ghcr.io/{repository.lower()}@{digest}`"
            label = {"debian": "Debian 13 (default)", "ubuntu": "Ubuntu", "alpine": "Alpine"}[variant]
            lines.append(f"| {label} | {', '.join(sorted(image['platforms']))} | {reference} |")
        lines.append("")
    lines.extend(("### Verification and supporting files", ""))
    if "SHA256SUMS" in names:
        lines.append(f"- {link('SHA256SUMS')}")
    lines.append(f"- {link(candidate_name, 'Candidate manifest')}")
    if not local:
        run = f"https://github.com/{repository}/actions/runs/{workflow['runId']}/attempts/{workflow['runAttempt']}"
        lines.extend((f"- [GitHub workflow and build provenance]({run})", ""))
    supporting = sorted(names - payloads - {"SHA256SUMS", f"RELEASE-{version}-NOTES.md"})
    if supporting:
        lines.extend(("<details>", "<summary>Package manifests, SBOMs and validation reports</summary>", ""))
        lines.extend(f"- {link(name)}" for name in supporting)
        lines.extend(("", "</details>", ""))
    lines.append("<!-- emulebb-release-downloads:end -->")
    return "\n".join(lines).rstrip()


def package_os_group(label: str) -> str:
    label = label.lower()
    for group in ("Windows", "macOS", "Android"):
        if label.startswith(group.lower()):
            return group
    if label.startswith(("freebsd", "openbsd", "netbsd", "dragonfly")):
        return "BSD"
    if label.startswith(("synology", "qnap", "nas", "docker")):
        return "NAS and containers"
    return "Linux"


def group_public_packages(groups: dict) -> dict:
    by_os = {name: [] for name in ("Windows", "macOS", "Linux", "Android", "BSD", "NAS and containers")}
    for heading, rows in groups.items():
        for label, downloads in rows:
            group = "Android" if heading.startswith("Android") else package_os_group(label)
            by_os[group].append((label, downloads))
    return by_os


def runnable_release_asset(name: str, stem: str) -> bool:
    return name.startswith(stem) and name.lower().endswith((
        ".zip", ".tar.zst", ".tgz", ".apk", ".appimage", ".deb", ".rpm", ".dmg", ".spk", ".qpkg",
        ".pkg", "-scoop.json",
    ))


@contextmanager
def release_finalization_lock(release_dir: Path):
    """Hold a crash-released OS guard for this release directory's public bytes."""
    lock = release_dir.parent / f".{release_dir.name}-finalization.lock"
    # WHY: retain the inode after unlocking so contenders cannot lock different
    # replacement files while validating and committing the same public bytes.
    with lock.open("a+b") as stream:
        if os.fstat(stream.fileno()).st_size == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        if os.name == "nt":
            import msvcrt

            def acquire():
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)

            def release():
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            def acquire():
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)

            def release():
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)
        try:
            acquire()
        except OSError as error:
            if error.errno not in {errno.EACCES, errno.EAGAIN, errno.EDEADLK}:
                raise
            raise RuntimeError("Release candidate finalization is already in progress") from error
        try:
            yield
        finally:
            stream.seek(0)
            release()


_BASE_PORTS = {"arch-arm", "gnu-loong64", "gnu-s390x", "windows-x86"}


def stable_distributions(version: str) -> set[str]:
    """Carry forward previously shipped distributions, including restored packages."""
    lanes = _BASE_PORTS | {"nas", "compose"}
    if version not in {"0.1.0", "0.1.1"}:
        lanes.update({
            "alpine-aarch64", "alpine-x86_64", "arch", "fedora-aarch64",
            "fedora-x86_64", "macos-universal2", "openwrt", "openwrt-arm64", "scoop",
        })
    return lanes


def stable_inventory(owner, context) -> set[str]:
    """Compute the mandatory inventory from the pinned producer's package layouts."""
    bsd = importlib.import_module("emule_workspace.bsd_candidate")
    required = owner.public_names(context) | {bsd._receipt_name(context), owner.candidate_path(Path("."), context).name}
    for lane, (_, _, _, suffix) in bsd.native_bsd_release_lanes(context.version).items():
        name = f"{context.stem}-{lane}.{suffix}"
        required.update((name, name + ".manifest.json"))
    for lane in sorted(_BASE_PORTS):
        receipt, _, names = owner._distribution_files(context, lane)
        required.update(names | {receipt})
    deferred = bsd.native_bsd_deferred(context.version)
    if deferred != expected_native_bsd_deferral(context.version):
        raise RuntimeError("Native BSD release deferral differs between the release source and the pinned Builder")
    if context.version == "0.1.0":
        require_v010_asset_names(
            required, deferred, 130, "ac638c01c7b3820f82f8ad48b0d0b48b57075d49a51c65e9a5cf6c849763987b",
            128, "59c35e83955297859a49a1d1abfa2fcaab75da079e228bb80020a2d60d5bb55c",
        )
    # Controlled Gluetun checks gate the release separately. Public Gluetun
    # bundles require independent real-provider proof.
    for lane in sorted(stable_distributions(context.version) - _BASE_PORTS):
        receipt, inputs, names = owner._distribution_files(context, lane)
        # The producer already supplies architecture-specific smoke reports
        # for native recipes, including Fedora's distinct naming convention.
        if lane in {"nas", "compose", "scoop"}:
            names.update(owner._distribution_smoke_name(context, lane, cpu) for cpu in inputs)
        required.update(names | {receipt})
    if context.version == "0.1.0":
        require_v010_asset_names(
            required, deferred, 138, "3dba55b4e20d1b4bed339fbbc29fc6c8056cef36e23feb8082a50210cbdcf562",
            136, "ce65aa4cb7faa23e36516ee9c2c2bcbdb4284c323174fb84047d3a56d62905bf",
        )
    return required


def require_v010_asset_names(names: set[str], deferred: dict[str, str], full_count: int, full_digest: str,
                            deferred_count: int, deferred_digest: str) -> None:
    """Require an exact approved 0.1.0 filename manifest, including the single authorized revision."""
    count, digest = (deferred_count, deferred_digest) if deferred else (full_count, full_digest)
    observed = hashlib.sha256(("\n".join(sorted(names)) + "\n").encode("utf-8")).hexdigest()
    if len(names) != count or observed != digest:
        raise RuntimeError(f"Stable 0.1.0 inventory differs from the {count} approved release filenames")


def require_stable_inventory(owner, context, names: set[str], *, branch_rehearsal: str | None = None) -> None:
    """Reject omissions before the final candidate can be sealed."""
    missing = stable_inventory(owner, context) - names
    if branch_rehearsal is not None:
        deferred_lanes = ["windows-x86"]
        if branch_rehearsal == "without-loongarch":
            deferred_lanes.append("gnu-loong64")
        for lane in deferred_lanes:
            receipt, _, assets = owner._distribution_files(context, lane)
            missing.difference_update(assets | {receipt})
    if missing:
        raise RuntimeError("Stable candidate is missing mandatory public assets: " + ", ".join(sorted(missing)))
    if expected_native_bsd_deferral(context.version):
        package = f"{context.stem}-openbsd-arm64.tgz"
        if names & {package, package + ".manifest.json"}:
            raise RuntimeError("Stable candidate contains a deferred OpenBSD ARM64 asset")


def require_selected_gnu_ports(owner, context, data: dict, selections: Mapping[str, str]) -> None:
    """Bind Stable opt-ins to verified receipts and their complete public inventories."""
    # WHY: optional admission can omit a rejected bundle. Requested ports must
    # fail the seal, and an unrequested bundle must never expand a release.
    admitted = data.get("optionalDistributions", {})
    names = {item["name"] for item in data["artifacts"]}
    for cpu in _STABLE_GNU_ADDITIONS:
        lane = f"gnu-{cpu}"
        requested = selections.get(f"EMULEBB_STABLE_GNU_{cpu.upper()}", "false")
        if requested not in {"true", "false"} or (requested == "true") != (lane in admitted):
            raise RuntimeError(f"Stable GNU selection and verified distributions differ for {lane}")
        if requested == "true":
            receipt, _, files = owner._distribution_files(context, lane)
            missing = (files | {receipt}) - names
            if missing:
                raise RuntimeError(f"Stable {lane} is missing public assets: " + ", ".join(sorted(missing)))


def planned_release_guidance(owner, context, *, distributions: bool) -> tuple[str, int]:
    """Project the selected inventory for a size check before any packages exist."""
    candidate = owner.candidate_path(Path("."), context).name
    stable = context.channel == "stable"
    public_page = context.channel in PUBLIC_RELEASE_CHANNELS
    names = stable_inventory(owner, context) if stable else owner.public_names(context)
    names.discard(candidate)
    lanes = stable_distributions(context.version) if stable else set()
    if distributions:
        # The current workflows publish independent Fedora architecture receipts.
        lanes.update(owner.OPTIONAL_DISTRIBUTION_CHECKS.keys() - {"fedora"})
    for lane in lanes:
        receipt, inputs, assets = owner._distribution_files(context, lane)
        names.update(assets | {receipt})
        # Fedora's architecture-specific receipts already supply their exact smoke sidecars.
        if lane not in owner._FEDORA_LANES:
            names.update(owner._distribution_smoke_name(context, lane, cpu) for cpu in inputs)
    native_bsd, deferred_bsd = {}, {}
    if stable:
        from emule_workspace import bsd_candidate

        native_bsd = {lane: {"asset": {"name": f"{context.stem}-{lane}.{suffix}"}}
                      for lane, (_, _, _, suffix) in bsd_candidate.native_bsd_release_lanes(context.version).items()}
        deferred_bsd = bsd_candidate.native_bsd_deferred(context.version)
    native_nas = {name.removeprefix(context.stem + "-").rsplit(".", 1)[0]: {"asset": name}
                  for name in names if name.endswith((".spk", ".qpkg"))} if stable else {}
    data = {
        "releaseVersion": context.version, "channel": context.channel, "source": context.source,
        "workflow": context.workflow, "apkUniversalApi28": context.apk_universal_api28,
        "artifacts": [{"name": name} for name in names],
        "images": {name: {"ociManifestDigest": "sha256:" + "0" * 64, "platforms": ("amd64", "arm64")}
                   for name in owner.IMAGE_VARIANTS},
        "nativeNasPackages": native_nas,
        "nativeBsdPackages": {"packages": native_bsd, "deferred": deferred_bsd},
        "optionalDistributions": dict.fromkeys(lanes, {}),
    }
    layout = owner.package_layout(context)
    if public_page:
        index = owner.package_index_name(context.version)
        data["packageIndex"] = index
        data["artifacts"].append({"name": index})
        owner.check_release_asset_limits(len(names) + 2)
        return render_indexed_release_page(data, layout, candidate), len(names) + 2
    return release_download_guidance(data, layout, candidate), len(names) + 1


def finalize_release_candidate(owner, *, release_dir: Path, context, archives_dir: Path, archive_identity,
                               qualified_distributions_dir: Path | None = None,
                               base_manifest_sha256: str | None = None,
                               native_bsd_artifacts: Path | None = None,
                               branch_rehearsal: str | None = None) -> dict[str, str]:
    """Serialize validation, final public-byte changes, candidate creation and recovery."""
    result = {}
    with release_finalization_lock(release_dir):
        if qualified_distributions_dir is not None:
            if owner.candidate_path(release_dir, context).exists():
                raise RuntimeError("Candidate manifest already exists and cannot be rewritten")
            if not qualified_distributions_dir.is_dir() or qualified_distributions_dir.is_relative_to(release_dir):
                raise RuntimeError("Qualified distributions need a separate staged evidence directory")
            options = {} if base_manifest_sha256 is None else {"base_manifest_sha256": base_manifest_sha256}
            result = owner.admit_optional_distributions(release_dir, qualified_distributions_dir, context, **options)
            print(json.dumps({"optionalDistributions": result}, sort_keys=True))
        if native_bsd_artifacts is not None:
            if base_manifest_sha256 is None or native_bsd_artifacts.is_relative_to(release_dir):
                raise RuntimeError("Native BSD admission requires a separate proof directory and a trusted base")
            owner.admit_native_bsd(release_dir, native_bsd_artifacts, context, base_manifest_sha256)
        _finalize_release_candidate(
            owner, release_dir=release_dir, context=context, archives_dir=archives_dir, archive_identity=archive_identity,
            sealed_stable=native_bsd_artifacts is not None, branch_rehearsal=branch_rehearsal,
        )
    return result


def extend_release_candidate(owner, *, base_release_dir: Path, base_manifest_sha256: str,
                             qualified_distributions_dir: Path, release_dir: Path, context,
                             archives_dir: Path, archive_identity,
                             native_bsd_artifacts: Path | None = None,
                             branch_rehearsal: str | None = None) -> dict[str, str]:
    """Verify and extend a private copy of the base candidate before publication."""
    if SHA256_RE.fullmatch(base_manifest_sha256) is None:
        raise RuntimeError("Release extension requires the exact base candidate manifest SHA-256")
    if (context.channel == "stable") != (native_bsd_artifacts is not None):
        raise RuntimeError("Stable release finalization requires the same-run native BSD artifacts")
    if base_release_dir.is_symlink() or not base_release_dir.is_dir():
        raise RuntimeError("Release extension requires a real base candidate directory")
    base_release_dir = base_release_dir.resolve()
    if release_dir.resolve().is_relative_to(base_release_dir):
        raise RuntimeError("Final candidate output must be outside the base candidate directory")
    release_dir.parent.mkdir(parents=True, exist_ok=True)
    with release_finalization_lock(release_dir):
        if release_dir.exists() or release_dir.is_symlink():
            raise RuntimeError("Final candidate output already exists")
        with tempfile.TemporaryDirectory(prefix=".extend-release-", dir=release_dir.parent) as temporary:
            staged = Path(temporary) / "candidate"
            shutil.copytree(base_release_dir, staged, symlinks=True)
            manifest = owner.candidate_path(staged, context)
            if manifest.is_symlink() or not manifest.is_file() or _sha256(manifest) != base_manifest_sha256:
                raise RuntimeError("Base candidate differs from the assembled manifest")
            base = owner.verify_candidate(release_dir=staged, context=context, archives_dir=archives_dir,
                                          archive_identity=archive_identity)
            manifest.unlink()
            if "packageIndex" in base:
                index = owner.package_index_name(context.version)
                (staged / index).unlink()
                members = tuple(staged / name for name in sorted(
                    item["name"] for item in base["artifacts"] if item["name"] not in {"SHA256SUMS", index}
                ))
                # The receipt still binds the original base digest. Only the
                # private staging copy returns to core inventory for admission.
                (staged / "SHA256SUMS").write_text(owner._sha256sums_text(staged, members), encoding="ascii", newline="\n")
            result = finalize_release_candidate(
                owner, release_dir=staged, context=context, archives_dir=archives_dir,
                archive_identity=archive_identity, qualified_distributions_dir=qualified_distributions_dir,
                base_manifest_sha256=base_manifest_sha256,
                native_bsd_artifacts=native_bsd_artifacts, branch_rehearsal=branch_rehearsal,
            )
            staged.rename(release_dir)
    return result


def write_distribution_summary(path: Path, results: dict[str, str]) -> None:
    """Report the actual admission outcomes after the candidate has been sealed."""
    lines = ["## Release package qualification", "",
             "| Package lane | Outcome | Evidence |", "| --- | --- | --- |"]
    for lane, result in sorted(results.items()):
        if lane == "fedora" and result == "no qualified artifacts":
            # Current Nightly qualifies the two Fedora architectures separately.
            continue
        if result == "admitted":
            outcome, detail = "Included", "Exact package and required runtime proofs verified"
        elif result == "no qualified artifacts":
            outcome, detail = "Omitted", "No passing bundle was retained. See the lane job for its result."
        else:
            outcome = "Omitted"
            detail = html.escape(" ".join(result.split())).replace("|", "&#124;")
        lines.append(f"| {lane} | {outcome} | {detail} |")
    lines.extend(("", "Homebrew, AUR, WinGet, Chocolatey, and F-Droid have separate catalog qualification.", ""))
    with path.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write("\n".join(lines) + "\n")


def require_release_page_limit(rendered: str) -> None:
    if len(rendered) > GITHUB_RELEASE_BODY_CHAR_LIMIT:
        raise RuntimeError(f"Rendered release notes contain {len(rendered)} characters, exceeding GitHub's "
                           f"release body limit of {GITHUB_RELEASE_BODY_CHAR_LIMIT}")


def render_candidate_notes(notes: str, guidance: str) -> str:
    """Keep the unpublished candidate's download guidance in its notes artifact."""
    original = re.sub(
        r"(?ms)^<!-- emulebb-release-downloads:start -->\n.*?^<!-- emulebb-release-downloads:end -->\n?",
        "", notes,
    )
    introduction, separator, remainder = original.partition("\n## ")
    if not separator:
        raise RuntimeError("Release notes require the preflighted section structure")
    return f"{introduction.rstrip()}\n\n{guidance}\n\n## {remainder}"


def render_indexed_release_page(data: dict, layout: dict, candidate_name: str) -> str:
    """Render and verify the public body independently from the attached notes."""
    full = release_download_guidance(data, layout, candidate_name)
    compact = len(full) >= GITHUB_RELEASE_BODY_SOFT_LIMIT
    rendered = release_download_guidance(data, layout, candidate_name, quick_only=True) if compact else full
    require_release_page_limit(rendered)
    version = data["releaseVersion"]
    repository = data["workflow"]["repository"]
    base = f"https://github.com/{repository}/releases/download/rust-v{quote(version, safe='')}/"
    targets = re.findall(r"\]\(([^)]+)\)", rendered)
    links = {unquote(target.removeprefix(base)) for target in targets if target.startswith(base)}
    names = {item["name"] for item in data["artifacts"]}
    required = {f"RELEASE-{version}-{suffix}.md" for suffix in ("NOTES", "CHANGELOG", "PACKAGE-INDEX")}
    if not compact:
        required.update(name for name in names if runnable_release_asset(name, f"emulebb-rust-v{version}-"))
    if any(not target.startswith(base) for target in targets) or not required <= links <= names:
        raise RuntimeError("Release body contains missing or unverified asset links")
    return rendered


def check_planned_release_pages(owner, context, *, distributions: bool, notes: str | None = None) -> dict[str, int]:
    """Check the required and selected optional download inventories before builds."""
    def project(include_distributions: bool) -> tuple[str, int]:
        guidance, count = planned_release_guidance(owner, context, distributions=include_distributions)
        if context.channel not in PUBLIC_RELEASE_CHANNELS:
            if notes is None:
                raise RuntimeError("Unpublished candidate projection requires its notes source")
            guidance = render_candidate_notes(notes, guidance)
        require_release_page_limit(guidance)
        return guidance, count

    guidance, count = project(False)
    result = {"requiredAssets": count, "requiredCharacters": len(guidance)}
    if distributions:
        # WHY: every selected lane can pass, so the preflight must budget for all its links.
        guidance, count = project(True)
        result.update(projectedAssets=count, projectedCharacters=len(guidance))
    return result


def _finalize_release_candidate(owner, *, release_dir: Path, context, archives_dir: Path, archive_identity,
                                sealed_stable: bool, branch_rehearsal: str | None = None) -> None:
    """Commit final public bytes while the caller holds their per-release OS lock."""
    candidate = owner.candidate_path(release_dir, context)
    if candidate.exists() or candidate.is_symlink():
        raise RuntimeError("Candidate manifest already exists and cannot be rewritten")
    data = owner.candidate_manifest(
        release_dir=release_dir, context=context, archives_dir=archives_dir, archive_identity=archive_identity,
    )
    if sealed_stable:
        if data.get("nativeBsdPackages", {}).get("deferred", {}) != expected_native_bsd_deferral(context.version):
            raise RuntimeError("Unexpected native BSD release deferral")
        require_stable_inventory(owner, context, {item["name"] for item in data["artifacts"]} | {candidate.name},
                                 branch_rehearsal=branch_rehearsal)
        require_selected_gnu_ports(owner, context, data, os.environ)
    public_page = data["channel"] in PUBLIC_RELEASE_CHANNELS
    layout = owner.package_layout(context)
    members = {item["name"] for item in data["artifacts"] if item["name"] != "SHA256SUMS"}
    if public_page:
        asset = release_dir / owner.package_index_name(context.version)
        indexed = {**data, "packageIndex": asset.name, "artifacts": [*data["artifacts"], {"name": asset.name}]}
        owner.check_release_asset_limits(len(indexed["artifacts"]) + 1)
        render_indexed_release_page(indexed, layout, candidate.name)
        # The checksum file then seals the index. The index excludes its own
        # checksum and the checksum file's digest to avoid a circular dependency.
        text = owner.render_package_index(data, candidate.name)
    else:
        asset = release_dir / f"RELEASE-{context.version}-NOTES.md"
        guidance = release_download_guidance(data, layout, candidate.name)
        text = render_candidate_notes(asset.read_text(encoding="utf-8"), guidance)
        require_release_page_limit(text)
    members.add(asset.name)
    sorted_members = tuple(release_dir / name for name in sorted(members))
    sums = release_dir / "SHA256SUMS"
    staging = Path(tempfile.mkdtemp(prefix=f".{release_dir.name}-index-", dir=release_dir.parent))
    asset_write_started = sums_write_started = False
    candidate_write_started = False
    try:
        shutil.copyfile(sums, staging / sums.name)
        if not public_page:
            shutil.copyfile(asset, staging / asset.name)
        staged_asset = staging / ("package-index" if public_page else "updated-notes")
        staged_asset.write_text(text, encoding="utf-8", newline="\n")
        asset_write_started = True
        staged_asset.replace(asset)
        staged_sums = staging / "updated-checksums"
        staged_sums.write_text(owner._sha256sums_text(release_dir, sorted_members), encoding="ascii", newline="\n")
        sums_write_started = True
        staged_sums.replace(sums)
        candidate_write_started = True
        owner.write_candidate(
            release_dir=release_dir, context=context, archives_dir=archives_dir,
            archive_identity=archive_identity, indexed=public_page,
        )
    except BaseException as failure:
        try:
            if sums_write_started:
                (staging / sums.name).replace(sums)
            if asset_write_started:
                if public_page:
                    asset.unlink(missing_ok=True)
                else:
                    (staging / asset.name).replace(asset)
            if candidate_write_started and not isinstance(failure, FileExistsError):
                candidate.unlink(missing_ok=True)
        except OSError as error:
            raise RuntimeError(f"Release recovery requires retained original files in {staging}") from error
        shutil.rmtree(staging)
        raise
    # WHY: the candidate now binds the committed index and checksum bytes. Optional
    # backup cleanup must not report a failed operation that cannot be retried.
    try:
        shutil.rmtree(staging)
    except OSError as error:
        print(f"Warning: Release candidate committed; backup cleanup incomplete at {staging}: {error}", file=sys.stderr)


def candidate_outputs(path: Path, data: dict, output: Path | None) -> None:
    """Expose only verified scalar identities to dependent publishing jobs."""
    values = {"candidate_sha256": _sha256(path),
              "debian_digest": data["images"]["debian"]["ociManifestDigest"],
              "alpine_digest": data["images"]["alpine"]["ociManifestDigest"]}
    if output is not None:
        with output.open("a", encoding="utf-8", newline="\n") as stream:
            for name, value in values.items():
                stream.write(f"{name}={value}\n")
    print(json.dumps(values, sort_keys=True))


def registry(*arguments: str) -> str:
    """Use the pinned registry client; transport errors never mean a missing tag."""
    command = ["regctl", *arguments]
    if arguments[:2] in {("image", "import"), ("image", "copy")}:
        # The hosted job governs bulk transfers. Inherit the client's output for live logs.
        operation = arguments[1]
        print(f"Starting registry image {operation}", flush=True)
        subprocess.run(command, check=True)
        print(f"Finished registry image {operation}", flush=True)
        return ""
    return subprocess.check_output(command, text=True, timeout=600).strip()


def _image_targets(version: str, digests: dict[str, str]) -> dict[str, str]:
    if (SEMVER_RE.fullmatch(version) is None or set(digests) != {"debian", "alpine"}
            or any(not isinstance(value, str) or OCI_DIGEST_RE.fullmatch(value) is None
                   for value in digests.values())):
        raise RuntimeError("Image publication requires a valid version and both bound OCI digests")
    return {version + "-debian": digests["debian"], version + "-alpine": digests["alpine"],
            version: digests["debian"]}


def publish_verified_images(*, repository: str, version: str, digests: dict[str, str],
                            archives: dict[str, Path], client=registry) -> None:
    """Preflight every immutable ref before importing either already-verified archive."""
    targets = _image_targets(version, digests)
    if set(archives) != {"debian", "alpine"}:
        raise RuntimeError("Image publication requires both verified archives")
    tags = set(client("tag", "ls", repository).splitlines())
    for tag, expected in targets.items():
        if tag in tags and client("image", "digest", repository + ":" + tag) != expected:
            raise RuntimeError(f"Immutable image tag conflicts with the verified candidate: {tag}")
    for variant in ("debian", "alpine"):
        tag = version + "-" + variant
        reference = repository + ":" + tag
        if tag not in tags:
            client("image", "import", reference, str(archives[variant]))
        if client("image", "digest", reference) != digests[variant]:
            raise RuntimeError(f"Imported image differs from the verified candidate: {variant}")
    if version not in tags:
        client("image", "copy", repository + "@" + digests["debian"], repository + ":" + version)
    if client("image", "digest", repository + ":" + version) != digests["debian"]:
        raise RuntimeError("Default image tag differs from the verified Debian candidate")


def promote_nightly(*, repository: str, version: str, digests: dict[str, str], client=registry) -> None:
    """Preflight all versioned refs, then copy only the bound digest to each alias."""
    targets = _image_targets(version, digests)
    for tag, expected in targets.items():
        if client("image", "digest", repository + ":" + tag) != expected:
            raise RuntimeError(f"Versioned image changed before nightly promotion: {tag}")
    channels = {"nightly-debian": digests["debian"], "nightly-alpine": digests["alpine"],
                "nightly": digests["debian"]}
    for tag, expected in channels.items():
        client("image", "copy", repository + "@" + expected, repository + ":" + tag)
        if client("image", "digest", repository + ":" + tag) != expected:
            raise RuntimeError(f"Nightly channel differs from its bound digest: {tag}")


def require_publication_source(repository: str, sha: str) -> None:
    """Recheck the latest CI and CodeQL attempts through this trusted checkout."""
    helper = runpy.run_path(str(ROOT / "tools/nightly_release.py"))
    helper["verify_source_checks"](repository, sha)


def gh_rows(endpoint: str) -> list[dict]:
    """Read every API page; auth, transport and malformed responses fail closed."""
    response = subprocess.check_output(["gh", "api", "--paginate", "--slurp", endpoint], text=True, timeout=120)
    try:
        pages = json.loads(response)
    except json.JSONDecodeError as error:
        raise RuntimeError("GitHub returned malformed release metadata") from error
    if (not isinstance(pages, list) or any(not isinstance(page, list) for page in pages)
            or any(not isinstance(row, dict) for page in pages for row in page)):
        raise RuntimeError("GitHub returned malformed release metadata pages")
    return [row for page in pages for row in page]


def validate_release_assets(*, release: dict | None, assets: list[dict], expected: list[dict],
                            tag: str, source_sha: str, prerelease: bool, complete: bool,
                            notes_body: str, release_id: str | None = None, published: bool = False) -> int | None:
    """Verify draft bytes before mutation and require a complete match for published bytes."""
    if release is None:
        if complete or published:
            raise RuntimeError("The uploaded draft release is missing")
        return None
    identifier = release.get("id")
    expected_draft = not published
    if (type(identifier) is not int or identifier <= 0
            or release.get("draft") is not expected_draft or release.get("prerelease") is not prerelease
            or release.get("tag_name") != tag
            or (expected_draft and release.get("target_commitish") != source_sha)):
        raise RuntimeError("Release version already exists outside the expected source-bound state and channel")
    if release_id is not None and (re.fullmatch(r"[1-9][0-9]*", release_id) is None or int(release_id) != identifier):
        raise RuntimeError("Uploaded draft identity changed during publication")
    expected_by_name = {item["name"]: item for item in expected}
    if len(expected_by_name) != len(expected):
        raise RuntimeError("Candidate repeats a public asset")
    seen = set()
    for asset in assets:
        name = asset.get("name")
        if not isinstance(name, str) or name not in expected_by_name or name in seen:
            raise RuntimeError("Release contains an unexpected or repeated asset")
        seen.add(name)
        record = expected_by_name[name]
        if (type(asset.get("size")) is not int or asset["size"] != record["sizeBytes"]
                or asset.get("state") != "uploaded"
                or asset.get("digest") != "sha256:" + record["sha256"]):
            raise RuntimeError(f"Release asset bytes differ from the verified candidate: {name}")
    if (complete or published) and seen != set(expected_by_name):
        raise RuntimeError("Release does not contain the complete verified candidate")
    if (complete or published) and release.get("body") != notes_body:
        raise RuntimeError("Release body differs from the verified candidate notes")
    return identifier


def require_published_tag(repository: str, tag: str, source_sha: str) -> None:
    """Verify the public tag's commit independently of release target_commitish."""
    if (re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) is None
            or not tag.startswith("rust-v") or SEMVER_RE.fullmatch(tag.removeprefix("rust-v")) is None):
        raise RuntimeError("Published release requires a valid repository and version tag")
    actual = subprocess.check_output(
        ["gh", "api", f"repos/{repository}/commits/refs/tags/{tag}", "--jq", ".sha"],
        text=True, timeout=120,
    ).strip()
    if actual != source_sha:
        raise RuntimeError("Published release tag differs from the verified candidate source")


def verify_release_assets(args: argparse.Namespace, data: dict, candidate: Path, *, layout: dict | None = None) -> None:
    """Check drafts before mutation, or validate an already-published exact candidate."""
    channel = data.get("channel")
    if channel not in PUBLIC_RELEASE_CHANNELS:
        raise RuntimeError("release assets require a verified publishing channel")
    tag = "rust-v" + args.release_version
    if "packageIndex" in data:
        if layout is None:
            raise RuntimeError("Indexed release body requires the admitted platform layout")
        notes_body = render_indexed_release_page(data, layout, candidate.name)
    else:
        # Older sealed candidates used their notes asset as the published body.
        notes_file = candidate.with_name(f"RELEASE-{args.release_version}-NOTES.md")
        notes_body = notes_file.read_bytes().decode("utf-8")
        require_release_page_limit(notes_body)
    releases = gh_rows(f"repos/{args.repository}/releases?per_page=100")
    matching = [row for row in releases if row.get("tag_name") == tag]
    if len(matching) > 1:
        raise RuntimeError("GitHub returned more than one release for the candidate tag")
    release = matching[0] if matching else None
    assets = []
    if release is not None:
        identifier = release.get("id")
        if type(identifier) is not int or identifier <= 0:
            raise RuntimeError("GitHub returned an invalid release identity")
        assets = gh_rows(f"repos/{args.repository}/releases/{identifier}/assets?per_page=100")
    if args.phase == "after-upload" and args.release_id is None:
        raise RuntimeError("Final draft verification requires the uploader's release ID")
    expected = [*data["artifacts"], {"name": candidate.name, "sha256": _sha256(candidate),
                                    "sizeBytes": candidate.stat().st_size}]
    published = args.phase == "before-upload" and release is not None and release.get("draft") is False
    identifier = validate_release_assets(
        release=release, assets=assets, expected=expected, tag=tag,
        source_sha=args.source_sha, prerelease=channel != "stable",
        complete=args.phase == "after-upload", notes_body=notes_body, release_id=args.release_id, published=published,
    )
    if channel == "stable" or published:
        require_published_tag(args.repository, tag, args.source_sha)
    require_publication_source(args.repository, args.source_sha)
    body_output = getattr(args, "body_output", None)
    if body_output is not None:
        if args.phase != "before-upload" or body_output.resolve().is_relative_to(candidate.parent.resolve()):
            raise RuntimeError("Release body output must be outside the uploaded candidate directory")
        with body_output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(notes_body)
    if args.github_output is not None:
        with args.github_output.open("a", encoding="utf-8", newline="\n") as stream:
            if args.phase == "before-upload":
                stream.write(f"prerelease={str(channel != 'stable').lower()}\n")
                if published:
                    stream.write(f"published_release_id={identifier}\n")
                elif release is not None and len(assets) == len(expected) and release.get("body") == notes_body:
                    stream.write(f"complete_draft_id={identifier}\n")
            else:
                make_latest = channel == "stable" and stable_release_is_newest(args.release_version, releases)
                stream.write(f"verified_release_id={identifier}\nmake_latest={str(make_latest).lower()}\n")
    print(json.dumps({"phase": args.phase, "releaseId": identifier, "published": published,
                      "verifiedAssets": len(assets)}, sort_keys=True))


def stable_release_is_newest(version: str, releases: list[dict]) -> bool:
    """Keep the default download on the highest published numbered Rust release."""
    if STABLE_VERSION_RE.fullmatch(version) is None:
        raise RuntimeError("Latest selection requires a numbered stable release")
    candidate = tuple(int(part) for part in version.split("."))
    for release in releases:
        if release.get("draft") is not False or release.get("prerelease") is not False:
            continue
        tag = release.get("tag_name")
        if not isinstance(tag, str) or not tag.startswith("rust-v"):
            continue
        published = tag.removeprefix("rust-v")
        if STABLE_VERSION_RE.fullmatch(published) and tuple(int(part) for part in published.split(".")) > candidate:
            return False
    return True


def nightly_release_is_latest(version: str, releases: list[dict]) -> bool:
    """Keep Nightly aliases on the newest published Nightly across Cargo versions."""
    pattern = re.compile(
        rf"rust-v(?:{BETA_VERSION_RE.pattern}\.|{STABLE_VERSION_RE.pattern}-){NIGHTLY_SUFFIX_RE.pattern}"
    )
    published: dict[str, tuple[str, int]] = {}
    for release in releases:
        tag = release.get("tag_name")
        if (release.get("draft") is not False or release.get("prerelease") is not True
                or not isinstance(tag, str) or pattern.fullmatch(tag) is None):
            continue
        timestamp, identifier = release.get("published_at"), release.get("id")
        if (not isinstance(timestamp, str) or re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", timestamp) is None
                or type(identifier) is not int or identifier <= 0 or tag in published):
            raise RuntimeError(f"GitHub returned invalid published Nightly metadata for {tag}")
        published[tag] = (timestamp, identifier)
    tag = "rust-v" + version
    if tag not in published:
        raise RuntimeError("Nightly alias promotion requires a published GitHub release")
    return published[tag] == max(published.values())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    version_code = subparsers.add_parser("android-version-code", help="derive one cross-workflow monotonic APK version code")
    version_code.add_argument("--github-output", required=True, type=Path)
    digest = subparsers.add_parser(
        "oci-digest",
        help="validate an OCI archive and write its manifest digest",
    )
    digest.add_argument("--archive", required=True, type=Path)
    digest.add_argument("--output", required=True, type=Path)
    source = subparsers.add_parser(
        "workflow-source", help="require release source and workflow to share one revision",
    )
    source.add_argument("--workflow-sha", required=True)
    source.add_argument("--source-ref", default="")
    source.add_argument("--candidate-ref", default="")
    source.add_argument("--github-output", required=True, type=Path)
    profile = subparsers.add_parser("platform-profile", help="bind the target inventory before any producer runs")
    profile.add_argument("--profile", default="full")
    profile.add_argument("--event-name", required=True)
    profile.add_argument("--channel", required=True)
    profile.add_argument("--publish", required=True)
    profile.add_argument("--branch-diagnostic", choices=("true", "false"), default="false")
    profile.add_argument("--github-output", type=Path, required=True)
    identity = subparsers.add_parser(
        "release-identity",
        help="derive and validate the release version against Cargo metadata",
    )
    identity.add_argument("--requested-version", default="")
    identity.add_argument("--channel", required=True)
    identity.add_argument("--ref-name", required=True)
    identity.add_argument("--ref-type", required=True)
    identity.add_argument("--github-output", required=True, type=Path)
    identity.add_argument("--source-root", type=Path, default=ROOT,
                         help="Read Cargo metadata from this candidate directory as data.")
    intent = subparsers.add_parser("workflow-identity", help="validate release workflow mode before starting producers")
    intent.add_argument("--event-name", required=True)
    intent.add_argument("--ref-type", required=True)
    intent.add_argument("--ref-name", required=True)
    intent.add_argument("--requested-channel", default="")
    intent.add_argument("--requested-version", default="")
    intent.add_argument("--stable-tag", default="")
    for flag in ("publish", "stable-rehearsal", "rehearse-distributions", "branch-diagnostic", "android-profile-upgrade"):
        intent.add_argument(f"--{flag}", choices=("true", "false"), default="false")
    intent.add_argument("--source-root", type=Path, default=ROOT)
    intent.add_argument("--github-output", required=True, type=Path)
    for command in ("candidate-manifest", "extend-candidate", "verify-candidate", "verify-public-candidate",
                    "release-assets", "publish-images"):
        candidate = subparsers.add_parser(command, help="strict source-bound release evidence control")
        candidate.add_argument("--release-dir", required=True, type=Path)
        candidate.add_argument("--platform-profile", choices=("full", "windows-linux"),
                               default=os.environ.get("RELEASE_PLATFORM_PROFILE", "full"))
        expected_arguments = {
            "release-version": "RELEASE_VERSION", "channel": "RELEASE_CHANNEL",
            "source-sha": "EMULEBB_SOURCE_REVISION", "emulebb-build-ref": "EMULEBB_BUILD_REF",
            "release-validator-build-ref": "EMULEBB_RELEASE_VALIDATOR_REF",
            "oci-builder-ref": "EMULEBB_OCI_BUILD_REF",
            "emulebb-build-tests-ref": "EMULEBB_BUILD_TESTS_REF", "emulebb-tooling-ref": "EMULEBB_TOOLING_REF",
            "emulebb-miniupnp-ref": "MINIUPNP_REF", "emulebb-libpcpnatpmp-ref": "PCPNATPMP_REF",
            "repository": "GITHUB_REPOSITORY", "run-id": "GITHUB_RUN_ID",
            "run-attempt": "GITHUB_RUN_ATTEMPT", "workflow-sha": "GITHUB_WORKFLOW_SHA",
        }
        for flag, environment in expected_arguments.items():
            default = os.environ.get(environment)
            candidate.add_argument("--" + flag, default=default, required=not default,
                                   help=f"Expected identity; defaults to the caller's {environment}.")
        candidate.add_argument("--build-repo", required=True, type=Path)
        candidate.add_argument("--producer-build-repo", type=Path)
        for flag, environment in {"apk-build-ref": "EMULEBB_APK_BUILD_REF", "apk-harness-ref": "EMULEBB_APK_BUILD_TESTS_REF",
                                  "apk-signer-sha256": "EMULEBB_ANDROID_SIGNER_SHA256"}.items():
            candidate.add_argument("--" + flag, default=os.environ.get(environment))
        candidate.add_argument("--apk-version-code", type=int, default=os.environ.get("EMULEBB_ANDROID_VERSION_CODE"))
        candidate.add_argument("--apk-universal-api28", choices=("true", "false"),
                               default=os.environ.get("EMULEBB_APK_UNIVERSAL_API28", "false"))
        candidate.add_argument("--apk-harness-repo", type=Path)
        candidate.add_argument("--github-output", type=Path)
        if command in {"candidate-manifest", "extend-candidate", "verify-candidate", "publish-images"}:
            candidate.add_argument("--archives-dir", required=True, type=Path)
            candidate.add_argument("--harness-repo", required=True, type=Path)
        else:
            candidate.add_argument("--verified-candidate-sha256", required=True)
        if command == "candidate-manifest":
            candidate.add_argument("--output", required=True, type=Path)
            candidate.add_argument("--qualified-distributions-dir", type=Path)
        if command == "extend-candidate":
            candidate.add_argument("--base-release-dir", required=True, type=Path)
            candidate.add_argument("--base-manifest-sha256", required=True)
            candidate.add_argument("--qualified-distributions-dir", required=True, type=Path)
            candidate.add_argument("--native-bsd-artifacts", type=Path)
            candidate.add_argument("--branch-stable-rehearsal", choices=("with-loongarch", "without-loongarch"))
            candidate.add_argument("--summary-output", type=Path)
        if command == "publish-images":
            candidate.add_argument("--assembled-candidate-sha256", required=True)
        if command == "release-assets":
            candidate.add_argument("--phase", required=True, choices=("before-upload", "after-upload"))
            candidate.add_argument("--release-id")
            candidate.add_argument("--body-output", type=Path)
    channel = subparsers.add_parser("promote-nightly", help="advance only verified nightly image digests")
    for flag, environment in {
        "release-version": "RELEASE_VERSION", "source-sha": "EMULEBB_SOURCE_REVISION",
        "repository": "GITHUB_REPOSITORY", "workflow-sha": "GITHUB_WORKFLOW_SHA",
        "debian-digest": "DEBIAN_DIGEST", "alpine-digest": "ALPINE_DIGEST",
    }.items():
        default = os.environ.get(environment)
        channel.add_argument("--" + flag, default=default, required=not default)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "android-version-code":
        code = android_version_code()
        with args.github_output.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(f"apk_version_code={code}\n")
        return 0
    if args.command == "platform-profile":
        profile = resolve_platform_profile(args.profile, event_name=args.event_name,
                                           channel=args.channel, publish=args.publish,
                                           branch_diagnostic=args.branch_diagnostic == "true")
        with args.github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"platform_profile={profile}\n")
            stream.write(f"branch_diagnostic={args.branch_diagnostic}\n")
            stream.write("native_matrix=" + json.dumps(native_matrix(profile), separators=(",", ":")) + "\n")
        return 0
    if args.command == "workflow-source":
        sha = resolve_workflow_source(
            args.workflow_sha, source_ref=args.source_ref, candidate_ref=args.candidate_ref,
        )
        with args.github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"sha={sha}\n")
        print(sha)
        return 0
    if args.command == "oci-digest":
        digest = oci_archive_digest(args.archive)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(f"{digest}\n", encoding="utf-8")
        print(digest)
        return 0
    if args.command == "release-identity":
        version = resolve_release_version(
            requested_version=args.requested_version,
            channel=args.channel,
            ref_name=args.ref_name,
            ref_type=args.ref_type,
            cargo_version=workspace_version(args.source_root),
        )
        with args.github_output.open("a", encoding="utf-8") as stream:
            stream.write(f"version={version}\n")
        print(version)
        return 0
    if args.command == "workflow-identity":
        from nightly_release import desktop_baseline_outputs

        outputs = resolve_workflow_release(
            event_name=args.event_name, ref_type=args.ref_type, ref_name=args.ref_name,
            requested_channel=args.requested_channel, requested_version=args.requested_version,
            publish=args.publish == "true", stable_rehearsal=args.stable_rehearsal == "true",
            rehearse_distributions=args.rehearse_distributions == "true", cargo_version=workspace_version(args.source_root),
            stable_tag=args.stable_tag, branch_diagnostic=args.branch_diagnostic == "true",
            android_profile_upgrade=args.android_profile_upgrade == "true",
        )
        outputs.update(desktop_baseline_outputs(outputs["channel"], outputs["version"]))
        include_openbsd_arm64 = outputs["channel"] == "stable" and not expected_native_bsd_deferral(outputs["version"])
        with args.github_output.open("a", encoding="utf-8", newline="\n") as stream:
            for key, value in outputs.items():
                stream.write(f"{key}={value}\n")
            stream.write(f"openbsd_arm64={str(include_openbsd_arm64).lower()}\n")
        return 0
    if args.command in {"candidate-manifest", "extend-candidate", "verify-candidate", "verify-public-candidate",
                        "release-assets", "publish-images"}:
        if args.command in {"release-assets", "publish-images"} and args.platform_profile != "full":
            raise RuntimeError("Publication requires the full platform profile")
        owner = candidate_owner(args)
        context = candidate_context(args, owner)
        release_dir = args.release_dir.resolve()
        path = owner.candidate_path(release_dir, context)
        common = {"release_dir": release_dir, "context": context}
        if args.command in {"candidate-manifest", "extend-candidate", "verify-candidate", "publish-images"}:
            common.update(archives_dir=args.archives_dir.resolve(), archive_identity=archive_identity_reader(args))
            if args.command == "candidate-manifest":
                if args.output.resolve() != path.resolve():
                    raise RuntimeError("Candidate output must use its canonical release filename")
                if args.qualified_distributions_dir is not None:
                    common["qualified_distributions_dir"] = args.qualified_distributions_dir.resolve()
                finalize_release_candidate(owner, **common)
                data = json.loads(path.read_text(encoding="utf-8"))
            elif args.command == "extend-candidate":
                if args.branch_stable_rehearsal:
                    ref = os.environ.get("GITHUB_REF", "")
                    if (args.channel != "stable" or args.platform_profile != "full"
                            or os.environ.get("GITHUB_ACTIONS") != "true"
                            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
                            or not ref.startswith("refs/heads/") or ref == "refs/heads/main"
                            or os.environ.get("GITHUB_WORKFLOW_REF") != f"{args.repository}/.github/workflows/release.yml@{ref}"
                            or args.source_sha != os.environ.get("GITHUB_SHA")
                            or args.workflow_sha != args.source_sha):
                        raise RuntimeError("The branch Stable inventory requires an exact unpublished branch rehearsal")
                results = extend_release_candidate(
                    owner, **common, base_release_dir=args.base_release_dir,
                    base_manifest_sha256=args.base_manifest_sha256,
                    qualified_distributions_dir=args.qualified_distributions_dir.resolve(),
                    native_bsd_artifacts=args.native_bsd_artifacts.absolute() if args.native_bsd_artifacts else None,
                    branch_rehearsal=args.branch_stable_rehearsal,
                )
                data = json.loads(path.read_text(encoding="utf-8"))
                if args.summary_output is not None:
                    write_distribution_summary(args.summary_output, results)
            else:
                data = owner.verify_candidate(**common)
        else:
            data = owner.verify_public_candidate(
                **common, verified_candidate_sha256=args.verified_candidate_sha256,
            )
        if args.command in {"release-assets", "publish-images"} and data.get("channel") == "stable":
            require_stable_inventory(owner, context, {item["name"] for item in data["artifacts"]} | {path.name})
            require_selected_gnu_ports(owner, context, data, os.environ)
        if args.command == "release-assets":
            verify_release_assets(args, data, path, layout=owner.package_layout(context))
        else:
            if args.command == "publish-images":
                if (SHA256_RE.fullmatch(args.assembled_candidate_sha256) is None
                        or _sha256(path) != args.assembled_candidate_sha256):
                    raise RuntimeError("Image publisher candidate differs from the assembled candidate")
                require_publication_source(args.repository, args.source_sha)
                if data.get("channel") == "stable":
                    if not data.get("nativeBsdPackages"):
                        raise RuntimeError("Stable publication requires the verified native BSD seal")
                    require_published_tag(args.repository, "rust-v" + args.release_version, args.source_sha)
                publish_verified_images(
                    repository="ghcr.io/emulebb/emulebb-rust", version=args.release_version,
                    digests={variant: data["images"][variant]["ociManifestDigest"] for variant in ("debian", "alpine")},
                    archives={variant: args.archives_dir.resolve() / data["images"][variant]["archive"]
                              for variant in ("debian", "alpine")},
                )
            candidate_outputs(path, data, args.github_output)
        return 0
    if args.command == "promote-nightly":
        if (os.environ.get("GITHUB_ACTIONS") != "true"
                or args.repository != os.environ.get("GITHUB_REPOSITORY")
                or args.workflow_sha != os.environ.get("GITHUB_WORKFLOW_SHA")):
            raise RuntimeError("Nightly promotion requires the actual GitHub workflow")
        checked_checkout(ROOT, args.workflow_sha, label="Nightly control")
        digests = {"debian": args.debian_digest, "alpine": args.alpine_digest}
        _image_targets(args.release_version, digests)
        require_publication_source(args.repository, args.source_sha)
        releases = gh_rows(f"repos/{args.repository}/releases?per_page=100")
        if not nightly_release_is_latest(args.release_version, releases):
            print("A newer Nightly is already public. Keeping the current registry aliases.")
            return 0
        require_published_tag(args.repository, "rust-v" + args.release_version, args.source_sha)
        promote_nightly(repository="ghcr.io/emulebb/emulebb-rust", version=args.release_version, digests=digests)
        return 0
    raise AssertionError(f"unhandled command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())

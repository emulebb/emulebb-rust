#!/usr/bin/env python3
"""Admit the signed Android artifact before starting any release emulator."""

from __future__ import annotations

import argparse
from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import re
import runpy

from release_publish import (
    COMMIT_SHA_RE,
    ROOT,
    SHA256_RE,
    checked_checkout,
    resolve_release_version,
    workspace_version,
)


def check_apk_identity(
    value: dict, *, materials: dict[str, str], version: str, code: int,
    apk_sha256: str, workflow: dict[str, str],
) -> None:
    """Bind the admitted content to its independent producer and workflow inputs."""
    source = materials["emulebbRust"]
    identity = {"sourceRevision": source, "version": version, "channel": "nightly"}
    if (value.get("sourceDirty") is not False or value.get("buildIdentity") != identity
            or type(value.get("versionCode")) is not int or value["versionCode"] != code):
        raise RuntimeError("Signed APK does not match the prepared release identity")
    if value.get("origin") != "github-actions" or value.get("workflow") != workflow:
        raise RuntimeError("Signed APK does not match the expected GitHub producer attempt")
    actual = value.get("source")
    if (not isinstance(actual, dict) or set(actual) != set(materials)
            or any(not isinstance(actual[name], dict) or actual[name].get("commit") != revision
                   for name, revision in materials.items())):
        raise RuntimeError("Signed APK does not match the pinned production sources")
    expected_name = f"emulebb-rust-v{version}-android-universal.apk"
    apk = value["apk"]
    # The pinned Harness hashes the actual APK and checks its trusted signer
    # metadata. The separate producer output binds those bytes beyond the manifest.
    if apk.get("path") != expected_name or apk.get("sha256") != apk_sha256:
        raise RuntimeError("Signed APK does not match the producer's independent payload digest")


def expected_workflow(environment: Mapping[str, str], source_sha: str, producer_attempt: str, *,
                      universal_api28: bool = False) -> dict[str, str]:
    """Require the same hosted run and the exact successful material-producing attempt."""
    run_id = environment.get("GITHUB_RUN_ID", "")
    attempt = environment.get("GITHUB_RUN_ATTEMPT", "")
    repository = environment.get("GITHUB_REPOSITORY", "")
    if (environment.get("GITHUB_ACTIONS") != "true" or environment.get("GITHUB_WORKFLOW_SHA") != source_sha
            or re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository) is None
            or any(re.fullmatch(r"[1-9][0-9]{0,19}", counter) is None for counter in (run_id, attempt, producer_attempt))
            or int(producer_attempt) > int(attempt)):
        raise RuntimeError("APK admission requires this GitHub run and a valid producer attempt")
    event = environment.get("GITHUB_EVENT_NAME")
    if universal_api28 and (
        environment.get("GITHUB_REF_TYPE") != "branch"
        or (event != "workflow_dispatch" and (event != "schedule" or environment.get("GITHUB_REF") != "refs/heads/main"))
    ):
        raise RuntimeError("API 28 APK admission requires a manual branch run or scheduled main Nightly")
    return {"repository": repository, "runId": run_id, "workflowSha": source_sha, "runAttempt": producer_attempt}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--payload", type=Path, required=True)
    parser.add_argument("--harness-repo", type=Path, required=True)
    parser.add_argument("--harness-sha", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--builder-sha", required=True)
    parser.add_argument("--tooling-sha", required=True)
    parser.add_argument("--miniupnp-sha", required=True)
    parser.add_argument("--pcpnatpmp-sha", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--apk-sha256", required=True)
    parser.add_argument("--signer-sha256", required=True)
    parser.add_argument("--release-version", required=True)
    parser.add_argument("--version-code", type=int, required=True)
    parser.add_argument("--producer-attempt", required=True)
    parser.add_argument("--universal-api28", action="store_true")
    args = parser.parse_args()

    materials = {
        "emulebbRust": args.source_sha, "emulebbBuild": args.builder_sha, "emulebbTooling": args.tooling_sha,
        "emulebbMiniupnp": args.miniupnp_sha, "emulebbLibpcpnatpmp": args.pcpnatpmp_sha,
    }
    if (any(COMMIT_SHA_RE.fullmatch(sha) is None for sha in materials.values())
            or any(SHA256_RE.fullmatch(digest) is None
                   for digest in (args.manifest_sha256, args.apk_sha256, args.signer_sha256))
            or not 1 <= args.version_code <= 2_100_000_000):
        raise RuntimeError("APK admission requires immutable source, checksum and release inputs")
    workflow = expected_workflow(os.environ, args.source_sha, args.producer_attempt, universal_api28=args.universal_api28)
    checked_checkout(ROOT, args.source_sha, label="APK admission release control")
    version = resolve_release_version(requested_version=args.release_version, channel="nightly",
                                      ref_name="", ref_type="", cargo_version=workspace_version())

    harness = checked_checkout(args.harness_repo, args.harness_sha, label="APK admission Harness")
    owner = harness / "emule_test_harness/android_apk_lifecycle.py"
    if not owner.is_file() or owner.is_symlink() or not owner.resolve().is_relative_to(harness):
        raise RuntimeError("APK admission contract must belong to the clean, pinned Harness")
    # WHY: the runtime Harness owns APK schema and byte admission. Never infer
    # compatibility from metadata or load code selected by the downloaded artifact.
    admit = runpy.run_path(str(owner)).get("admit_payload")
    if not callable(admit):
        raise RuntimeError("The selected Harness does not export signed APK admission")
    contract = {"universal_api28": True} if args.universal_api28 else {}
    value = admit(args.payload, f"emulebb-rust-v{version}-android-universal.apk.manifest.json",
                  source_sha=args.source_sha, manifest_sha256=args.manifest_sha256,
                  expected_cert_sha256=args.signer_sha256, **contract)
    check_apk_identity(value, materials=materials, version=version, code=args.version_code,
                       apk_sha256=args.apk_sha256, workflow=workflow)
    sbom_name = f"emulebb-rust-v{version}-android-universal.sbom.spdx.json"
    sbom = args.payload / sbom_name
    if value.get("sbom") != sbom_name or not sbom.is_file() or sbom.is_symlink():
        raise RuntimeError("Signed APK package is missing its canonical SBOM")
    with sbom.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != value.get("sbomSha256"):
            raise RuntimeError("Signed APK SBOM does not match the verified manifest")
    checked_checkout(harness, args.harness_sha, label="APK admission Harness")
    print(json.dumps({"apkSha256": args.apk_sha256, "manifestSha256": args.manifest_sha256,
                      "workflow": workflow, "harnessSha": args.harness_sha, "status": "passed"}))


if __name__ == "__main__":
    main()

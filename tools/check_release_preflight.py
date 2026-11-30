#!/usr/bin/env python3
"""Check pinned release inputs before native or Android package jobs run."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from release_publish import ROOT, SHA256_RE, checked_checkout


OPENAPI_CONTRACT = Path("docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")


def check_openapi_digest(source: Path, tooling: Path) -> tuple[Path, str]:
    """Read the contract from the selected Tooling checkout and bind its bytes."""
    toolchain = json.loads((source / "tools/ci-toolchain.json").read_text(encoding="utf-8"))
    expected = toolchain.get("openapi_sha256")
    if not isinstance(expected, str) or SHA256_RE.fullmatch(expected) is None:
        raise RuntimeError("Rust release source requires an immutable OpenAPI SHA-256")
    contract = tooling / OPENAPI_CONTRACT
    if contract.is_symlink() or not contract.is_file() or not contract.resolve().is_relative_to(tooling):
        raise RuntimeError("OpenAPI contract must belong to the exact Tooling checkout")
    with contract.open("rb") as stream:
        observed = hashlib.file_digest(stream, "sha256").hexdigest()
    if observed != expected:
        raise RuntimeError(f"Release OpenAPI digest differs from the Rust pin: expected {expected}, got {observed}")
    return contract, observed


def check_openapi_routes(source: Path, harness: Path, contract: Path) -> None:
    """Run the exact Harness metadata check without booting the daemon."""
    checker = harness / "scripts/check-rust-openapi-routes.py"
    if checker.is_symlink() or not checker.is_file() or not checker.resolve().is_relative_to(harness):
        raise RuntimeError("OpenAPI route checker must belong to the exact Harness checkout")
    rest = source / "crates/emulebb-rest/src"
    environment = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    subprocess.run([
        sys.executable, "-I", "-B", str(checker), "--rust-routes", str(rest / "routes.rs"),
        "--route-metadata", str(rest / "route_metadata.rs"),
        "--route-body-metadata", str(rest / "route_body_metadata.rs"),
        "--rust-responses", str(rest / "responses.rs"),
        "--settings-surface", str(source / "crates/emulebb-settings/src/surface.rs"),
        "--openapi", str(contract),
    ], check=True, env=environment, timeout=60)


def check_prepared_builder(builder: Path, builder_sha: str, image: str) -> dict:
    """Use the pinned Linux package producer's own attestation verifier."""
    sys.path.insert(0, str(builder))
    try:
        producer = importlib.import_module("emule_workspace.prepared_native_ci")
    finally:
        sys.path.pop(0)
    if Path(producer.__file__).resolve() != builder / "emule_workspace/prepared_native_ci.py":
        raise RuntimeError("Release image verification loaded a different Builder checkout")
    if re.fullmatch(re.escape(producer.PREPARED) + r"@sha256:[0-9a-f]{64}", image) is None:
        raise RuntimeError("Release requires an immutable prepared Builder image digest")
    # The launcher still revalidates this evidence and the selected native CPU
    # before it pulls or executes anything. This check rejects shared inputs early.
    attestation = producer.verify_attestation(image, builder_sha)
    if attestation.get("cryptographicallyVerified") is not True or attestation.get("sourceSha") != builder_sha:
        raise RuntimeError("Prepared image attestation does not identify the pinned Builder")
    return attestation


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--builder-repo", type=Path, required=True)
    parser.add_argument("--builder-sha", required=True)
    parser.add_argument("--tooling-repo", type=Path, required=True)
    parser.add_argument("--tooling-sha", required=True)
    parser.add_argument("--harness-repo", type=Path, required=True)
    parser.add_argument("--harness-sha", required=True)
    parser.add_argument("--prepared-image", required=True)
    args = parser.parse_args()
    source = checked_checkout(ROOT, args.source_sha, label="Release preflight control")
    builder = checked_checkout(args.builder_repo, args.builder_sha, label="Prepared image Builder")
    tooling = checked_checkout(args.tooling_repo, args.tooling_sha, label="Release OpenAPI Tooling")
    harness = checked_checkout(args.harness_repo, args.harness_sha, label="Release OpenAPI Harness")

    contract, openapi_sha256 = check_openapi_digest(source, tooling)
    check_openapi_routes(source, harness, contract)
    attestation = check_prepared_builder(builder, args.builder_sha, args.prepared_image)
    print(json.dumps({
        "sourceSha": args.source_sha, "toolingSha": args.tooling_sha, "harnessSha": args.harness_sha,
        "openapiSha256": openapi_sha256,
        "preparedImage": args.prepared_image, "preparedImageAttestation": attestation,
    }, sort_keys=True))


if __name__ == "__main__":
    main()

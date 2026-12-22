#!/usr/bin/env python3
"""Check release workflow and package wiring using only immutable Git inputs."""

from __future__ import annotations

import argparse
from pathlib import Path

import yaml

from check_release_preflight import (
    builder_module, check_canonical_builder_workflows, check_stable_apk_validator, check_stable_inventory,
)
from release_publish import COMMIT_SHA_RE, ROOT, STABLE_VERSION_RE, checked_checkout, workspace_version


def release_pins(source: Path) -> tuple[str, str, str]:
    """Use release.yml as the single source for the package validator and APK inputs."""
    config = yaml.safe_load((source / ".github/workflows/release.yml").read_bytes())
    env = config.get("env") if isinstance(config, dict) else None

    def pin(name: str) -> str:
        value = env.get(name) if isinstance(env, dict) else None
        if not isinstance(value, str) or COMMIT_SHA_RE.fullmatch(value) is None:
            raise RuntimeError(f"release.yml needs a full lowercase Git revision for {name}")
        return value

    return pin("EMULEBB_RELEASE_VALIDATOR_REF"), pin("EMULEBB_APK_BUILD_REF"), pin("EMULEBB_APK_BUILD_TESTS_REF")


def check_contract(source: Path, validator_repo: Path) -> str:
    revision, apk_builder, apk_harness = release_pins(source)
    validator = checked_checkout(validator_repo, revision, label="Release validator")
    main = check_canonical_builder_workflows(validator, revision)
    owner = builder_module(validator, "release_workflow_contract")
    workflows = source / ".github/workflows"
    owner.check_workflow(yaml.safe_load((workflows / "release.yml").read_bytes()), require_apk_admission=True,
                         require_release_preflight=True, require_apk_schema_preflight=True)
    owner.check_nightly(yaml.safe_load((workflows / "nightly.yml").read_bytes()), prepublication_distributions=True)
    version = workspace_version(source)
    summary = f"Builder {revision} reachable from main {main}."
    if STABLE_VERSION_RE.fullmatch(version) is None:
        return f"{summary} Skipped Stable inventory for pre-release version {version}."
    check_stable_apk_validator(apk_builder, revision)
    # WHY: reuse the seal's inventory and the release preflight's artifact checks
    # without requiring a registry, a signing key, a compiler or a running guest.
    names = check_stable_inventory(source, validator, version, apk_builder, apk_harness)
    return f"{summary} Stable {version} expects {len(names)} assets. BSD package routes checked."


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-sha", required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--print-validator", action="store_true", help="Emit the validated SHA for GitHub Actions")
    mode.add_argument("--validator-repo", type=Path, help="Pinned Builder Git checkout with origin/main history")
    args = parser.parse_args()
    source = checked_checkout(ROOT, args.source_sha, label="Release contract source")
    if args.print_validator:
        print(f"validator={release_pins(source)[0]}")
    else:
        print(check_contract(source, args.validator_repo))


if __name__ == "__main__":
    main()

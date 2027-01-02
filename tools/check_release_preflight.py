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
import tempfile

import yaml

from check_rust_client_policy import RELEASE_BUILDER_LAUNCHES, WINDOWS_PROFILE_IMPORT_TEST
from check_stable_jobs import OPTIONAL_CALLERS
from nightly_release import verify_profile_guidance, verify_windows_profile_import_cases
from release_publish import (
    OPENBSD_ARM64_DEFERRALS, PUBLIC_RELEASE_CHANNELS, ROOT, SEMVER_RE, SHA256_RE, STABLE_VERSION_RE,
    checked_checkout, expected_native_bsd_deferral, workspace_version,
)


OPENAPI_CONTRACT = Path("docs/products/emulebb-rust/api/REST-API-OPENAPI.yaml")


def check_canonical_builder_workflows(validator: Path, revision: str) -> str:
    """Check managed reusable workflow provenance using the existing Builder checkout."""
    git = ["git", "-C", str(validator)]
    main = subprocess.run([*git, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}"],
                          capture_output=True, text=True, timeout=30)
    if main.returncode:
        raise RuntimeError("Managed release workflows require the fetched Builder origin/main history")
    main_sha = main.stdout.strip()
    # WHY: GitHub can retain a topic commit after a squash merge. A resolvable
    # ref alone does not establish that it landed in the provider's main.
    ancestor = subprocess.run([*git, "merge-base", "--is-ancestor", revision, main_sha],
                              capture_output=True, text=True, timeout=30)
    if ancestor.returncode:
        raise RuntimeError(f"Managed release workflow revision {revision} is not reachable from Builder main {main_sha}")
    for filename in sorted({filename for filename, _ in RELEASE_BUILDER_LAUNCHES.values()}):
        workflow = validator / ".github/workflows" / filename
        if workflow.is_symlink() or not workflow.is_file():
            raise RuntimeError(f"Canonical release Builder revision {revision} lacks {filename}")
    return main_sha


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


def checked_api_schemas(contract: Path) -> dict:
    """Verify every compiled daemon channel, even when host CI uses a development binary."""
    expected = PUBLIC_RELEASE_CHANNELS | {"development", "candidate"}
    try:
        document = yaml.safe_load(contract.read_bytes())
        schemas = document["components"]["schemas"]
        channel = schemas["App"]["properties"]["channel"]
        values = channel["enum"]
        if (channel["type"] == "string" and isinstance(values, list) and len(values) == len(expected)
                and all(isinstance(value, str) for value in values) and set(values) == expected):
            return schemas
    except (KeyError, TypeError, yaml.YAMLError) as exc:
        raise RuntimeError("Missing or malformed OpenAPI App.channel schema") from exc
    raise RuntimeError(f"OpenAPI App.channel must list exactly {sorted(expected)}")


def checked_webui_fixture(source: Path, schemas: dict, name: str, filename: str) -> dict:
    """Exercise the browser's actual sample against the pinned daemon response."""
    from jsonschema import Draft202012Validator

    path = source / "webui/tests/fixtures" / filename
    if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(source.resolve()):
        raise RuntimeError(f"{name} WebUI fixture must belong to the checked Rust source")
    sample = json.loads(path.read_bytes())
    # Keep local component references, including the UDP firewall verdict.
    schema = {"components": {"schemas": schemas}, "$ref": f"#/components/schemas/{name}"}
    if not isinstance(schemas.get(name), dict):
        raise RuntimeError(f"Missing OpenAPI {name} schema")
    error = next(Draft202012Validator(schema).iter_errors(sample), None)
    if error:
        raise RuntimeError(f"{name} WebUI fixture differs from OpenAPI at {error.json_path}: {error.message}")
    if not isinstance(sample, dict):
        raise RuntimeError(f"{name} WebUI fixture must contain a response object")
    return sample


def check_ip_filter_fixture(source: Path, schemas: dict) -> None:
    """Cover the active file digest, which an unconfigured test daemon omits."""
    sample = checked_webui_fixture(source, schemas, "IpFilterStatus", "ip-filter.json")
    digest = sample.get("loadedSha256")
    if (sample.get("configured") is not True or sample.get("reloadable") is not True
            or type(sample.get("rangeCount")) is not int or sample["rangeCount"] < 1
            or not isinstance(digest, str) or not SHA256_RE.fullmatch(digest)):
        raise RuntimeError("IpFilterStatus WebUI fixture must exercise a loaded file and its SHA-256")


def check_kad_fixture(source: Path, schemas: dict) -> None:
    """Keep positive counters in the Kad scenario."""
    sample = checked_webui_fixture(source, schemas, "Kad", "kad.json")
    if not all(type(sample.get(key)) is int and sample[key] > 0 for key in ("indexedKeywords", "indexedSources")):
        raise RuntimeError("Kad WebUI fixture must exercise positive keyword and source counts")


def check_openapi_routes(source: Path, harness: Path, contract: Path) -> None:
    """Run the exact Harness metadata check without booting the daemon."""
    schemas = checked_api_schemas(contract)
    check_kad_fixture(source, schemas)
    check_ip_filter_fixture(source, schemas)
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


def check_apk_peer_profile(source: Path, harness: Path, contract: Path) -> None:
    """Seed the signed APK's CLI peer before any Android emulator starts."""
    script = """
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, sys.argv[1])
from emule_test_harness.android_apk_peer import PREFIX, production_peer

class ProfileSeeded(Exception):
    pass

def stop_at_guest_creation(*arguments):
    if arguments[:-1] != (*PREFIX, "shell", "mkdir", "-m", "700"):
        raise RuntimeError("Unexpected guest action before CLI peer profile creation")
    raise ProfileSeeded

peer = {"files": {"emulebb-rust": {"sha256": "0" * 64}}}
with TemporaryDirectory() as directory:
    try:
        with production_peer(stop_at_guest_creation, peer, adb="", child={},
                             report_dir=Path(directory), rust_source=Path(sys.argv[2]),
                             bind_ip="127.0.0.1"):
            raise RuntimeError("APK peer preflight reached guest execution")
    except ProfileSeeded:
        pass
"""
    environment = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    environment["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(contract)
    subprocess.run([sys.executable, "-I", "-B", "-c", script, str(harness), str(source)],
                   check=True, env=environment, timeout=60)


def check_windows_profile_import_collection(source: Path, harness: Path, contract: Path) -> None:
    """Collect the exact Windows profile tests before building any packages."""
    # The pytest item name matches the JUnit name on both Linux and Windows.
    # Keep the terminal report separate so color, paths and summaries cannot affect the comparison.
    script = """
from contextlib import redirect_stdout
import json
from pathlib import Path
import sys

import pytest

class Cases:
    def pytest_collection_finish(self, session):
        self.names = [item.name for item in session.items]

cases = Cases()
with redirect_stdout(sys.stderr):
    status = pytest.main(sys.argv[1:], plugins=[cases])
if status:
    raise SystemExit(status)
metadata = sys.modules.get("emule_test_harness.rust_metadata")
if metadata is None or Path(metadata.__file__).resolve() != Path.cwd() / "emule_test_harness/rust_metadata.py":
    raise RuntimeError("Profile collection must use the selected Harness metadata module")
print(json.dumps({"names": cases.names, "schema": metadata.UPGRADE_FIXTURE_SCHEMA}))
"""
    inherited = {"PATH", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE",
                 "LD_LIBRARY_PATH",
                 "EMULEBB_WORKSPACE_ROOT", "EMULEBB_WORKSPACE_OUTPUT_ROOT"}
    environment = {key: value for key, value in os.environ.items() if key in inherited}
    environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    environment["EMULEBB_REST_OPENAPI_CONTRACT_PATH"] = str(contract)
    result = subprocess.run([
        sys.executable, "-I", "-B", "-c", script, "-p", "no:cacheprovider", "--collect-only", "-m", "native",
        WINDOWS_PROFILE_IMPORT_TEST,
    ], cwd=harness, check=True, env=environment, stdout=subprocess.PIPE, text=True, timeout=60)
    report = json.loads(result.stdout)
    names = report.get("names") if isinstance(report, dict) else None
    if not isinstance(names, list) or not all(isinstance(name, str) for name in names):
        raise RuntimeError("Expected a list of Windows profile import case names from pytest")
    target = verify_windows_profile_import_cases(source, names)
    fixture = report.get("schema")
    if type(fixture) is not int or fixture != target:
        raise RuntimeError(f"Profile fixtures require schema {fixture}, selected Rust writes {target}")
    print(f"Verified {len(names)} Windows profile import cases for schema {target} (collection only).")


def builder_module(builder: Path, name: str):
    sys.path.insert(0, str(builder))
    try:
        module = importlib.import_module("emule_workspace." + name)
    finally:
        sys.path.pop(0)
    if Path(module.__file__).resolve() != builder / "emule_workspace" / (name + ".py"):
        raise RuntimeError("Release preflight loaded a different Builder checkout")
    return module


def check_apk_schema(builder: Path, *, producer: tuple[Path, str], harness: tuple[Path, str],
                     validator: tuple[Path, str]) -> str:
    """Read only the exact producer, Harness and validator sources selected by this release."""
    producer_path, producer_sha = producer
    harness_path, harness_sha = harness
    validator_path, validator_sha = validator
    roots = {("emulebb-build", producer_sha): producer_path, ("emulebb-build-tests", harness_sha): harness_path,
             ("emulebb-build", validator_sha): validator_path}

    def read(repo: str, revision: str, name: str) -> bytes:
        root = roots[repo, revision]
        source = root / name
        if source.is_symlink() or not source.is_file() or not source.resolve().is_relative_to(root):
            raise RuntimeError("APK schema source must belong to the exact selected checkout")
        return source.read_bytes()

    checker = builder_module(builder, "android_release_contract")
    return checker.check_apk_manifest_contract(producer_sha=producer_sha, harness_sha=harness_sha,
                                               validator_sha=validator_sha, read=read)


def check_android_shell_schema(builder: Path, validator: Path) -> str:
    """Run the pinned validator's manifest check against the exact shell producer source."""
    producer = builder / "emule_workspace/android_package.py"
    if producer.is_symlink() or not producer.is_file() or not producer.resolve().is_relative_to(builder):
        raise RuntimeError("Android shell schema source must belong to the exact Builder checkout")
    environment = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    result = subprocess.run(
        [sys.executable, "-E", "-B", "-m", "emule_workspace.android_release_contract", "--shell-producer", str(producer)],
        cwd=validator, env=environment, capture_output=True, text=True, timeout=30,
    )
    schema = result.stdout.strip()
    if result.returncode or re.fullmatch(r"emulebb\.android\.native-package/[1-9][0-9]*", schema) is None:
        detail = result.stderr.strip() or "validator did not return an Android shell schema"
        raise RuntimeError(f"Android shell release preflight failed: {detail}")
    return schema


def check_prepared_builder(builder: Path, builder_sha: str, image: str) -> dict:
    """Use the pinned Linux package producer's own attestation verifier."""
    producer = builder_module(builder, "prepared_native_ci")
    if re.fullmatch(re.escape(producer.PREPARED) + r"@sha256:[0-9a-f]{64}", image) is None:
        raise RuntimeError("Release requires an immutable prepared Builder image digest")
    # The launcher still revalidates this evidence and the selected native CPU
    # before it pulls or executes anything. This check rejects shared inputs early.
    attestation = producer.verify_attestation(image, builder_sha)
    if attestation.get("cryptographicallyVerified") is not True or attestation.get("sourceSha") != builder_sha:
        raise RuntimeError("Prepared image attestation does not identify the pinned Builder")
    return attestation


def prepared_frontend_mismatch(source: Path, builder: Path) -> str:
    """Compare the Rust requirements with the recipe bound to the verified image."""
    required = json.loads((source / "tools/ci-toolchain.json").read_bytes())
    supplied = json.loads((builder / "emule_workspace/release_assets/ci_linux/toolchain.json").read_bytes())
    mismatches = [f"{tool}: Rust requires {required[tool]}, Builder supplies {supplied[tool]['version']}"
                  for tool in ("node", "npm") if required[tool] != supplied[tool]["version"]]
    return ", ".join(mismatches)


def check_bsd_producer(lane: str, jobs: dict) -> None:
    """Catch a valid output wired to the wrong guest or an unrelated upgrade baseline."""
    family, arch = lane.rsplit("-", 1)
    job = jobs.get(lane, {})
    inputs = job.get("with", {})
    shared = ("source_sha", "builder_sha", "harness_sha", "release_version")
    if (not job.get("uses", "").startswith(f"./.github/workflows/rust-{family}-")
            or any(inputs.get(key) != "${{ inputs." + key + " }}" for key in shared)
            or inputs.get("release_channel") != "stable"
            or inputs.get("architecture", "x64" if family == "dragonfly" else None) != arch):
        raise RuntimeError(f"Stable BSD producer {lane} must build the selected source, version and architecture")
    if arch == "x64":
        baseline = lane + "-baseline"
        if (job.get("needs") != baseline or jobs.get(baseline, {}).get("uses") != job["uses"]
                or inputs.get("baseline_artifact_id") != "${{ needs." + baseline + ".outputs.package_artifact_id }}"):
            raise RuntimeError(f"Stable BSD producer {lane} must use its own upgrade baseline")


def check_bsd_artifact_bindings(producer: dict, release: dict, version: str, lanes: set[str]) -> None:
    """Trace the Stable validator's BSD package outputs to the matching seal directories."""
    # PyYAML reads an unquoted 'on' as True.
    trigger = producer.get("on", producer.get(True, {}))
    outputs = trigger.get("workflow_call", {}).get("outputs", {})
    steps = release["jobs"]["seal-distributions"]["steps"]
    stable = "needs.prepare.outputs.channel == 'stable'"
    all_lanes = lanes | expected_native_bsd_deferral(version).keys()
    declared = {key.removesuffix("_artifact_id") for key in outputs if key.endswith("_artifact_id")}
    if declared != all_lanes:
        raise RuntimeError(f"Stable BSD producer outputs differ from the {version} inventory: {sorted(declared ^ all_lanes)}")
    checks = [step for step in steps if "INCLUDE_OPENBSD_ARM64" in step.get("env", {})]
    if (len(checks) != 1 or checks[0].get("if") != "${{ " + stable + " }}"
            or checks[0]["env"]["INCLUDE_OPENBSD_ARM64"] != "${{ needs.prepare.outputs.openbsd_arm64 }}"):
        raise RuntimeError("Stable BSD artifact ID check must use the prepared OpenBSD ARM64 selection")
    # WHY: a crossed output can still be a distinct numeric ID. Check routing
    # here and leave verification of the actual packages to the seal.
    for lane in sorted(all_lanes):
        check_bsd_producer(lane, producer.get("jobs", {}))
        job = producer.get("jobs", {}).get(lane, {})
        output = lane + "_artifact_id"
        condition = None
        guard = stable
        if lane == "openbsd-arm64":
            condition = " && ".join(f"inputs.release_version != '{v}'" for v in OPENBSD_ARM64_DEFERRALS)
            guard += " && needs.prepare.outputs.openbsd_arm64 == 'true'"
        if (job.get("if") != condition
                or outputs.get(output, {}).get("value") != "${{ jobs." + lane + ".outputs.package_artifact_id }}"):
            raise RuntimeError(f"Stable BSD producer must expose the selected {lane} package as {output}")
        selector = "${{ needs.bsd-packages.outputs." + output + " }}"
        variable = lane.upper().replace("-", "_") + "_ID"
        if checks[0]["env"].get(variable) != selector:
            raise RuntimeError(f"Stable BSD artifact ID check must bind {variable} to {output}")
        path = "${{ runner.temp }}/emulebb-rust-out/native-bsd/" + lane
        downloads = [step for step in steps if step.get("uses", "").startswith("actions/download-artifact@")
                     and (step.get("with", {}).get("artifact-ids") == selector
                          or step.get("with", {}).get("path") == path)]
        if (len(downloads) != 1 or downloads[0].get("if") != "${{ " + guard + " }}"
                or downloads[0].get("continue-on-error")
                or downloads[0]["with"] != {"artifact-ids": selector, "path": path}):
            raise RuntimeError(f"Stable BSD seal must download exactly {output} into native-bsd/{lane}")


def check_stable_job_gate(release: dict) -> None:
    """Keep the job inventory reader aligned with its callers before building any packages."""
    jobs = release["jobs"]
    seal = jobs["seal-distributions"]
    callers = {jobs[name].get("name") for name in seal["needs"]
               if name.startswith("optional-") and "uses" in jobs[name]}
    if callers != OPTIONAL_CALLERS:
        raise RuntimeError("Stable optional caller names differ from the job inventory reader")
    steps = seal["steps"]
    checks = [i for i, step in enumerate(steps) if "check_stable_jobs.py" in step.get("run", "")]
    if len(checks) != 1:
        raise RuntimeError("Stable sealing needs exactly one job inventory check")
    index = checks[0]
    check = steps[index]
    if (index < 1 or not steps[index - 1].get("uses", "").startswith("actions/setup-python@")
            or any("download-artifact@" in step.get("uses", "") for step in steps[:index])
            or seal.get("permissions") != {"contents": "read", "actions": "read"}
            or check.get("if") != "${{ needs.prepare.outputs.channel == 'stable' }}"
            or check.get("env") != {"GH_TOKEN": "${{ github.token }}"}
            or check["run"] != "python -I -B emulebb-rust/tools/check_stable_jobs.py"
            or "continue-on-error" in check):
        raise RuntimeError("Stable sealing must check runner interruptions before downloading artifacts")


def _baseline_assets(record: dict, version: str) -> set[str]:
    release = record.get("version")
    assets = record.get("assets")
    release_id = record.get("releaseId")
    if (not isinstance(release, str) or not STABLE_VERSION_RE.fullmatch(release)
            or type(release_id) is not int or release_id <= 0
            or not isinstance(assets, list) or not assets
            or any(not isinstance(name, str) or not name or name in {".", ".."} or "/" in name or "\\" in name
                   for name in assets)
            or sorted(set(assets)) != assets):
        raise RuntimeError("Invalid Stable inventory baseline")
    names = {name.replace(release, version) for name in assets}
    if len(names) != len(assets):
        raise RuntimeError("Stable inventory baseline has colliding asset names")
    return names


def check_previous_stable_assets(source: Path, version: str, names: set[str]) -> None:
    """Keep the shipped platform inventory independent of the proposed Builder."""
    if version in {"0.1.0", "0.1.1"}:
        return
    baseline = json.loads((source / "tools/stable-asset-baseline.json").read_bytes())
    previous = json.loads((source / "tools/stable-profile-baseline.json").read_bytes())["version"]
    if (not isinstance(baseline, dict) or baseline.get("version") != previous
            or not isinstance(baseline.get("retained"), list)):
        raise RuntimeError("Stable inventory baseline is invalid or differs from the upgrade baseline")
    required = _baseline_assets(baseline, version)
    # A missed build does not retire a package. Keep only the absent names
    # under their original release until the next complete baseline covers them.
    releases = {baseline["releaseId"]}
    versions = {previous}
    for earlier in baseline["retained"]:
        if not isinstance(earlier, dict):
            raise RuntimeError("Invalid retained Stable inventory baseline")
        extra = _baseline_assets(earlier, version)
        if (earlier["releaseId"] in releases or earlier["version"] in versions or required & extra
                or tuple(map(int, earlier["version"].split("."))) >= tuple(map(int, previous.split(".")))):
            raise RuntimeError("Conflicting retained Stable inventory baseline")
        releases.add(earlier["releaseId"])
        versions.add(earlier["version"])
        required.update(extra)
    missing = required - names
    if missing:
        raise RuntimeError("Missing previously shipped Stable assets: " + ", ".join(sorted(missing)))


def check_stable_inventory(source: Path, validator: Path, version: str, apk_builder: str, apk_harness: str) -> list[str]:
    """Read the pinned validator layout in isolation from the prepared-image Builder."""
    script = """
import json
import sys
sys.path[:0] = sys.argv[1:3]
from emule_workspace import bsd_candidate, release_candidate as owner
from release_publish import stable_inventory

apk = owner.ApkSourceContext(*sys.argv[4:6])
context = owner.CandidateContext(sys.argv[3], "stable", {}, {}, apk_sources=apk, apk_universal_api28=True)
print(json.dumps({"assets": sorted(stable_inventory(owner, context)),
                  "packageIndex": owner.package_index_name(context.version),
                  "lanes": sorted(bsd_candidate.native_bsd_release_lanes(context.version))}))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", script, str(validator), str(source / "tools"),
         version, apk_builder, apk_harness],
        check=False, capture_output=True, text=True, timeout=30,
    )
    if result.returncode:
        detail = result.stderr.strip().splitlines()
        raise RuntimeError(f"Stable inventory preflight failed: {detail[-1] if detail else 'no inventory returned'}")
    inventory = json.loads(result.stdout)
    workflow = RELEASE_BUILDER_LAUNCHES["bsd-packages"][0]
    producer = yaml.safe_load((validator / ".github/workflows" / workflow).read_bytes())
    release = yaml.safe_load((source / ".github/workflows/release.yml").read_bytes())
    check_stable_job_gate(release)
    check_bsd_artifact_bindings(producer, release, version, set(inventory["lanes"]))
    check_previous_stable_assets(source, version, set(inventory["assets"]) | {inventory["packageIndex"]})
    return inventory["assets"]


def check_freebsd_catalogs(validator: Path) -> list[dict]:
    """Keep the BSD workflow's Builder imports separate from the prepared-image Builder."""
    script = """
import json
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from check_release_preflight import builder_module
verifier = builder_module(Path(sys.argv[2]), "freebsd_arm64_diagnostic")
print(json.dumps([verifier.check_catalog(architecture=arch) for arch in ("x64", "arm64")]))
"""
    environment = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", script, str(ROOT / "tools"), str(validator)],
        check=True, stdout=subprocess.PIPE, text=True, env=environment,
    )
    return json.loads(result.stdout)


def check_linux_appstream(source: Path, builder: Path, version: str) -> None:
    """Validate the same AppStream tree as the native package before building it."""
    script = """
from pathlib import Path
import sys
sys.path.insert(0, sys.argv[1])
from emule_workspace.release import stage_linux_appstream
stage_linux_appstream(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
"""
    environment = {key: value for key, value in os.environ.items() if key not in {"GH_TOKEN", "GITHUB_TOKEN"}}
    with tempfile.TemporaryDirectory(prefix="emulebb-appstream-") as directory:
        subprocess.run(
            [sys.executable, "-I", "-B", "-c", script, str(builder), str(Path(directory) / "usr"), str(source), version],
            check=True, env=environment, timeout=30,
        )
        result = subprocess.run(
            ["appstreamcli", "validate-tree", "--no-net", directory],
            check=False, capture_output=True, text=True, env=environment, timeout=30,
        )
        if result.returncode:
            raise RuntimeError(f"Stable AppStream validation failed:\n{(result.stdout + result.stderr).strip()}")


def check_release_page(validator: Path, notes: Path, *, settings: dict[str, str]) -> dict[str, int]:
    """Run the publication renderer against the pinned validator's projected inventory."""
    if settings["channel"] in PUBLIC_RELEASE_CHANNELS:
        changelog = notes.with_name(f"RELEASE-{settings['version']}-CHANGELOG.md")
        if notes.is_symlink() or not notes.is_file() or notes.stat().st_size == 0:
            raise RuntimeError(f"Release page preflight requires nonempty notes: {notes.name}")
        if changelog.is_symlink() or not changelog.is_file() or changelog.stat().st_size == 0:
            raise RuntimeError(f"Release page preflight requires a nonempty changelog: {changelog.name}")
        if any(path.stat().st_size >= 2 * 1024 ** 3 for path in (notes, changelog)):
            raise RuntimeError("Release notes and changelog must each fit GitHub's under-2-GiB asset limit")
    script = """
import json
from pathlib import Path
import sys
sys.path[:0] = sys.argv[1:3]
from emule_workspace import release_candidate as owner
from release_publish import PUBLIC_RELEASE_CHANNELS, check_planned_release_pages

settings = json.loads(sys.argv[3])
version, channel = settings["version"], settings["channel"]
apk = owner.ApkSourceContext(settings["apkBuilder"], settings["apkHarness"]) if channel in {"nightly", "stable"} else None
context = owner.CandidateContext(version, channel, {"emulebbBuildTests": settings["harness"]},
    {"repository": settings["repository"], "runId": settings["runId"], "runAttempt": settings["runAttempt"]},
    platform_profile=settings["profile"], apk_sources=apk, apk_universal_api28=True)
notes = None if channel in PUBLIC_RELEASE_CHANNELS else Path(sys.argv[4]).read_text(encoding="utf-8")
print(json.dumps(check_planned_release_pages(owner, context,
    distributions=settings["distributions"] == "true", notes=notes)))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-B", "-c", script, str(validator), str(ROOT / "tools"), json.dumps(settings), str(notes)],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode:
        detail = result.stderr.strip().splitlines()
        raise RuntimeError(f"Release page preflight failed: {detail[-1] if detail else 'no rendered page'}")
    if result.stderr:
        print(result.stderr.strip(), file=sys.stderr)
    return json.loads(result.stdout)


def check_stable_apk_validator(apk_builder: str, validator: str) -> None:
    if apk_builder != validator:
        raise RuntimeError("Stable Android shell packages require the same pinned APK Builder and release validator")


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
    parser.add_argument("--apk-builder-repo", type=Path, required=True)
    parser.add_argument("--apk-builder-sha", required=True)
    parser.add_argument("--apk-harness-repo", type=Path, required=True)
    parser.add_argument("--apk-harness-sha", required=True)
    parser.add_argument("--validator-repo", type=Path, required=True)
    parser.add_argument("--validator-sha", required=True)
    parser.add_argument("--channel", choices=("beta", "candidate", "nightly", "stable"), default="candidate")
    args = parser.parse_args()
    if args.channel == "stable":
        check_stable_apk_validator(args.apk_builder_sha, args.validator_sha)
    source = checked_checkout(ROOT, args.source_sha, label="Release preflight control")
    verify_profile_guidance(source)
    builder = checked_checkout(args.builder_repo, args.builder_sha, label="Prepared image Builder")
    tooling = checked_checkout(args.tooling_repo, args.tooling_sha, label="Release OpenAPI Tooling")
    harness = checked_checkout(args.harness_repo, args.harness_sha, label="Release OpenAPI Harness")
    apk_builder = checked_checkout(args.apk_builder_repo, args.apk_builder_sha, label="Signed APK Builder")
    apk_harness = checked_checkout(args.apk_harness_repo, args.apk_harness_sha, label="Signed APK Harness")
    validator = checked_checkout(args.validator_repo, args.validator_sha, label="Package release validator")
    builder_main = None
    if os.environ.get("DISTRIBUTIONS") == "true" or os.environ.get("PORT_MODE") in {"full", "rehearsal"}:
        builder_main = check_canonical_builder_workflows(validator, args.validator_sha)
    page = None
    if docs := os.environ.get("RELEASE_DOCS"):
        version = os.environ["RELEASE_VERSION"]
        if not SEMVER_RE.fullmatch(version):
            raise RuntimeError("Release page preflight requires the exact release version")
        notes = Path(docs) / f"RELEASE-{version}-NOTES.md"
        page = check_release_page(validator, notes, settings={
            "version": version, "channel": args.channel, "profile": os.environ["PLATFORM_PROFILE"],
            "distributions": os.environ["DISTRIBUTIONS"], "harness": args.harness_sha,
            "apkBuilder": args.apk_builder_sha, "apkHarness": args.apk_harness_sha,
            "repository": os.environ["GITHUB_REPOSITORY"], "runId": os.environ["GITHUB_RUN_ID"],
            "runAttempt": os.environ["GITHUB_RUN_ATTEMPT"],
        })
    stable_names, freebsd_catalogs = [], []
    if args.channel == "stable":
        version = workspace_version(source)
        stable_names = check_stable_inventory(source, validator, version, args.apk_builder_sha, args.apk_harness_sha)
        check_linux_appstream(source, builder, version)
        freebsd_catalogs = check_freebsd_catalogs(validator)
    apk_schema = check_apk_schema(builder, producer=(apk_builder, args.apk_builder_sha),
                                 harness=(apk_harness, args.apk_harness_sha), validator=(validator, args.validator_sha))
    shell_builder, shell_sha = (apk_builder, args.apk_builder_sha) if args.channel == "stable" else (builder, args.builder_sha)
    shell_schema = check_android_shell_schema(shell_builder, validator)
    contract, openapi_sha256 = check_openapi_digest(source, tooling)
    check_openapi_routes(source, harness, contract)
    if args.channel == "stable":
        check_windows_profile_import_collection(source, harness, contract)
    check_apk_peer_profile(source, apk_harness, contract)
    attestation = check_prepared_builder(builder, args.builder_sha, args.prepared_image)
    if os.environ.get("REPORT_GNU_ADMISSION") == "true":
        mismatch = prepared_frontend_mismatch(source, builder)
        if mismatch:
            print(f"GNU package admission failed: {mismatch}", file=sys.stderr)
        with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
            output.write(f"gnu_admitted={'false' if mismatch else 'true'}\n")
    print(json.dumps({
        "sourceSha": args.source_sha, "toolingSha": args.tooling_sha, "harnessSha": args.harness_sha,
        "openapiSha256": openapi_sha256,
        "apkSchema": apk_schema, "apkBuilderSha": args.apk_builder_sha, "apkHarnessSha": args.apk_harness_sha,
        "androidShellSchema": shell_schema,
        "androidShellBuilderSha": shell_sha,
        "apkPeerProfileSeed": "passed",
        "validatorSha": args.validator_sha,
        "managedWorkflowBuilderMain": builder_main,
        "preparedImage": args.prepared_image, "preparedImageAttestation": attestation,
        "requiredStableAssets": stable_names,
        "linuxAppStream": "passed" if args.channel == "stable" else None,
        "freebsdCatalogs": freebsd_catalogs,
        "releasePage": page,
    }, sort_keys=True))


if __name__ == "__main__":
    main()

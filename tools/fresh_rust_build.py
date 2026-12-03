#!/usr/bin/env python3
"""Build fresh runnable emulebb-rust debug and release artifacts."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import runpy
import shutil
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEBUG_BINARIES = ("emulebb-rust", "emulebb-nat-diagnostic")
RELEASE_BINARIES = (
    "emulebb-rust",
    "emulebb-rust-diagnostics",
    "emulebb-nat-diagnostic",
)
STALE_RELEASE_STAGE_ARTIFACTS = (
    "emulebb-rust-ui.exe",
    "emulebb-rust-ui.pdb",
    "emulebb_rust_ui.pdb",
)
EXE_SUFFIX = ".exe" if os.name == "nt" else ""
SQLITE_RUNTIME_VERSION = re.compile(r"[1-9][0-9]{0,2}\.(?:0|[1-9][0-9]{0,2})\.(?:0|[1-9][0-9]{0,2})")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--webui-dist", type=Path, help="Stage this invocation's already-built WebUI bundle without rebuilding it."
    )
    parser.add_argument(
        "--stage-bin-dir",
        type=Path,
        help="External directory that receives fresh release executables.",
    )
    parser.add_argument(
        "--registered-stage", action="store_true", help="Build into this registered workstream's owned runtime bundle."
    )
    parser.add_argument(
        "--verify-stage", action="store_true", help="Verify this registered workstream's prebuilt bundle and emit its identity."
    )
    parser.add_argument(
        "--force-rebuild",
        action="store_true",
        help="Clean the configured Cargo target before building.",
    )
    args = parser.parse_args(argv)

    env = os.environ.copy()
    workspace_root = require_workspace_root_env(env)
    output_root = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    assert_outside_workspace(output_root, workspace_root, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    if args.verify_stage:
        if args.stage_bin_dir is not None or args.force_rebuild or args.webui_dist is not None:
            parser.error("stage verification accepts no build or destination options")
        print(json.dumps(runtime_stage_request("verify", env), sort_keys=True))
        return 0
    target_dir = require_target_dir(env)
    if args.stage_bin_dir is None and not args.registered_stage:
        parser.error("--stage-bin-dir is required for the default build stage")
    description = runtime_stage_request("prepare", env) if args.registered_stage else None
    expected_stage_bin_dir = (Path(description["stageRoot"]) / "bin" if description
                              else output_root / "tools" / "emulebb-rust" / "bin")
    requested_stage = args.stage_bin_dir or expected_stage_bin_dir
    stage_bin_dir = requested_stage.expanduser().resolve()
    if stage_bin_dir != expected_stage_bin_dir:
        if description:
            runtime_stage_request("discard", env, description)
        raise SystemExit(
            "--stage-bin-dir must be "
            f"{expected_stage_bin_dir}, got {stage_bin_dir}"
        )
    assert_outside_repo(stage_bin_dir, "--stage-bin-dir")

    if description:
        stage_bin_dir = Path(description["pendingRoot"]) / "bin"
    try:
        build_workspace(env, target_dir, stage_bin_dir, args)
        if description:
            result = runtime_stage_request("publish", env, description)
            print(f"published registered runtime bundle {result['binDir']}", flush=True)
    finally:
        if description:
            runtime_stage_request("discard", env, description)
    return 0


def runtime_stage_request(action: str, env: dict[str, str], description: dict | None = None) -> dict:
    """Call the registered Builder through the existing checked hook-owner bootstrap."""
    workspace = require_workspace_root_env(env)
    output = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    bootstrap = runpy.run_path(str(workspace / "repos/emulebb-tooling/helpers/git-local-checks.py"))
    child_env = bootstrap["validation_environment"]()
    owner, workstream = bootstrap["orchestration_owner"](workspace, output, ROOT, child_env)
    if workstream is None:
        raise RuntimeError("Registered runtime selection requires a managed Rust checkout")
    command = [sys.executable, "-B", "-m", "emule_workspace", "rust-runtime-stage", action,
               "--rust-repo", str(ROOT), "--workstream", workstream]
    completed = subprocess.run(command, cwd=owner, env=child_env, text=True, capture_output=True,
                               input=json.dumps(description) if description is not None else None)
    if completed.returncode:
        raise RuntimeError(f"Registered runtime stage {action} failed: {completed.stderr[-4096:].strip()}")
    if completed.stderr:
        print(completed.stderr, file=sys.stderr, end="")
    result = json.loads(completed.stdout)
    if not isinstance(result, dict):
        raise RuntimeError("Registered runtime owner returned an invalid description")
    return result


def build_workspace(env: dict[str, str], target_dir: Path, stage_bin_dir: Path, args: argparse.Namespace) -> None:
    """Keep fresh compilation and companion staging identical for either destination."""
    output_root = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    report_path = output_root / "reports" / "ci-environment" / "linked-runtime.json"
    report_path.unlink(missing_ok=True)
    if args.force_rebuild:
        clean_target_dir(env)
    remove_profile_outputs(stage_bin_dir, RELEASE_BINARIES)
    remove_stale_release_stage_artifacts(stage_bin_dir)

    run(["cargo", "build", "--workspace", "--locked"], env)
    debug_outputs = verify_profile_outputs(target_dir / "debug", DEBUG_BINARIES)

    run(["cargo", "build", "--release", "--workspace", "--locked"], env)
    run(
        [
            "cargo",
            "build",
            "--release",
            "-p",
            "emulebb-daemon",
            "--bin",
            "emulebb-rust-diagnostics",
            "--features",
            "packet-diagnostics",
            "--locked",
        ],
        env,
    )
    release_outputs = verify_profile_outputs(target_dir / "release", RELEASE_BINARIES)
    stage_release_outputs(release_outputs, stage_bin_dir)
    if args.webui_dist is None:
        stage_webui(stage_bin_dir / "webui")
    else:
        from build_webui import stage_dist
        stage_dist(args.webui_dist, stage_bin_dir / "webui", output_root)

    artifacts = [
        linked_runtime_artifact("debug", debug_outputs["emulebb-rust"], env),
        linked_runtime_artifact("release", release_outputs["emulebb-rust"], env),
        linked_runtime_artifact("release", release_outputs["emulebb-rust-diagnostics"], env),
    ]
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report = {"schema": "emulebb.rust.linked-runtime/1", "artifacts": artifacts}
    pending_report = report_path.with_suffix(".json.tmp")
    pending_report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    pending_report.replace(report_path)


def linked_runtime_artifact(profile: str, artifact: Path, env: dict[str, str]) -> dict[str, str]:
    """Bind the linked SQLite version observed in a native executable to its bytes."""
    with artifact.open("rb") as binary:
        digest = hashlib.file_digest(binary, "sha256").hexdigest()
    result = subprocess.run(
        [str(artifact), "build-info"], cwd=ROOT, env=env, capture_output=True, check=True, timeout=20,
    )
    if len(result.stdout) > 128:
        raise RuntimeError("SQLite build-info response exceeds the output limit")
    try:
        data = json.loads(result.stdout)
    except ValueError:
        raise RuntimeError("Invalid SQLite build-info response") from None
    if not isinstance(data, dict) or set(data) != {"sqliteRuntimeVersion"}:
        raise RuntimeError("Invalid SQLite build-info response")
    version = data["sqliteRuntimeVersion"]
    if not isinstance(version, str) or SQLITE_RUNTIME_VERSION.fullmatch(version) is None:
        raise RuntimeError("Invalid linked SQLite version")
    with artifact.open("rb") as binary:
        # WHY: The digest must describe the bytes that actually ran.
        if hashlib.file_digest(binary, "sha256").hexdigest() != digest:
            raise RuntimeError("Executable changed during SQLite build-info probe")
    return {"profile": profile, "artifact": artifact.name, "sha256": digest, "sqliteRuntimeVersion": version}


def require_target_dir(env: dict[str, str]) -> Path:
    workspace_root = require_workspace_root_env(env)
    output_root = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    target = require_path_env(env, "CARGO_TARGET_DIR")
    assert_outside_workspace(target, workspace_root, "CARGO_TARGET_DIR")
    expected_target = output_root / "builds" / "rust" / "target"
    if target != expected_target:
        raise SystemExit(
            "CARGO_TARGET_DIR must be "
            f"{expected_target}, got {target}"
        )
    return target


def require_path_env(env: dict[str, str], name: str) -> Path:
    value = env.get(name)
    if not value:
        raise SystemExit(f"{name} must be set; refusing to derive or override it")
    raw_path = Path(value).expanduser()
    if not raw_path.is_absolute():
        raise SystemExit(f"{name} must be an absolute path: {raw_path}")
    path = raw_path.resolve()
    assert_outside_repo(path, name)
    return path


def require_workspace_root_env(env: dict[str, str]) -> Path:
    name = "EMULEBB_WORKSPACE_ROOT"
    value = env.get(name)
    if not value:
        raise SystemExit(f"{name} must be set; refusing to derive or override it")
    raw_path = Path(value).expanduser()
    if not raw_path.is_absolute():
        raise SystemExit(f"{name} must be an absolute path: {raw_path}")
    path = raw_path.resolve()
    try:
        ROOT.resolve().relative_to(path)
    except ValueError as exc:
        raise SystemExit(f"{name} must contain this checkout: {path}") from exc
    return path


def assert_outside_repo(path: Path, label: str) -> None:
    resolved = path.expanduser().resolve()
    try:
        resolved.relative_to(ROOT)
    except ValueError:
        return
    raise SystemExit(f"{label} must be outside the source checkout: {resolved}")


def assert_outside_workspace(path: Path, workspace_root: Path, label: str) -> None:
    try:
        path.resolve().relative_to(workspace_root.resolve())
    except ValueError:
        return
    raise SystemExit(f"{label} must be outside EMULEBB_WORKSPACE_ROOT: {path.resolve()}")


def remove_profile_outputs(directory: Path, names: tuple[str, ...]) -> None:
    for name in names:
        for artifact in staged_artifact_names(name):
            (directory / artifact).unlink(missing_ok=True)


def remove_stale_release_stage_artifacts(directory: Path) -> None:
    for artifact in STALE_RELEASE_STAGE_ARTIFACTS:
        (directory / artifact).unlink(missing_ok=True)


def clean_target_dir(env: dict[str, str]) -> None:
    run(["cargo", "clean"], env)


def verify_profile_outputs(directory: Path, names: tuple[str, ...]) -> dict[str, Path]:
    outputs = {}
    for name in names:
        artifact = directory / executable_name(name)
        if not artifact.is_file():
            raise SystemExit(f"expected build artifact was not produced: {artifact}")
        outputs[name] = artifact
    return outputs


def stage_release_outputs(outputs: dict[str, Path], stage_bin_dir: Path) -> None:
    stage_bin_dir.mkdir(parents=True, exist_ok=True)
    for name, source in outputs.items():
        destination = stage_bin_dir / executable_name(name)
        shutil.copyfile(source, destination)
        os.utime(destination, None)
        print(f"staged {destination}", flush=True)
        pdb_source = release_pdb_path(source, name)
        if pdb_source is not None:
            for pdb_artifact in staged_pdb_names(name):
                pdb_destination = stage_bin_dir / pdb_artifact
                shutil.copyfile(pdb_source, pdb_destination)
                os.utime(pdb_destination, None)
                print(f"staged {pdb_destination}", flush=True)


def stage_webui(stage_dir: Path) -> None:
    run([sys.executable, "tools/build_webui.py", "--stage-dir", str(stage_dir)], os.environ.copy())


def executable_name(name: str) -> str:
    return f"{name}{EXE_SUFFIX}"


def pdb_name(name: str) -> str:
    return f"{name}.pdb"


def cargo_pdb_name(name: str) -> str:
    return f"{name.replace('-', '_')}.pdb"


def staged_artifact_names(name: str) -> tuple[str, ...]:
    return (executable_name(name), *staged_pdb_names(name))


def staged_pdb_names(name: str) -> tuple[str, ...]:
    names = (pdb_name(name), cargo_pdb_name(name))
    return tuple(dict.fromkeys(names))


def release_pdb_path(executable: Path, name: str) -> Path | None:
    candidates = (
        executable.with_suffix(".pdb"),
        executable.with_name(cargo_pdb_name(name)),
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def run(command: list[str], env: dict[str, str]) -> None:
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    raise SystemExit(main())

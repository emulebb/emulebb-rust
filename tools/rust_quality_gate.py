#!/usr/bin/env python3
"""Canonical Rust quality gates for emulebb-rust.

This script defines local and CI Rust validation. Tool and Python dependency
pins live in ci-toolchain.json and requirements-ci.txt. It invokes tools without
shell wrappers, so the same checks work on Windows, Linux, and macOS.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

sys.dont_write_bytecode = True


ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = json.loads((ROOT / "tools/ci-toolchain.json").read_text(encoding="utf-8"))

EGRESS_LABEL = "vpn leak-test (observed egress)"
EGRESS_SCENARIOS = (
    "tunnel_up_every_p2p_socket_is_bound_and_pinned_to_the_tunnel",
    "tunnel_down_opens_zero_p2p_sockets_but_control_plane_answers",
    "tunnel_pulled_mid_run_opens_no_new_p2p_socket",
)

STATIC_CHECKS = ("policy", "policy-tests", "fmt")
COMPILE_CHECKS = ("clippy", "diagnostics", "webui-test")
QUICK_CHECKS = ("environment",) + STATIC_CHECKS + COMPILE_CHECKS
TEST_CHECKS = ("build", "test-workspace", "test-vpn-leak")
GATES = {name: (name,) for name in (
    "fmt", "clippy", "diagnostics", "webui-test", "build", "test-workspace",
    "test-kad-swarm", "test-vpn-leak", "workflow-lint", "supply-chain", "rest-openapi", "environment", "release-docs",
)}
GATES.update({
    "policy": ("policy", "policy-tests"),
    "branch-check": ("policy", "policy-tests", "fmt"),
    "branch-ci": ("environment", "workflow-lint", "policy", "policy-tests", "fmt"),
    "quick": QUICK_CHECKS,
    "ci-quality": ("environment", "release-docs") + STATIC_CHECKS + ("webui-test",),
    "ci-docs": ("environment", "release-docs") + STATIC_CHECKS,
    # Hosted workspace tests build their own fixtures, so run them before staging.
    "ci-test": ("clippy", "diagnostics", "test-workspace", "build", "test-vpn-leak"),
    "ci": ("release-docs",) + QUICK_CHECKS + TEST_CHECKS,
    "pre-push": ("environment", "workflow-lint", "release-docs") + STATIC_CHECKS + ("supply-chain",) + COMPILE_CHECKS + TEST_CHECKS + ("rest-openapi",),
})
CI_JOBS = {
    "preflight": "clippy",
    "workflow-lint": "workflow-lint", "quality": "ci-quality", "build-linux": "ci-test",
    "build-test": "ci-test", "rest-openapi": "rest-openapi", "supply-chain": "supply-chain",
}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "gate",
        choices=sorted(GATES),
        help=(
            "quick=policy+fmt+clippy+diagnostics+webui-test; ci=quick+build+tests; "
            "ci-quality=environment+policy+fmt+webui-test; "
            "ci-test=clippy+diagnostics+full workspace tests+build+VPN leak test; "
            "test-kad-swarm=focused serialized Kad diagnostics"
        ),
    )
    parser.add_argument(
        "--describe", action="store_true", help="Print the resolved check commands as JSON without executing them."
    )
    parser.add_argument(
        "--force-rebuild",
        action="store_true",
        help="Clean the configured Cargo target before running build steps.",
    )
    parser.add_argument("--rest-harness-script", type=Path, help="Explicit workspace REST conformance script.")
    parser.add_argument("--rest-openapi-contract", type=Path, help="Explicit workspace OpenAPI contract.")
    parser.add_argument("--registered-stage", action="store_true", help="Use this registered workstream's verified runtime bundle.")
    args = parser.parse_args(argv)

    env = build_env()
    registered_stage = args.registered_stage
    commands = commands_for_gate(args.gate, env, force_rebuild=args.force_rebuild,
                                 rest_harness_script=args.rest_harness_script,
                                 rest_openapi_contract=args.rest_openapi_contract,
                                 registered_stage=registered_stage)
    if args.describe:
        print(json.dumps([{"label": label, "command": command} for label, command in commands], indent=2))
        return 0
    execute_gate(args.gate, commands, env)
    return 0


def execute_gate(gate: str, commands: list[tuple[str, list[str]]], env: dict[str, str]) -> Path:
    """Retain per-check timings and failures without reusing prior pass results."""
    output = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    # Match Builder's Rust unit run layout. Tests may create sibling locks and
    # keep SQLite handles open until Cargo exits, so cleanup belongs here.
    output.mkdir(parents=True, exist_ok=True)
    parent = output
    for part in ("tmp", "rust-unit"):
        parent = parent / part
        parent.mkdir(exist_ok=True)
        _direct_directory(parent)
    scratch = parent / uuid4().hex
    scratch.mkdir()
    identity = _direct_directory(scratch)
    marker = scratch / ".run.json"
    receipt = {"producer": "rust-quality-gate", "pid": os.getpid(), "status": "running"}
    with marker.open("x", encoding="utf-8") as stream:
        json.dump(receipt, stream)
        owner = os.fstat(stream.fileno())
    child = env.copy()
    for key in ("EMULEBB_RUST_TEST_SCRATCH", "TEMP", "TMP", "TMPDIR"):
        child[key] = str(scratch)
    child["PYTHONDONTWRITEBYTECODE"] = "1"
    child["PYTHONPYCACHEPREFIX"] = str(scratch / "pycache")
    try:
        report = _run_checks(gate, commands, child, output, scratch)
    except BaseException:
        # Preserve failed fixtures for Builder's retention period. A stale
        # running marker can be mistaken for a new process reusing this PID.
        try:
            _mark_failed(scratch, identity, marker, owner, receipt)
        except (OSError, ValueError, RuntimeError) as error:
            print(f"Left unverified Rust gate marker unchanged: {error}", file=sys.stderr)
        print(f"Retained failed Rust gate scratch: {scratch}", flush=True)
        raise
    if not os.path.samestat(identity, _direct_directory(scratch)):
        raise RuntimeError(f"Replaced Rust gate scratch: {scratch}")
    if _held(scratch) or any(os.path.lexists(path / ".retain") for path in (parent, parent.parent, output)):
        print(f"Retained held Rust gate scratch: {scratch}", flush=True)
        return report
    if (marker.is_symlink() or marker.stat().st_nlink != 1
            or json.loads(marker.read_text(encoding="utf-8")) != receipt):
        raise RuntimeError(f"Changed Rust gate receipt: {marker}")
    if not os.path.samestat(identity, _direct_directory(scratch)):
        raise RuntimeError(f"Replaced Rust gate scratch: {scratch}")
    shutil.rmtree(scratch)
    return report


def _mark_failed(scratch: Path, identity: os.stat_result, marker: Path,
                 owner: os.stat_result, receipt: dict) -> None:
    if not os.path.samestat(identity, _direct_directory(scratch)) or not os.path.samestat(owner, marker.lstat()):
        raise RuntimeError(f"Replaced Rust gate owner: {marker}")
    with marker.open("r+", encoding="utf-8") as stream:
        actual = os.fstat(stream.fileno())
        if (not os.path.samestat(owner, actual) or actual.st_nlink != 1
                or json.load(stream) != receipt):
            raise RuntimeError(f"Changed Rust gate receipt: {marker}")
        stream.seek(0)
        json.dump({**receipt, "status": "failed"}, stream)
        stream.truncate()


def _held(scratch: Path) -> bool:
    pending = [scratch]
    while pending:
        with os.scandir(pending.pop()) as children:
            for child in children:
                if child.name.lower() == ".retain":
                    return True
                info = child.stat(follow_symlinks=False)
                if stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    pending.append(child.path)
    return False


def _direct_directory(path: Path) -> os.stat_result:
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or path.resolve(strict=True) != path
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise RuntimeError(f"Redirected Rust gate directory: {path}")
    return info


def _run_checks(gate, commands, env, output, scratch):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid4().hex[:8]
    directory = output / "reports" / "rust-quality-gate" / run_id
    directory.mkdir(parents=True)
    path = directory / "results.json"
    report = {"gate": gate, "started_at": datetime.now(timezone.utc).isoformat(), "status": "running",
              "scratch": scratch.relative_to(output).as_posix(), "checks": []}
    for label, command in commands:
        started = perf_counter()
        check = {"label": label, "command": command, "status": "failed"}
        try:
            result = run_step(label, command, env)
            if label == EGRESS_LABEL:
                verify_egress(result, check, env)
            check["status"] = "passed"
        except BaseException as exc:
            check["error"] = str(exc)
            raise
        finally:
            check["elapsed_seconds"] = round(perf_counter() - started, 3)
            report["checks"].append(check)
            report["status"] = "failed" if check["status"] == "failed" else "passed" if len(report["checks"]) == len(commands) else "running"
            report["elapsed_seconds"] = round(sum(item["elapsed_seconds"] for item in report["checks"]), 3)
            path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
            print(f"{check['status']}: {label} ({check['elapsed_seconds']:.3f}s); report: {path}", flush=True)
    return path


def build_env() -> dict[str, str]:
    env = os.environ.copy()
    workspace_root = require_workspace_root_env(env)
    output_root = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    target = require_path_env(env, "CARGO_TARGET_DIR")
    assert_outside_workspace(output_root, workspace_root, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    assert_outside_workspace(target, workspace_root, "CARGO_TARGET_DIR")
    expected_target = output_root / "builds" / "rust" / "target"
    if target != expected_target:
        raise SystemExit(
            "CARGO_TARGET_DIR must be "
            f"{expected_target}, got {target}"
        )
    return env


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


def commands_for_gate(
    gate: str,
    env: dict[str, str] | None = None,
    *,
    force_rebuild: bool = False,
    rest_harness_script: Path | None = None,
    rest_openapi_contract: Path | None = None,
    registered_stage: bool = False,
) -> list[tuple[str, list[str]]]:
    if env is None:
        env = os.environ.copy()
    factories = {
        "policy": policy_step, "policy-tests": policy_tests_step, "fmt": fmt_step,
        "clippy": clippy_step, "diagnostics": diagnostics_step, "webui-test": webui_test_step,
        "build": lambda: build_step(env, force_rebuild=force_rebuild, registered_stage=registered_stage),
        "test-workspace": test_workspace_step, "test-kad-swarm": test_kad_swarm_step,
        "test-vpn-leak": test_vpn_leak_step, "workflow-lint": workflow_lint_step,
        "supply-chain": supply_chain_step,
        "rest-openapi": lambda: rest_openapi_step(env, harness_script=rest_harness_script,
                                                 openapi_contract=rest_openapi_contract,
                                                 registered_stage=registered_stage),
        "release-docs": lambda: release_documents_step(env),
        "environment": lambda: ("CI toolchain and input provenance", [sys.executable, "tools/ci_environment.py",
                                *(["--scope", "quality"] if gate in {"ci-quality", "ci-docs"} else [])]),
    }
    result = []
    seen = set()
    for name in GATES[gate]:
        if name == "build" and "webui-test" in seen:
            from webui_workspace import webui_dist_path
            result.append(build_step(env, force_rebuild=force_rebuild, webui_dist=webui_dist_path("webui-test", env),
                                     registered_stage=registered_stage))
        else:
            result.append(factories[name]())
        seen.add(name)
    return result


def workflow_lint_step() -> tuple[str, list[str]]:
    """Use the same immutable actionlint revision on every execution surface."""
    return ("GitHub Actions workflow lint", ["go", "run", f"github.com/rhysd/actionlint/cmd/actionlint@{TOOLCHAIN['actionlint']}"])


def release_documents_step(env: dict[str, str]) -> tuple[str, list[str]]:
    """Fail on missing release history locally before compilation or upload."""
    workspace = require_workspace_root_env(env)
    output = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    assert_outside_workspace(output, workspace, "release document output")
    return ("release document preflight", [sys.executable, "-B", "tools/nightly_release.py", "release-preflight",
                                           "--output-dir", str(output / "reports/release-docs" / uuid4().hex)])


def supply_chain_step() -> tuple[str, list[str]]:
    """Keep advisory, license, and source checks identical locally and remotely."""
    return ("cargo-deny", ["cargo", "deny", "check", "advisories", "licenses", "sources"])


def rest_openapi_step(env: dict[str, str], *, harness_script: Path | None = None,
                      openapi_contract: Path | None = None,
                      registered_stage: bool = False) -> tuple[str, list[str]]:
    """Delegate loopback conformance to the persisted shared harness."""
    root = require_workspace_root_env(env)
    script = harness_script or root / "repos" / "emulebb-build-tests" / "scripts" / "rust-rest-openapi-ci.py"
    command = [sys.executable, str(script)]
    if registered_stage or harness_script is not None or openapi_contract is not None:
        for selected in (script, ROOT, openapi_contract):
            if selected is not None and (not selected.exists() or not any(
                    selected.resolve().is_relative_to(root / boundary) for boundary in ("repos", "workspaces"))):
                raise RuntimeError("Explicit REST sources must exist inside workspace source boundaries")
        command.extend(["--rust-repo", str(ROOT)])
        if openapi_contract is not None:
            command.extend(["--openapi-contract", str(openapi_contract)])
    if registered_stage:
        command.append("--registered-stage")
    return ("live REST/OpenAPI conformance", command)


def policy_step() -> tuple[str, list[str]]:
    return ("Rust client policy", [sys.executable, "tools/check_rust_client_policy.py"])


def policy_tests_step() -> tuple[str, list[str]]:
    return (
        "Rust client policy tests",
        [
            sys.executable,
            "-B",
            "-m",
            "unittest",
            "discover",
            "-s",
            "tools/tests",
            "-p",
            "test_*.py",
        ],
    )


def fmt_step() -> tuple[str, list[str]]:
    return ("rustfmt check", ["cargo", "fmt", "--all", "--check"])


def clippy_step() -> tuple[str, list[str]]:
    return (
        "clippy",
        ["cargo", "clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"],
    )


def diagnostics_step() -> tuple[str, list[str]]:
    return (
        "packet diagnostics binary",
        [
            "cargo",
            "check",
            "-p",
            "emulebb-daemon",
            # The binary alone misses diagnostics-only protocol tests. Keep
            # their helper interfaces checked on each selected target.
            "-p",
            "emulebb-ed2k",
            "-p",
            "emulebb-core",
            "-p",
            "emulebb-rest",
            "-p",
            "emulebb-kad-net",
            "-p",
            "emulebb-kad-dht",
            "-p",
            "emulebb-diagnostics",
            "--tests",
            "--bin",
            "emulebb-rust-diagnostics",
            "--features",
            "packet-diagnostics",
            "--locked",
        ],
    )


def webui_test_step() -> tuple[str, list[str]]:
    return ("WebUI SPA tests", [sys.executable, "tools/test_webui.py"])


def build_step(env: dict[str, str], *, force_rebuild: bool = False, webui_dist: Path | None = None,
               registered_stage: bool = False) -> tuple[str, list[str]]:
    command = [
        sys.executable,
        "tools/fresh_rust_build.py",
    ]
    if registered_stage:
        command.append("--registered-stage")
    else:
        command.extend(["--stage-bin-dir", str(release_stage_bin_dir(env))])
    if force_rebuild:
        command.append("--force-rebuild")
    if webui_dist is not None:
        command.extend(["--webui-dist", str(webui_dist)])
    return (
        "fresh debug/release workspace builds",
        command,
    )


def release_stage_bin_dir(env: dict[str, str]) -> Path:
    workspace_root = require_workspace_root_env(env)
    output_root = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    stage_dir = output_root / "tools" / "emulebb-rust" / "bin"
    assert_outside_repo(stage_dir, "release staging directory")
    assert_outside_workspace(stage_dir, workspace_root, "release staging directory")
    return stage_dir


def test_workspace_step() -> tuple[str, list[str]]:
    return (
        "workspace tests",
        # Collect failures across crates without weakening the final exit status.
        ["cargo", "test", "--workspace", "--locked", "--no-fail-fast"],
    )


def test_kad_swarm_step() -> tuple[str, list[str]]:
    return (
        "focused kad_swarm tests",
        [
            "cargo",
            "test",
            "-p",
            "emulebb-core",
            "--test",
            "kad_swarm",
            "--locked",
            "--",
            "--test-threads=1",
        ],
    )


def test_vpn_leak_step() -> tuple[str, list[str]]:
    # RUST-FEAT-005 dynamic leak gate (release-blocking): observed-egress test
    # under the egress-audit feature. Serial: the 3 scenarios share the global
    # egress recorder. The feature is test-only and must never reach a release
    # build (enforced by check_rust_client_policy.py).
    return (
        EGRESS_LABEL,
        [
            "cargo",
            "test",
            "-p",
            "emulebb-core",
            "--features",
            "egress-audit",
            "--test",
            "vpn_leak_egress",
            "--locked",
            "--",
            "--test-threads=1",
            "--format=pretty",
            "--color=never",
        ],
    )


def verify_egress(result: subprocess.CompletedProcess, check: dict, env: dict[str, str]) -> None:
    """Require one successful libtest execution per mandatory observed-egress scenario."""
    from ci_environment import input_state

    source = input_state(ROOT, env.get("GITHUB_SHA", ""))
    outcomes = {name: [] for name in EGRESS_SCENARIOS}
    summaries = []
    for line in result.stdout.splitlines():
        if line.startswith("test result:"):
            summaries.append(line)
        case = re.fullmatch(r"test (\w+) \.\.\. (.*)", line)
        if case and case[1] in outcomes:
            outcomes[case[1]].append(case[2] if case[2] in {"ok", "FAILED"} else
                                     "ignored" if case[2].partition(",")[0] == "ignored" else "unknown")

    # WHY: libtest exits successfully with zero or ignored tests. Accept only
    # complete, serial output from this suite, without counting workspace tests.
    summary = re.match(r"test result: ok\. (\d+) passed; 0 failed;", summaries[0]) if len(summaries) == 1 else None
    complete = summary is not None and int(summary[1]) >= len(outcomes)
    check["egress"] = {
        "revision": source["observed"], "dirty": source["dirty"],
        "platform": sys.platform, "architecture": platform.machine(),
        "returncode": result.returncode, "complete": complete, "scenarios": outcomes,
    }
    invalid = {name: values or ["missing"] for name, values in outcomes.items() if values != ["ok"]}
    if result.returncode or not complete or invalid:
        raise RuntimeError(
            f"vpn_leak_egress failed (exit {result.returncode}, complete={complete}), "
            f"expected exactly one ok per required scenario, discrepancies={invalid}"
        )


def run_step(label: str, command: list[str], env: dict[str, str]) -> subprocess.CompletedProcess:
    from ci_environment import prepare_command
    print(f"==> {label}", flush=True)
    command = prepare_command(command, env)
    print("+ " + " ".join(command), flush=True)
    if label == EGRESS_LABEL:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE,
                                encoding="utf-8", errors="replace", check=False)
        print(result.stdout, end="", flush=True)
        return result
    return subprocess.run(command, cwd=ROOT, env=env, check=True)


if __name__ == "__main__":
    raise SystemExit(main())

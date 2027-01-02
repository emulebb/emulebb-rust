#!/usr/bin/env python3
"""Prepare isolated emulebb-rust WebUI workspaces below the output root."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Mapping


ROOT = Path(__file__).resolve().parents[1]
WEBUI_ROOT = ROOT / "webui"
SETTINGS_FIXTURE = Path("crates/emulebb-settings/tests/fixtures/default-settings.json")
GENERATED_DIRECTORY_NAMES = (
    "coverage",
    "dist",
    "node_modules",
    "playwright-report",
    "test-results",
)


@dataclass(frozen=True)
class WebUiWorkspace:
    """One staged WebUI source tree and its external build environment."""

    source: Path
    dist: Path
    env: dict[str, str]
    output_root: Path

    @contextmanager
    def run_environment(self):
        """Keep transient browser and npm files inside this external stage."""
        with tempfile.TemporaryDirectory(prefix="run-", dir=self.source.parent) as scratch:
            env = dict(self.env, TEMP=scratch, TMP=scratch, TMPDIR=scratch)
            yield replace(self, env=env)


def install_webui_dependencies(npm: str, workspace: WebUiWorkspace) -> None:
    """Verify the locked TypeScript launcher after npm's optional install."""
    install = [npm, "ci", "--ignore-scripts", "--include=optional"]
    probe = ["node", "node_modules/typescript/lib/tsc.js", "--version"]

    def install_and_probe(args: list[str]) -> subprocess.CompletedProcess[str]:
        print("+ " + " ".join(args), flush=True)
        subprocess.run(args, cwd=workspace.source, env=workspace.env, check=True)
        return subprocess.run(probe, cwd=workspace.source, env=workspace.env,
                              text=True, capture_output=True, errors="replace")

    result = install_and_probe(install)
    if result.returncode and re.search(
        r"(?m)^Error: Unable to resolve @typescript/typescript-[a-z0-9-]+\.", result.stderr
    ):
        print("npm omitted the locked TypeScript platform package; retrying with a fresh cache",
              file=sys.stderr, flush=True)
        cache = require_output_path(Path(workspace.env["NPM_CONFIG_CACHE"]),
                                    workspace.output_root, "npm cache")
        with tempfile.TemporaryDirectory(prefix="locked-install-", dir=cache) as fresh:
            result = install_and_probe([*install, "--cache", fresh])
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    result.check_returncode()
    print(result.stdout, end="", flush=True)


def npm_child_environment(env: Mapping[str, str]) -> dict[str, str]:
    """Copy child inputs without inheriting the outer npm exec command."""
    # WHY: npm exec --call exports npm_config_call; npm rejects a nested exec
    # with positional arguments while that outer command remains configured.
    # Preserve operator/auth/cache inputs and never mutate the parent mapping.
    return {name: value for name, value in env.items() if name.casefold() != "npm_config_call"}


def prepare_webui_workspace(name: str, env: Mapping[str, str] | None = None) -> WebUiWorkspace:
    """Copy WebUI sources into a clean work area below the configured output root."""

    process_env = npm_child_environment(os.environ if env is None else env)
    workspace_root = require_path_env(process_env, "EMULEBB_WORKSPACE_ROOT")
    output_root = require_path_env(process_env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    assert_contains_checkout(workspace_root)
    assert_outside_workspace(output_root, workspace_root, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    return _stage_webui_workspace(name, output_root, process_env)


def prepare_webui_workspace_at(
    name: str, output_root: Path, env: Mapping[str, str] | None = None,
) -> WebUiWorkspace:
    """Stage the same WebUI source for a build with an explicit external output root."""
    process_env = npm_child_environment(os.environ if env is None else env)
    output_root = output_root.resolve()
    assert_paths_do_not_overlap(output_root, (ROOT,), "WebUI output root")
    if process_env.get("EMULEBB_WORKSPACE_ROOT"):
        workspace_root = require_path_env(process_env, "EMULEBB_WORKSPACE_ROOT")
        assert_paths_do_not_overlap(output_root, (workspace_root,), "WebUI output root")
    return _stage_webui_workspace(name, output_root, process_env)


def _stage_webui_workspace(name: str, output_root: Path, process_env: dict[str, str]) -> WebUiWorkspace:
    parent = output_root / "builds" / "rust"
    source_root = parent / f"{name}-source"
    source = source_root / "webui"
    dist = require_output_path(parent / f"{name}-dist", output_root, "WebUI dist")
    require_output_path(source_root, output_root, "WebUI source")
    remove_directory(source_root)
    remove_directory(dist)
    parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(
        WEBUI_ROOT,
        source,
        ignore=shutil.ignore_patterns(*GENERATED_DIRECTORY_NAMES),
    )
    fixture = source_root / SETTINGS_FIXTURE
    fixture.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / SETTINGS_FIXTURE, fixture)

    npm_cache = output_root / "cache" / "npm"
    playwright_browsers = output_root / "cache" / "ms-playwright"
    pycache = output_root / "cache" / "pycache"
    npm_cache.mkdir(parents=True, exist_ok=True)
    playwright_browsers.mkdir(parents=True, exist_ok=True)
    pycache.mkdir(parents=True, exist_ok=True)
    process_env["NPM_CONFIG_CACHE"] = str(npm_cache)
    process_env["PLAYWRIGHT_BROWSERS_PATH"] = str(playwright_browsers)
    process_env["PYTHONPYCACHEPREFIX"] = str(pycache)
    return WebUiWorkspace(source=source, dist=dist, env=process_env, output_root=output_root)


def webui_dist_path(name: str, env: Mapping[str, str]) -> Path:
    """Resolve a build output without preparing or clearing a prior producer."""
    output = require_path_env(env, "EMULEBB_WORKSPACE_OUTPUT_ROOT")
    return require_output_path(output / "builds" / "rust" / f"{name}-dist", output, "WebUI dist")


def require_output_path(path: Path, output_root: Path, label: str) -> Path:
    """Return an absolute path only when it stays below the output root."""

    resolved = path.expanduser().resolve()
    try:
        relative = resolved.relative_to(output_root.resolve())
    except ValueError as exc:
        raise SystemExit(f"{label} must be below EMULEBB_WORKSPACE_OUTPUT_ROOT: {resolved}") from exc
    if not relative.parts:
        raise SystemExit(f"{label} must not be EMULEBB_WORKSPACE_OUTPUT_ROOT itself: {resolved}")
    return resolved


def assert_paths_do_not_overlap(path: Path, reserved_paths: tuple[Path, ...], label: str) -> None:
    """Reject a destination that contains or is contained by a working path."""

    resolved = path.resolve()
    for reserved_path in reserved_paths:
        reserved = reserved_path.resolve()
        if resolved == reserved or resolved in reserved.parents or reserved in resolved.parents:
            raise SystemExit(f"{label} overlaps WebUI working path: {resolved}")


def require_path_env(env: Mapping[str, str], name: str) -> Path:
    value = env.get(name)
    if not value:
        raise SystemExit(f"{name} must be set; refusing to derive or override it")
    raw_path = Path(value).expanduser()
    if not raw_path.is_absolute():
        raise SystemExit(f"{name} must be an absolute path: {raw_path}")
    return raw_path.resolve()


def assert_contains_checkout(workspace_root: Path) -> None:
    try:
        ROOT.resolve().relative_to(workspace_root.resolve())
    except ValueError as exc:
        raise SystemExit(f"EMULEBB_WORKSPACE_ROOT must contain this checkout: {workspace_root}") from exc


def assert_outside_workspace(path: Path, workspace_root: Path, label: str) -> None:
    try:
        path.resolve().relative_to(workspace_root.resolve())
    except ValueError:
        return
    raise SystemExit(f"{label} must be outside EMULEBB_WORKSPACE_ROOT: {path.resolve()}")


def remove_directory(path: Path) -> None:
    if path.is_dir():
        shutil.rmtree(path)
    elif path.exists():
        raise SystemExit(f"expected a directory path, got: {path}")

#!/usr/bin/env python3
"""Run the emulebb-rust browser WebUI test lane."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

# Disable checkout bytecode before importing the adjacent helper.
sys.dont_write_bytecode = True

from webui_workspace import WebUiWorkspace, install_webui_dependencies, prepare_webui_workspace  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--typecheck-only", action="store_true",
                       help="Run locked installation and TypeScript checks without tests, browsers or a build.")
    scope.add_argument("--unit-only", action="store_true",
                       help="Run locked TypeScript and WebUI unit checks without installing browsers or building assets.")
    parser.add_argument("--install-system-deps", action="store_true",
                        help="Install Linux browser dependencies as a separate CI step.")
    args = parser.parse_args(argv)
    if args.typecheck_only or args.unit_only:
        from ci_environment import prepare_command
        prepare_command([sys.executable, str(Path(__file__))], dict(os.environ))
    npm = npm_command()
    # WHY: the early type check must not clear or reuse the full test lane's
    # staged sources/dist; both keep the same locked installation contract.
    workspace_name = "webui-test"
    if args.typecheck_only:
        workspace_name = "webui-typecheck"
    elif args.unit_only:
        workspace_name = "webui-unit"
    with prepare_webui_workspace(workspace_name).run_environment() as workspace:
        return run_checks(npm, workspace, args)


def run_checks(npm: str, workspace: WebUiWorkspace, args: argparse.Namespace) -> int:
    install_webui_dependencies(npm, workspace)
    if args.install_system_deps:
        run([npm, "exec", "--", "playwright", "install-deps", "chromium", "webkit"], workspace)
        return 0
    if args.typecheck_only or args.unit_only:
        run([npm, "run", "typecheck"], workspace)
    if args.typecheck_only:
        return 0
    run([npm, "run", "test:unit"], workspace)
    if args.unit_only:
        return 0
    # WHY: Linux WebKit needs native libraries absent from the hosted base image;
    # Windows browser installation does not need the media-feature-pack path.
    dependencies = ["--with-deps"] if sys.platform == "linux" and os.environ.get("EMULEBB_WEBUI_SYSTEM_DEPS_READY") != "1" else []
    run([npm, "exec", "--", "playwright", "install", *dependencies, "chromium", "webkit"], workspace)
    run([npm, "run", "test:e2e"], workspace)
    run(
        [npm, "run", "build", "--", "--outDir", str(workspace.dist), "--emptyOutDir"],
        workspace,
    )
    return 0


def npm_command() -> str:
    npm = shutil.which("npm")
    if npm is None:
        raise SystemExit("npm is required to test webui")
    return npm


def run(command: list[str], workspace: WebUiWorkspace) -> None:
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=workspace.source, env=workspace.env, check=True)


if __name__ == "__main__":
    raise SystemExit(main())

"""Bind the REST inventory and profile fixtures to the exact CI inputs."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys

from check_release_preflight import check_openapi_digest, check_openapi_routes, check_windows_profile_import_collection
from release_publish import ROOT, checked_checkout
from rest_ci_replay import source_inputs


def write_checkout_pins(source: Path, output: Path) -> None:
    """Export the two validated checkout revisions from the Rust manifest."""
    pins = source_inputs(source)
    with output.open("a", encoding="utf-8") as stream:
        print(f"harness_sha={pins['harnessSha']}", file=stream)
        print(f"tooling_sha={pins['toolingSha']}", file=stream)


def check_pinned_contract(source: Path, harness: Path, tooling: Path) -> None:
    """Check immutable Git roots and exact contract bytes before loading Harness code."""
    pins = source_inputs(source)
    harness = checked_checkout(harness, pins["harnessSha"], label="REST Harness")
    tooling = checked_checkout(tooling, pins["toolingSha"], label="REST Tooling")
    contract, digest = check_openapi_digest(source, tooling)
    print(
        f"Checking REST metadata against OpenAPI {digest} "
        f"(Tooling {pins['toolingSha']}, Harness {pins['harnessSha']}).",
        flush=True,
    )
    check_openapi_routes(source, harness, contract)
    # These same pins supply the Windows import suite. Reject stale fixtures before compiling.
    check_windows_profile_import_collection(source, harness, contract)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("pins")
    check = modes.add_parser("check")
    check.add_argument("--harness", type=Path, required=True)
    check.add_argument("--tooling", type=Path, required=True)
    args = parser.parse_args()
    try:
        source = checked_checkout(ROOT, os.environ["GITHUB_SHA"], label="REST Rust source")
        if args.mode == "pins":
            write_checkout_pins(source, Path(os.environ["GITHUB_OUTPUT"]))
        else:
            check_pinned_contract(source, args.harness, args.tooling)
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        print(f"REST and profile contract preflight: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

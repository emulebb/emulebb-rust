"""Apply the Rust branch lockfile checks to Builder's selected paths."""
import argparse
import json
from pathlib import Path
import subprocess

from branch_cargo_lock_scope import lock_scope


def check_locks(paths: list[str]) -> None:
    if not isinstance(paths, list) or not all(isinstance(path, str) and path for path in paths):
        raise ValueError("Expected a JSON list of changed repository paths")
    workspace, fuzz = lock_scope(paths)
    print(f"Locked Cargo resolution selected: workspace={workspace}, fuzz={fuzz}", flush=True)
    options = ["--locked", "--format-version", "1", "--filter-platform", "x86_64-unknown-linux-gnu"]
    # WHY: --no-deps does not check whether path dependencies left a lockfile stale.
    if workspace:
        subprocess.run(["cargo", "metadata", *options], stdout=subprocess.DEVNULL, check=True)
    if fuzz:
        subprocess.run(["cargo", "metadata", "--manifest-path", "fuzz/Cargo.toml", *options],
                       stdout=subprocess.DEVNULL, check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paths-file", required=True, type=Path)
    args = parser.parse_args()
    check_locks(json.loads(args.paths_file.read_text(encoding="utf-8")))

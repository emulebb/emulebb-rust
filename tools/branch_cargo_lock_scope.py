"""Select early locked Cargo checks using the complete development branch push."""

import os
from pathlib import Path, PurePosixPath
import re
import subprocess


def lock_scope(changes: list[str]) -> tuple[bool, bool]:
    """Return whether the root and standalone fuzz resolutions may have changed."""
    shared = any(
        (path.name == "Cargo.toml" and path.parts[0] != "fuzz")
        or path.as_posix() in {
            "rust-toolchain", "rust-toolchain.toml", ".github/workflows/branch-check.yml",
            "tools/branch_cargo_lock_scope.py",
        }
        or (path.parent.name == ".cargo" and path.name in {"config", "config.toml"})
        for path in map(PurePosixPath, changes)
    )
    return shared or "Cargo.lock" in changes, shared or any(
        name in changes for name in ("fuzz/Cargo.toml", "fuzz/Cargo.lock")
    )


def pushed_changes(before: str, after: str) -> list[str] | None:
    """Read Git's complete push range, allowing a shallow checkout of the tip."""
    if not re.fullmatch(r"[0-9a-f]{40}", after):
        raise ValueError("Expected a full checked-out source SHA")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if head != after:
        raise ValueError("Branch lock checks must use the exact pushed source")
    if not re.fullmatch(r"[0-9a-f]{40}", before) or before == "0" * 40:
        return None
    if subprocess.run(["git", "cat-file", "-e", f"{before}^{{commit}}"], capture_output=True).returncode:
        # A multi-commit push may put its base outside the shallow checkout.
        subprocess.run(["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", before], check=False)
    result = subprocess.run(
        ["git", "diff", "--name-only", "-z", "--no-renames", before, after, "--"], capture_output=True,
    )
    if result.returncode:
        return None
    return result.stdout.decode("utf-8", errors="surrogateescape").split("\0")[:-1]


def main() -> None:
    changes = pushed_changes(os.environ.get("BEFORE_SHA", ""), os.environ["GITHUB_SHA"])
    # Initial pushes or unavailable bases run both checks rather than silently skipping admission.
    workspace, fuzz = (True, True) if changes is None else lock_scope(changes)
    print(f"Locked Cargo resolution selected: workspace={workspace}, fuzz={fuzz}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write(f"workspace={str(workspace).lower()}\nfuzz={str(fuzz).lower()}\n")


if __name__ == "__main__":
    main()

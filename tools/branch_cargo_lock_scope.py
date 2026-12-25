"""Select early locked Cargo checks using the complete development branch push."""

import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from typing import NamedTuple


class Change(NamedTuple):
    path: str
    old_mode: str
    new_mode: str
    status: str


def lock_scope(changes: list[str]) -> tuple[bool, bool]:
    """Return whether the root and standalone fuzz resolutions may have changed."""
    shared = any(
        (path.name == "Cargo.toml" and path.parts[0] != "fuzz")
        or path.as_posix() in {
            "rust-toolchain", "rust-toolchain.toml", ".github/workflows/branch-check.yml",
            "tools/branch_cargo_lock_scope.py", "tools/check_local_cargo_locks.py",
        }
        or (path.parent.name == ".cargo" and path.name in {"config", "config.toml"})
        for path in map(PurePosixPath, changes)
    )
    return shared or "Cargo.lock" in changes, shared or any(
        name in changes for name in ("fuzz/Cargo.toml", "fuzz/Cargo.lock")
    )


def parse_push_diff(raw: bytes) -> list[Change] | None:
    """Read the complete NUL-delimited Git change set, including file modes."""
    records = raw.split(b"\0")
    if records[-1] or len(records) % 2 != 1:
        return None
    changes = []
    for index in range(0, len(records) - 1, 2):
        header = re.fullmatch(
            rb":([0-7]{6}) ([0-7]{6}) [0-9a-f]{40} [0-9a-f]{40} ([A-Z])",
            records[index],
        )
        path = records[index + 1].decode("utf-8", errors="surrogateescape")
        if header is None or not path:
            return None
        old_mode, new_mode, status = (part.decode("ascii") for part in header.groups())
        changes.append(Change(path, old_mode, new_mode, status))
    return changes


def is_fuzz_lock_only(changes: list[Change] | None) -> bool:
    """Select only a modified, existing regular fuzz lockfile."""
    return changes == [Change("fuzz/Cargo.lock", "100644", "100644", "M")]


def pushed_changes(before: str, after: str) -> list[Change] | None:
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
        ["git", "diff", "--raw", "-z", "--no-renames", "--no-abbrev", "--no-ext-diff", "--no-textconv",
         before, after, "--"], capture_output=True,
    )
    if result.returncode:
        return None
    return parse_push_diff(result.stdout)


def main() -> None:
    changes = pushed_changes(os.environ.get("BEFORE_SHA", ""), os.environ["GITHUB_SHA"])
    # Initial pushes or unavailable bases run both checks rather than silently skipping admission.
    workspace, fuzz = (True, True) if changes is None else lock_scope([change.path for change in changes])
    fuzz_lock_only = is_fuzz_lock_only(changes)
    print(f"Locked Cargo resolution selected: workspace={workspace}, fuzz={fuzz}, fuzz_lock_only={fuzz_lock_only}")
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        for name, value in (("workspace", workspace), ("fuzz", fuzz), ("fuzz_lock_only", fuzz_lock_only)):
            output.write(f"{name}={str(value).lower()}\n")


if __name__ == "__main__":
    main()

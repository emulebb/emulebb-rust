#!/usr/bin/env python3
"""Keep unresolved runner cancellations out of immutable Stable releases."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

REPOSITORY = "emulebb/emulebb-rust"
# GitHub prefixes reusable jobs with the caller's display name.
DISTRIBUTIONS = "Qualify optional packages from the exact base release"
OPTIONAL_CALLERS = frozenset({
    DISTRIBUTIONS,
    "Qualify independently installable Fedora RPMs",
    "Qualify NAS Compose on native amd64 and arm64",
    "Qualify direct Compose on native amd64 and arm64",
    "Qualify Scoop on native Windows x64 and ARM64",
})
COMBINED_MAC = f"{DISTRIBUTIONS} / macos-universal2"
# The jobs endpoint intermittently returns 502 for 100 detailed records.
PAGE_SIZE = 30


def read_page(endpoint: str) -> dict:
    """Retry a transient gateway error on this read only; never request a rerun."""
    for pause in (2, 5, None):
        result = subprocess.run(["gh", "api", "--method", "GET", endpoint], capture_output=True)
        if not result.returncode:
            return json.loads(result.stdout)
        if pause is None or not re.search(rb"\bHTTP 50[234]\b", result.stderr):
            raise RuntimeError("GitHub Actions job inventory unavailable")
        time.sleep(pause)


def run_jobs(run_id: int, attempt: int, sha: str) -> list[dict]:
    """Read all attempts, rejecting partial pages and jobs from a different run."""
    if (type(run_id) is not int or run_id < 1 or type(attempt) is not int or attempt < 1
            or not re.fullmatch(r"[a-f0-9]{40}", sha)):
        raise ValueError("Invalid Stable run identity")
    root = f"repos/{REPOSITORY}/actions/runs/{run_id}/jobs?filter=all&per_page={PAGE_SIZE}"
    jobs = {}
    total = None
    page_number = 1
    while total is None or len(jobs) < total:
        page = read_page(f"{root}&page={page_number}")
        if (not isinstance(page, dict) or type(page.get("total_count")) is not int
                or page["total_count"] < 1 or total is not None and page["total_count"] != total
                or not isinstance(page.get("jobs"), list)
                or len(page["jobs"]) != min(PAGE_SIZE, page["total_count"] - len(jobs))):
            raise ValueError("Incomplete or changing Stable job inventory")
        total = page["total_count"]
        for job in page["jobs"]:
            if (not isinstance(job, dict) or type(job.get("id")) is not int or job["id"] < 1
                    or job["id"] in jobs or type(job.get("run_id")) is not int or job["run_id"] != run_id
                    or job.get("head_sha") != sha or not isinstance(job.get("name"), str) or not job["name"]
                    or type(job.get("run_attempt")) is not int or not 1 <= job["run_attempt"] <= attempt):
                raise ValueError("Invalid or duplicate Stable job identity")
            jobs[job["id"]] = job
        page_number += 1
    if len({job["run_attempt"] for job in jobs.values()}) != attempt:
        raise ValueError("Incomplete Stable attempt history")
    return list(jobs.values())


def check_optional_jobs(jobs: list[dict]) -> None:
    """Allow independent build failures and skips, but require interrupted jobs to run."""
    seen = set()
    callers = set()
    interrupted = {}
    for job in sorted(jobs, key=lambda row: row["run_attempt"]):
        name = job["name"]
        caller, _, child = name.partition(" / ")
        if caller not in OPTIONAL_CALLERS:
            continue
        # An attempt that failed before assembly can have one skipped caller
        # in place of its children. It supplies no evidence for a later seal.
        if name == caller and job.get("status") == "completed" and job.get("conclusion") == "skipped":
            continue
        key = (job["run_attempt"], name)
        if not child or key in seen or job.get("status") != "completed":
            raise ValueError(f"Ambiguous or unfinished optional job {job['id']}")
        seen.add(key)
        callers.add(caller)
        conclusion = job.get("conclusion")
        if conclusion in ("success", "failure"):
            # A later seal-only retry can copy an older job. It cannot supply
            # execution evidence for a cancelled job in the intervening attempt.
            if name in interrupted and job.get("steps") and job.get("started_at") and job.get("created_at"):
                if job["started_at"] >= job["created_at"]:
                    del interrupted[name]
        elif conclusion in ("cancelled", "timed_out", "startup_failure", "stale", "action_required"):
            interrupted[name] = job["id"]
        elif conclusion != "skipped":
            raise ValueError(f"Unknown outcome for optional job {job['id']}")
    if interrupted:
        ids = ", ".join(str(job_id) for job_id in sorted(interrupted.values()))
        raise ValueError(f"Interrupted optional jobs {ids}. Inspect the run and retry the affected jobs "
                         "with their dependents before sealing Stable. Retrying only the seal cannot clear this.")
    if callers != OPTIONAL_CALLERS or not any(name == COMBINED_MAC for _, name in seen):
        raise ValueError("Missing optional Stable workflow or combined Mac job evidence")


def main() -> int:
    """Use the trusted GitHub Actions context of the caller workflow."""
    try:
        if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY:
            raise ValueError("Unexpected Stable repository")
        jobs = run_jobs(int(os.environ["GITHUB_RUN_ID"]), int(os.environ["GITHUB_RUN_ATTEMPT"]),
                        os.environ["GITHUB_SHA"])
        check_optional_jobs(jobs)
    except (KeyError, OSError, RuntimeError, ValueError) as error:
        print(f"Stable runner check failed: {error}", file=sys.stderr)
        return 1
    print("Stable optional jobs have no unresolved interruptions.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
